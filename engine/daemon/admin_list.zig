// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs the list admin kinds, the load_v1 chunk path, the idle limit and the list start step against the writer's list table.
// Holds: Exactly one audit line carries a load's terminal outcome, and no write transaction is open while a load waits for a chunk.

const std = @import("std");
const shared = @import("shared");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const durable = @import("../store/store.zig");
const ipc = @import("../net/ipc.zig");
const audit = @import("../platform/audit.zig");
const Field = @import("../platform/logger.zig").Field;
const load_v1 = @import("../net/load_v1.zig");
const list_table = @import("../runtime/list_table.zig");
const list_steps = @import("../runtime/list_steps.zig");
const list_load = @import("../store/list_load.zig");
const list_edition = @import("../store/list_edition.zig");
const list_read = @import("../store/list_read.zig");
const ban_scope = @import("../ban/scope.zig");
const limits = @import("../ban/limits.zig");
const query_lists = @import("query_lists.zig");
const query_status = @import("query_status.zig");
const LoadMethods = list_load.Methods(durable.Store);
const EditionMethods = list_edition.Methods(durable.Store);
const ReadMethods = list_read.Methods(durable.Store);
const Name = list_table.Name;
const Load = list_table.Load;
const Session = list_table.Session;
const Single = durable.Store.standing_work.Single;
const Scope = ban_scope.Scope;
const ms_per_s: u64 = 1000;

// Does:  A list request's body as parsed at staging, and the load its audit line ends, filled in by the worker.
pub const ListRequest = struct {
    name: Name = .{},
    entries: u64 = 0,
    digest: [32]u8 = @splat(0),
    allow_wide: bool = false,
    load_id: i64 = 0,
    entries_sent: u64 = 0,
    // Does:  Whether a begin opened its load, so its audit line carries load_id and allow_wide.
    begun: bool = false,
    // Does:  The load whose terminal outcome this request's audit line carries; null when the request ended none.
    ended: ?Ended = null,
};

// Does:  What a load's one terminal audit line names: the load, its list and owner, its counts and label, and how it ended.
pub const Ended = struct {
    outcome: []const u8,
    cause: ?[]const u8 = null,
    load_id: i64,
    name: Name,
    uid: u32,
    declared: u64,
    // Does:  The entries received before it ended; null after a restart, which keeps no count of them.
    received: ?u64,
    digest: ?[32]u8,
    // Does:  Whether the load began with allow_wide; null after a restart, since the stored edition does not keep it.
    allow_wide: ?bool,
};

fn endedOf(session: Session, outcome: []const u8, cause: ?[]const u8) Ended {
    return .{
        .outcome = outcome,
        .cause = cause,
        .load_id = session.load_id,
        .name = session.name,
        .uid = session.uid,
        .declared = session.declared,
        .received = session.received,
        .digest = session.digest,
        .allow_wide = session.allow_wide,
    };
}

// Does:  How a chunk was answered: the entries received so far, or a refusal with its sentence and the entry it names.
pub const ChunkResult = union(enum) {
    received: u64,
    refused: Refused,
};

pub const Refused = struct {
    outcome: load_v1.Outcome = .rejected,
    word: ?[]const u8,
    sentence: [192]u8 = undefined,
    len: u8 = 0,
    index: ?usize = null,

    fn init(outcome: load_v1.Outcome, word: ?[]const u8, index: ?usize, comptime fmt: []const u8, args: anytype) Refused {
        var refused = Refused{ .outcome = outcome, .word = word, .index = index };
        const written = std.fmt.bufPrint(&refused.sentence, fmt, args) catch refused.sentence[0..0];
        refused.len = @intCast(written.len);
        return refused;
    }
};

// Does:  The one chunk between the event loop and the worker: staged with its ticket, then answered and waiting for the loop.
pub const ChunkSlot = struct {
    state: enum { empty, staged, done } = .empty,
    ticket: ipc.Ticket = undefined,
    chunk: load_v1.Chunk = undefined,
    result: ChunkResult = undefined,
};

// Does:  The worker's own list state: the open load's session and a retire run with no standing set to delete from.
pub const Work = struct {
    session: ?Session = null,
    retire: ?list_steps.Retire = null,
    // Does:  Whether the start step has run once in this process; a later store reopen leaves the table and the ranges alone.
    started: bool = false,
};

pub fn isListKind(kind: durable.Store.AdminKind) bool {
    return switch (kind) {
        .blocklist_load_begin, .blocklist_load_commit, .blocklist_load_abort, .blocklist_remove => true,
        else => false,
    };
}

// Does:  A commit or removal recorded and still publishing or retiring, which its reply names pending.
pub fn listPending(kind: durable.Store.AdminKind, outcome: durable.Store.AdminOutcome) bool {
    return (kind == .blocklist_load_commit or kind == .blocklist_remove) and outcome == .partial;
}

// Does:  Takes a list kind's keys from the admin body; returns the 400 message when one is missing or malformed.
pub fn parseListAdmin(kind: durable.Store.AdminKind, body: anytype, list: *ListRequest) ?[]const u8 {
    switch (kind) {
        .blocklist_load_begin, .blocklist_remove => {
            list.name = Name.init(body.name orelse return "name is required") catch return "invalid list name";
        },
        .blocklist_load_commit, .blocklist_load_abort => list.load_id = body.load_id orelse return "load_id is required",
        else => return null,
    }
    if (kind == .blocklist_load_commit) list.entries_sent = body.entries_sent orelse return "entries_sent is required";
    if (kind != .blocklist_load_begin) return null;
    list.entries = body.entries orelse return "entries is required";
    const digest = body.sha256 orelse return "sha256 is required";
    if (digest.len != 64) return "sha256 must be 64 hex characters";
    _ = std.fmt.hexToBytes(&list.digest, digest) catch return "sha256 is not hex";
    list.allow_wide = body.allow_wide orelse false;
    return null;
}

fn tooWide(scope: Scope) ?u8 {
    if (!scope.range()) return null;
    const limit: u8 = if (scope.ipv4()) limits.list_min_prefix_v4 else limits.list_min_prefix_v6;
    return if (scope.prefix < limit) limit else null;
}

fn utcText(buffer: *[32]u8, us: i64) []const u8 {
    const seconds: u64 = @intCast(@max(@divFloor(us, 1_000_000), 0));
    const epoch = std.time.epoch.EpochSeconds{ .secs = seconds };
    const year_day = epoch.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const time = epoch.getDaySeconds();
    return std.fmt.bufPrint(buffer, "{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2} UTC", .{
        year_day.year,
        month_day.month.numeric(),
        month_day.day_index + 1,
        time.getHoursIntoDay(),
        time.getMinutesIntoHour(),
        time.getSecondsIntoMinute(),
    }) catch buffer[0..0];
}

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const AdminRequest = Coordinator.AdminRequest;
        const AdminOutcomeView = Coordinator.AdminOutcomeView;

        // Does:  Executes a list admin kind on the worker: a refusal recorded, or the change committed and its reply keys set.
        pub fn executeListAdmin(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now_us: i64) !AdminOutcomeView {
            return switch (request.kind) {
                .blocklist_load_begin => beginLoad(self, request, base, now_us),
                .blocklist_load_commit => commitLoad(self, request, base, now_us),
                .blocklist_load_abort => abortLoad(self, request, base, now_us),
                .blocklist_remove => removeList(self, request, base, now_us),
                else => error.InvalidAdminRequest,
            };
        }

        fn beginLoad(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now_us: i64) !AdminOutcomeView {
            const list = &request.list;
            const manager = self.effects orelse return self.adminDetail(request, unavailable(self, base), null);
            if (!manager.inspector.standing_available) return self.adminDetail(request, unavailable(self, base), null);
            if (list.entries == 0) return self.adminDetail(request, base.withRefusal(.rejected, "empty").withReason("a list load declares at least 1 entry", .{}), null);
            if (runningRefusal(self, base)) |view| return self.adminDetail(request, view, null);
            const name = list.name.slice();
            const placer = try LoadMethods.listPlacer(&self.store, name);
            const prior = if (placer) |id| try LoadMethods.listInForce(&self.store, id) else null;
            if (prior == null and try LoadMethods.otherListsHeld(&self.store, name) >= limits.list_limit) return self.adminDetail(
                request,
                base.withRefusal(.rejected, "list_limit").withReason("{d} lists are held, the most allowed", .{limits.list_limit}),
                null,
            );
            const ceiling = standingCeiling(self);
            const held = self.store.currentBanCounts().standing;
            const replaced: i64 = if (prior) |edition| @intCast(edition.entries) else 0;
            if (held - replaced +| @as(i64, @intCast(@min(list.entries, std.math.maxInt(i64)))) > ceiling) {
                request.ceiling = .{ .held = held, .ceiling = ceiling };
                return self.adminDetail(request, base.withRefusal(.rejected, "ceiling").withReason(
                    "standing ceiling reached: {d} of {d} entries; raise standing_ceiling",
                    .{ held, ceiling },
                ), null);
            }
            const begun = LoadMethods.beginListLoad(&self.store, name, list.entries, list.digest, request.peer_uid, now_us) catch |failure| switch (failure) {
                error.StorageCapacity => return base.withRefusal(.rejected, "storage_capacity").withReason(
                    "state file at capacity (StorageCapacity); nothing was recorded; retry when fail2zig status shows intake open",
                    .{},
                ),
                else => return failure,
            };
            request.mutation_committed = true;
            const load_id = begun.load_id;
            list.load_id = load_id;
            list.begun = true;
            self.list_work.session = .{
                .load_id = load_id,
                .placer = begun.placer,
                .name = list.name,
                .request_id = request.request_id,
                .uid = request.peer_uid,
                .digest = list.digest,
                .allow_wide = list.allow_wide,
                .declared = list.entries,
                .last_ms = self.clock.monotonicMs(),
            };
            putRow(self, list.name, .{
                .request_id = request.request_id,
                .load_id = load_id,
                .state = .loading,
                .phase = .store,
                .entries = list.entries,
                .started_us = now_us,
            });
            request.unban_records = try std.fmt.allocPrint(self.allocator, "\"load_id\":{d}", .{load_id});
            return self.adminDetail(request, base, null);
        }

        fn commitLoad(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now_us: i64) !AdminOutcomeView {
            const list = &request.list;
            const session = openSession(self, list.load_id) orelse return self.adminDetail(request, noLoad(base), null);
            if (list.entries_sent != session.received or session.received != session.declared) {
                try failLoad(self, session, "count_mismatch", now_us);
                request.mutation_committed = true;
                return self.adminDetail(request, base.withRefusal(.rejected, "count_mismatch").withReason(
                    "entries_sent {d} does not match the {d} entries received and the {d} declared",
                    .{ list.entries_sent, session.received, session.declared },
                ), null);
            }
            const commit = try LoadMethods.commitListLoad(&self.store, session.load_id, session.placer, session.staged, session.sets, now_us);
            request.mutation_committed = true;
            if (comptime build_options.diag) diag_mod.stopPoint(.load_committed);
            self.list_work.session = null;
            list.ended = endedOf(session, "commit", null);
            const started = if (findRow(self, session.name.slice())) |row| row.load.started_us else now_us;
            const load = Load{
                .request_id = session.request_id,
                .load_id = session.load_id,
                .state = .loading,
                .phase = .kernel,
                .entries = session.staged,
                .started_us = started,
                .replaced = commit.replaced_entries,
            };
            putRow(self, session.name, load);
            try listKeys(self, request, session.load_id, session.name.slice(), load);
            return self.adminDetail(request, base.withOutcome(.partial), null);
        }

        fn abortLoad(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now_us: i64) !AdminOutcomeView {
            const list = &request.list;
            const changed = changed: {
                const session = openSession(self, list.load_id) orelse break :changed false;
                if (!try LoadMethods.abandonListLoad(&self.store, session.load_id, now_us)) return error.InvalidEffect;
                request.mutation_committed = true;
                try endSession(self, session, .failed, "aborted", now_us);
                list.ended = endedOf(session, "abort", null);
                break :changed true;
            };
            request.unban_records = try std.fmt.allocPrint(self.allocator, "\"changed\":{}", .{changed});
            return self.adminDetail(request, base, null);
        }

        fn removeList(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now_us: i64) !AdminOutcomeView {
            const name = request.list.name;
            if (runningRefusal(self, base)) |view| return self.adminDetail(request, view, null);
            const placer = try LoadMethods.listPlacer(&self.store, name.slice());
            const removed = if (placer) |id| try LoadMethods.removeList(&self.store, id, now_us) else null;
            const edition = removed orelse {
                self.mutex.lockUncancelable(shared.runtime.io());
                self.list_table.drop(name.slice());
                self.mutex.unlock(shared.runtime.io());
                return self.adminDetail(request, base.withRefusal(.absent, "no_list").withReason("no such list", .{}), null);
            };
            request.mutation_committed = true;
            const load = Load{
                .request_id = request.request_id,
                .load_id = edition.id,
                .state = .removing,
                .phase = .kernel,
                .entries = edition.entries,
                .started_us = now_us,
            };
            putRow(self, name, load);
            try listKeys(self, request, null, name.slice(), load);
            return self.adminDetail(request, base.withOutcome(.partial), null);
        }

        fn unavailable(self: *Coordinator, base: AdminOutcomeView) AdminOutcomeView {
            const ipset_missing = query_status.standingUnavailableCause(self.startup_standing, self.startup_backend) != null;
            return base.withRefusal(.rejected, "standing_unavailable").withReason("standing unavailable: {s}", .{
                if (ipset_missing) "ipset is not installed" else "no enforcement backend holds rules",
            });
        }

        fn noLoad(base: AdminOutcomeView) AdminOutcomeView {
            return base.withRefusal(.absent, "no_load").withReason("no open load", .{});
        }

        // Does:  The load_running refusal, naming the list and its percent, while a load is in its store phase or a removal runs.
        fn runningRefusal(self: *Coordinator, base: AdminOutcomeView) ?AdminOutcomeView {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            const row = self.list_table.runningRow() orelse return null;
            return base.withRefusal(.rejected, "load_running").withReason("list {s} is {s} ({d}%); one list changes at a time", .{
                row.name.slice(),
                if (row.load.state == .removing) "being removed" else "loading",
                row.load.percent(),
            });
        }

        fn standingCeiling(self: *Coordinator) u64 {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return self.live_cfg.global.standing_ceiling;
        }

        fn openSession(self: *Coordinator, load_id: i64) ?Session {
            const session = self.list_work.session orelse return null;
            return if (session.load_id == load_id) session else null;
        }

        fn findRow(self: *Coordinator, name: []const u8) ?list_table.Row {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return if (self.list_table.find(name)) |row| row.* else null;
        }

        fn putRow(self: *Coordinator, name: Name, load: Load) void {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            self.list_table.put(.{ .name = name, .load = load });
        }

        // Does:  Renders the reply's keys: the load_id when given, then the list's row as blocklists shows it.
        fn listKeys(self: *Coordinator, request: *AdminRequest, load_id: ?i64, name: []const u8, load: Load) !void {
            const edition = try ReadMethods.listEdition(&self.store, name);
            var bytes: std.Io.Writer.Allocating = .init(self.allocator);
            errdefer bytes.deinit();
            var out: std.json.Stringify = .{ .writer = &bytes.writer };
            try out.beginObject();
            if (load_id) |id| {
                try out.objectField("load_id");
                try out.write(id);
            }
            try out.objectField("list");
            try query_lists.writeListRow(&out, name, if (edition) |*value| value else null, &load);
            try out.endObject();
            const object = try bytes.toOwnedSlice();
            defer self.allocator.free(object);
            // Why: The reply splices these keys into its own object, so the braces of this one are dropped.
            request.unban_records = try self.allocator.dupe(u8, object[1 .. object.len - 1]);
        }

        // Does:  Ends the open load as failed by a refusal word: retired as abandoned, its row failed, its journal and audit lines written.
        fn failLoad(self: *Coordinator, session: Session, word: []const u8, now_us: i64) !void {
            if (!try LoadMethods.abandonListLoad(&self.store, session.load_id, now_us)) return error.InvalidEffect;
            try endSession(self, session, .failed, word, now_us);
            writeLoadAudit(audit.AuditEvent{
                .command = "blocklist load",
                .target = session.name.slice(),
                .jail = null,
                .peer_uid = session.uid,
                .outcome = "failure",
                .request = null,
            }, endedOf(session, "failure", word));
        }

        // Does:  Closes the session of a load that ended without its commit: its row ended and the journal's not-completed line.
        fn endSession(self: *Coordinator, session: Session, state: list_table.State, cause: []const u8, now_us: i64) !void {
            self.list_work.session = null;
            const started = if (findRow(self, session.name.slice())) |row| row.load.started_us else now_us;
            putRow(self, session.name, .{
                .request_id = session.request_id,
                .load_id = session.load_id,
                .state = state,
                .phase = .store,
                .done = session.received,
                .entries = session.declared,
                .started_us = started,
                .ended_us = now_us,
                .refusal = cause,
            });
            try logNotCompleted(self, session.name.slice(), session.placer, cause);
        }

        fn logNotCompleted(self: *Coordinator, name: []const u8, placer: i64, cause: []const u8) !void {
            var time: [32]u8 = undefined;
            if (try LoadMethods.listInForce(&self.store, placer)) |edition| {
                std.log.warn("list {f}: load not completed ({s}); the edition of {s} stays in force", .{ shared.types.fmtEscapes(name), cause, utcText(&time, edition.placed_us) });
            } else std.log.warn("list {f}: load not completed ({s}); no edition is in force", .{ shared.types.fmtEscapes(name), cause });
        }

        // Does:  The audit line of a list admin request; a final line names the load it ended, a begin's the load it opened.
        // Holds: A pending line reads only fields fixed at staging, since the worker may still be writing the rest.
        pub fn auditList(request: *const AdminRequest, outcome: []const u8) void {
            const id = std.fmt.bytesToHex(request.request_id, .lower);
            const pending = std.mem.eql(u8, outcome, "pending");
            const named = request.kind == .blocklist_load_begin or request.kind == .blocklist_remove;
            const ended: ?Ended = if (pending) null else request.list.ended;
            const event = audit.AuditEvent{
                .command = Coordinator.auditCommand(request.kind),
                .target = if (named) request.list.name.slice() else if (ended) |*value| value.name.slice() else "-",
                .jail = null,
                .peer_uid = request.peer_uid,
                .outcome = outcome,
                .request = &id,
            };
            if (ended) |value| return writeLoadAudit(event, value);
            if (!pending and request.list.begun) {
                audit.writeWithFields(event, [_]Field{
                    .int("load_id", request.list.load_id),
                    .boolean("allow_wide", request.list.allow_wide),
                });
                return;
            }
            audit.write(event);
        }

        fn writeLoadAudit(event: audit.AuditEvent, ended: Ended) void {
            const hex: ?[64]u8 = if (ended.digest) |bytes| std.fmt.bytesToHex(bytes, .lower) else null;
            audit.writeWithFields(event, [_]Field{
                .int("load_id", ended.load_id),
                .uint("load_uid", ended.uid),
                .uint("declared", ended.declared),
                if (ended.received) |value| .uint("received", value) else .str("received", "-"),
                .str("sha256", if (hex) |*value| value else "-"),
                if (ended.allow_wide) |value| .boolean("allow_wide", value) else .str("allow_wide", "-"),
                .str("load_outcome", ended.outcome),
                .str("cause", ended.cause orelse "-"),
            });
        }

        // Does:  Takes a chunk on the event loop into the one chunk slot and wakes the worker; a full slot is answered busy.
        pub fn loadSubmit(self: *Coordinator, a: std.mem.Allocator, body: shared.Command.Body, peer: ipc.Peer) !ipc.Reply {
            var chunk: load_v1.Chunk = undefined;
            if (load_v1.parse(a, body.slice(), &chunk)) |message| return .{ .now = .{ .err = .{ .code = 400, .message = try a.dupe(u8, message) } } };
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (self.load_chunk.state != .empty) return .{ .now = .{ .err = .{
                    .code = shared.protocol.busy_code,
                    .message = try a.dupe(u8, shared.protocol.busy_message),
                } } };
                self.load_chunk.state = .staged;
                self.load_chunk.ticket = peer.ticket;
                self.load_chunk.chunk = chunk;
            }
            self.wake.signal(shared.runtime.io());
            return .deferred;
        }

        // Does:  Sends an answered chunk's reply on the event loop and frees the slot.
        pub fn deliverChunk(self: *Coordinator) void {
            self.mutex.lockUncancelable(shared.runtime.io());
            if (self.load_chunk.state != .done) return self.mutex.unlock(shared.runtime.io());
            const ticket = self.load_chunk.ticket;
            const load_id = self.load_chunk.chunk.load_id;
            const number = self.load_chunk.chunk.chunk;
            const result = self.load_chunk.result;
            self.load_chunk.state = .empty;
            self.mutex.unlock(shared.runtime.io());
            const server = self.reply_server orelse return;
            const response = render(self.allocator, load_id, number, result) catch |failure| {
                std.log.err("native load: chunk {d} of load {d} reply not rendered: {s}", .{ number, load_id, @errorName(failure) });
                _ = server.completeDeferred(ticket, .{ .err = .{ .code = 500, .message = "handler error" } });
                return;
            };
            defer response.deinit(self.allocator);
            if (!server.completeDeferred(ticket, response)) std.log.info("native load: chunk {d} of load {d}: client disconnected before the reply", .{ number, load_id });
        }

        fn render(a: std.mem.Allocator, load_id: i64, number: u64, result: ChunkResult) !shared.Response {
            return switch (result) {
                .received => |total| load_v1.received(a, load_id, number, total),
                .refused => |value| load_v1.refused(a, load_id, number, value.outcome, value.word, value.sentence[0..value.len], value.index),
            };
        }

        // Does:  The worker's list turn: the idle limit, the table brought up to date, a retire with no set, then at most one chunk.
        pub fn listTurn(self: *Coordinator) !bool {
            const writable = writable: {
                if (!self.storeClean()) break :writable false;
                self.gate.admitMutation() catch break :writable false;
                break :writable true;
            };
            if (writable) {
                const now_us = self.clock.wallUs();
                try expireIdle(self, now_us);
                try settleRows(self);
                try retireWithoutSets(self, now_us);
            }
            return chunkTurn(self, writable);
        }

        fn expireIdle(self: *Coordinator, now_us: i64) !void {
            const session = self.list_work.session orelse return;
            if (self.clock.monotonicMs() -| session.last_ms < limits.load_idle_s * ms_per_s) return;
            if (!try LoadMethods.abandonListLoad(&self.store, session.load_id, now_us)) return error.InvalidEffect;
            try endSession(self, session, .failed, "idle", now_us);
            writeLoadAudit(audit.AuditEvent{
                .command = "blocklist load",
                .target = session.name.slice(),
                .jail = null,
                .peer_uid = session.uid,
                .outcome = "abandonment",
                .request = null,
            }, endedOf(session, "abandonment", "idle"));
        }

        // Does:  Copies the standing work's progress into the running rows and, once an edition settled, ends the rows it finished.
        fn settleRows(self: *Coordinator) !void {
            const manager = self.effects orelse return;
            const work = &manager.standing_lists;
            var kernel: [limits.list_limit + 1]list_table.Row = undefined;
            var count: usize = 0;
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                for (self.list_table.rows[0..self.list_table.count]) |*row| {
                    if (!row.load.running() or row.load.phase != .kernel) continue;
                    if (work.publish) |publish| if (publish.id == row.load.load_id) {
                        row.load.done = publish.done;
                    };
                    if (work.retire) |retire| if (retire.id == row.load.load_id) {
                        row.load.done = retire.done;
                    };
                    kernel[count] = row.*;
                    count += 1;
                }
            }
            if (!work.settled) return;
            work.settled = false;
            for (kernel[0..count]) |row| {
                const state = try EditionMethods.editionState(&self.store, row.load.load_id);
                if (row.load.state == .loading) {
                    if (state == .standing_pending) continue;
                    if (state == .standing) std.log.info("list {f}: {d} entries in force (replaced {d})", .{ shared.types.fmtEscapes(row.name.slice()), row.load.entries, row.load.replaced });
                } else if (state != null) continue;
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (self.list_table.find(row.name.slice())) |held| if (held.load.load_id == row.load.load_id) self.list_table.drop(row.name.slice());
            }
        }

        // Does:  Retires one page of a retiring edition with no kernel call when this start holds no standing set to delete from.
        fn retireWithoutSets(self: *Coordinator, now_us: i64) !void {
            if (self.effects) |manager| if (manager.inspector.standing_available) return;
            if (self.list_work.retire == null) {
                const edition = try EditionMethods.firstEdition(&self.store, .retiring) orelse return;
                self.list_work.retire = .{ .id = edition.id, .kernel = false };
            }
            const retire = &self.list_work.retire.?;
            var items: [64]Single = undefined;
            const page = try EditionMethods.editionPage(&self.store, retire.id, retire.set, retire.after, &items, false);
            if (page.kept != 0) try EditionMethods.deleteEditionRowsNow(&self.store, items[0..page.kept]);
            if (!try list_steps.retireAdvance(&self.store, retire, page, now_us)) return;
            const id = retire.id;
            self.list_work.retire = null;
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            for (self.list_table.rows[0..self.list_table.count]) |row| if (row.load.load_id == id and row.load.state == .removing) {
                self.list_table.drop(row.name.slice());
                break;
            };
        }

        fn chunkTurn(self: *Coordinator, writable: bool) !bool {
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (self.load_chunk.state != .staged) return false;
            }
            var failed: ?anyerror = null;
            const result: ChunkResult = if (!writable) .{
                .refused = Refused.init(.rejected, null, null, "storage is not accepting changes; retry when fail2zig status shows storage healthy", .{}),
            } else stageChunk(self, &self.load_chunk.chunk) catch |failure| result: {
                failed = failure;
                break :result .{ .refused = Refused.init(.rejected, null, null, "chunk not staged: {s}; the load stays open", .{@errorName(failure)}) };
            };
            self.mutex.lockUncancelable(shared.runtime.io());
            self.load_chunk.result = result;
            self.load_chunk.state = .done;
            self.mutex.unlock(shared.runtime.io());
            self.wakeLoop();
            // Why: A failure that left the store needing a reopen is the worker's to report, after the chunk has its answer.
            if (failed) |failure| if (!self.storeClean()) return failure;
            return true;
        }

        // Does:  Checks one chunk against the open load and stages it in one write transaction; a refusal that aborts ends the load.
        // Holds: The chunk's transaction commits before its reply is rendered, and a chunk answered again is not applied twice.
        fn stageChunk(self: *Coordinator, chunk: *const load_v1.Chunk) !ChunkResult {
            const now_us = self.clock.wallUs();
            const held = openSession(self, chunk.load_id) orelse return .{ .refused = Refused.init(.absent, "no_load", null, "no open load", .{}) };
            const session = &self.list_work.session.?;
            session.last_ms = self.clock.monotonicMs();
            if (held.next_chunk != 0 and chunk.chunk == held.next_chunk - 1) return .{ .received = held.received };
            if (chunk.chunk != held.next_chunk) return .{ .refused = Refused.init(.rejected, "chunk_order", null, "chunk {d} is out of order; chunk {d} is expected", .{ chunk.chunk, held.next_chunk }) };
            var scopes: [limits.chunk_entries]Scope = undefined;
            var sets = held.sets;
            for (chunk.scopes(), 0..) |entry, index| {
                const scope = entry orelse {
                    try failLoad(self, held, "bad_entry", now_us);
                    return .{ .refused = Refused.init(.rejected, "bad_entry", index, "chunk {d} entry {d} is not an address or a range with host bits zero", .{ chunk.chunk, index }) };
                };
                if (!held.allow_wide) if (tooWide(scope)) |limit| {
                    try failLoad(self, held, "too_wide", now_us);
                    var text: [64]u8 = undefined;
                    return .{ .refused = Refused.init(.rejected, "too_wide", index, "entry {s} is wider than a list entry may be (/{d})", .{ scope.ignoreEntry().canonical(&text), limit }) };
                };
                sets |= list_load.setBit(scope.set);
                scopes[index] = scope;
            }
            if (held.received + chunk.count > held.declared) {
                try failLoad(self, held, "count_mismatch", now_us);
                return .{ .refused = Refused.init(.rejected, "count_mismatch", null, "{d} entries received pass the {d} declared", .{ held.received + chunk.count, held.declared }) };
            }
            const added = added: {
                const span = if (comptime build_options.diag) diag_mod.enter(.load_chunk) else {};
                defer if (comptime build_options.diag) diag_mod.leave(span);
                break :added LoadMethods.stageListChunk(&self.store, held.load_id, scopes[0..chunk.count]) catch |failure| switch (failure) {
                    error.StorageCapacity => {
                        try failLoad(self, held, "storage_capacity", now_us);
                        return .{ .refused = Refused.init(.rejected, "storage_capacity", null, "state file at capacity (StorageCapacity); the load was aborted", .{}) };
                    },
                    else => return failure,
                };
            };
            if (comptime build_options.diag) {
                diag_mod.count(.load_chunks, 1);
                diag_mod.stopPoint(.load_staging);
            }
            session.staged += added;
            session.received += chunk.count;
            session.next_chunk += 1;
            session.sets = sets;
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            if (self.list_table.find(session.name.slice())) |row| if (row.load.load_id == session.load_id) {
                row.load.done = session.received;
            };
            return .{ .received = session.received };
        }

        // Does:  The start step: every loading edition but the open load's retired as abandoned, then the rows of work a restart resumes.
        // Holds: Runs once the start refusal has passed, so a refused start writes nothing; the range raise happens once per process.
        pub fn startLists(self: *Coordinator) !void {
            const now_us = self.clock.wallUs();
            var found: [8]list_load.Loading = undefined;
            while (true) {
                const count = try LoadMethods.loadingEditions(&self.store, &found);
                var kept: usize = 0;
                for (found[0..count]) |*item| {
                    if (self.list_work.session) |session| if (session.load_id == item.id) {
                        kept += 1;
                        continue;
                    };
                    if (!try LoadMethods.abandonListLoad(&self.store, item.id, now_us)) continue;
                    try interrupted(self, item, now_us);
                }
                if (count < found.len or kept == count) break;
            }
            if (self.list_work.started) return;
            self.list_work.started = true;
            var editions: [16]list_edition.Edition = undefined;
            var after: i64 = 0;
            var pending = false;
            while (true) {
                const count = try EditionMethods.kernelEditionsAfter(&self.store, after, &editions);
                for (editions[0..count]) |*edition| {
                    after = edition.id;
                    const name = Name.init(edition.listName()) catch return error.InvalidEffect;
                    const state: list_table.State = switch (edition.state) {
                        .standing_pending => .loading,
                        .retiring => if (edition.end_reason == .removed) .removing else continue,
                        else => continue,
                    };
                    if (state == .loading) pending = true;
                    if (findRow(self, name.slice()) != null) continue;
                    putRow(self, name, .{ .request_id = null, .load_id = edition.id, .state = state, .phase = .kernel, .entries = edition.entries, .started_us = edition.placed_us });
                }
                if (count < editions.len) break;
            }
            if (!pending) return;
            // Why: A publish after a restart waits for a range build that started after it, so each range family is raised once here.
            try self.store.beginWrite();
            errdefer self.store.rollback();
            try self.store.raiseWantedGen(.ranges4);
            try self.store.raiseWantedGen(.ranges6);
            try self.store.commitTransaction();
        }

        // Does:  Reports a load a restart ended, from its edition's stored row: journal, abandonment audit line and interrupted row.
        fn interrupted(self: *Coordinator, item: *const list_load.Loading, now_us: i64) !void {
            const name = Name.init(item.listName()) catch return error.InvalidEffect;
            const uid = std.math.cast(u32, item.uid orelse return error.InvalidEffect) orelse return error.InvalidEffect;
            try logNotCompleted(self, name.slice(), item.placer, "restart");
            writeLoadAudit(audit.AuditEvent{
                .command = "blocklist load",
                .target = name.slice(),
                .jail = null,
                .peer_uid = uid,
                .outcome = "abandonment",
                .request = null,
            }, .{
                .outcome = "abandonment",
                .cause = "restart",
                .load_id = item.id,
                .name = name,
                .uid = uid,
                .declared = item.entries,
                .received = null,
                .digest = item.digest,
                .allow_wide = null,
            });
            putRow(self, name, .{ .request_id = null, .load_id = item.id, .state = .interrupted, .phase = .store, .entries = item.entries, .started_us = item.placed_us, .ended_us = now_us, .refusal = "restart" });
        }
    };
}
