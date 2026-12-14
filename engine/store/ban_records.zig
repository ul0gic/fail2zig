// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes and reads the ban records: placers, active placements and evidence, closes, log-only records, coverage, strikes, counts.
// Holds: Every stored row is decoded and validated where it is read, and a row that fails is refused as a malformed effect.

const std = @import("std");
const shared = @import("shared");
const store = @import("store.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const ban_strike = @import("../ban/strike.zig");
const limits = @import("../ban/limits.zig");
const detection = @import("../detect/detection_record.zig");
const retry = @import("../detect/retry.zig");
const setBit = @import("list_load.zig").setBit;
const history = @import("history_retention.zig");
const Error = store.Error;
pub const Scope = ban_scope.Scope;

pub const Coverage = union(enum) {
    live: i64,
    loading: struct { edition: i64, sets: u4 },
};

pub fn hostScope(subject: detection.Subject) Scope {
    return Scope.host(switch (subject) {
        .v4 => |bytes| .{ .ipv4 = std.mem.readInt(u32, &bytes, .big) },
        .v6 => |bytes| .{ .ipv6 = std.mem.readInt(u128, &bytes, .big) },
    });
}

const us_per_s: i64 = 1_000_000;
const us_per_hour: i64 = 3_600 * us_per_s;
pub const max_match_bytes = 2_048;
// Why: D-1 defines an active claim as an active placement, or a promoted one whose standing entry is not yet published.
const active_claim = "(p.state=1 OR (p.state=2 AND p.promoted_us IS NOT NULL))";
// Does:  The scopes one page of the active evidence read takes, a quarter of examine_rows so the joined claims fit the statement budget.
pub const active_page_rows = limits.examine_rows / 4;

pub const ActiveBan = struct {
    origin: placement.Origin,
    placer: ?i64,
    scope: Scope,
    strike: u8 = 0,
    flags: placement.Flags = .{},
    deadline_us: i64,
    // Does:  The deadline before it was cut to the most an active ban may last; set with the cut flag, null when not cut.
    cut_from_us: ?i64 = null,
    uid: ?i64 = null,
    match: ?[]const u8 = null,
};

// Does:  One standing single placement to write: an operator's, a configured entry's, an import's or a fourth strike's.
pub const StandingBan = struct {
    origin: placement.Origin,
    placer: ?i64,
    scope: Scope,
    strike: u8 = 0,
    uid: ?i64 = null,
    match: ?[]const u8 = null,
};

// Does:  A kernel answer for one active entry: present with its timeout deadline (null for none), or absent.
pub const Answer = union(enum) { present: ?i64, absent };

// Does:  One scope's active evidence with the state its active claims derive, as the effect runtime works from it.
pub const ActiveRow = struct {
    scope: Scope,
    wanted_rev: i64,
    confirmed_rev: i64,
    // Does:  The entry the claims want: absent with none, else present until the latest claim deadline, null when one has none.
    wanted: Answer,
    // Does:  The earliest deadline of an active placement on the scope, the next natural expiry; null when none is active.
    due_us: ?i64,
    // Does:  Whether a promoted placement claims the scope, which no natural expiry closes.
    promoted: bool,
};

// Does:  One scope of an expiry group: when its kernel entry was seen gone, or null when another claim keeps the entry.
pub const Expiry = struct { scope: Scope, gone_us: ?i64 };
// Does:  Which open placements of a scope a close takes: active ones due by the instant, or active ones an operator or a change retired.
const Close = union(enum) { due: i64, retired };

// Does:  An address's strike, and the end of the closed record it came from; ended_us null when a placement or nothing carries it.
pub const Strike = struct { count: u8, ended_us: ?i64 };

// Does:  The last fourth strike a transaction held as a 7-day ban, and how many others it held before that one.
pub const Held = struct { address: shared.IpAddress, cause: ban_strike.Room, at_us: i64, others: u64 };

// Does:  The counts the one writer keeps in memory: active bans held, addresses with detection evidence, decisions and confirmations.
pub const Counts = struct {
    active: i64 = 0,
    tracked: i64 = 0,
    // Does:  Standing entries held: in-force placements' entries plus the entries a loading edition declared.
    standing: i64 = 0,
    // Does:  Standing placements recorded and not yet published: placements in state standing_pending.
    pending: i64 = 0,
    // Does:  In-force single placements in each membership key range, in set kind order: the entries each content set should hold.
    in_force: [4]i64 = @splat(0),
    // Does:  Intake outcomes restored by a record savepoint and excluded from the store-wide counts.
    intake: store.RecordDelta = .{},
    // Does:  Active placements first confirmed in the kernel since the counts were read.
    confirmed: u64 = 0,
    // Does:  The fourth strikes the open transaction held as 7-day bans, announced after its commit and never added by plus.
    held: ?Held = null,

    pub fn plus(self: Counts, other: Counts) Counts {
        return .{
            .active = self.active + other.active,
            .tracked = self.tracked + other.tracked,
            .standing = self.standing + other.standing,
            .pending = self.pending + other.pending,
            .in_force = @as(@Vector(4, i64), self.in_force) + @as(@Vector(4, i64), other.in_force),
            .confirmed = self.confirmed +| other.confirmed,
        };
    }

    // Does:  Counts standing singles of one scope entering force (positive) or leaving it (negative), and those of them pending.
    pub fn addSingles(self: *Counts, scope: Scope, in_force: i64, pending: i64) void {
        self.standing += in_force;
        self.in_force[setIndex(scope.set)] += in_force;
        self.pending += pending;
    }
};

// Does:  The index of a membership key range in Counts.in_force, which is also its standing family's index.
pub fn setIndex(set: ban_scope.SetKind) usize {
    return @backingInt(set) - 1;
}

// Does:  One active claim read from its placement: an active placement, or a promoted one not yet published to standing.
pub const ActiveClaim = struct {
    id: i64,
    origin: placement.Origin,
    // Does:  The jail that placed the claim; null when an import run placed it.
    jail: ?detection.Name,
    scope: Scope,
    strike: u8,
    flags: placement.Flags,
    // Does:  The deadline the claim holds its entry to; null only for a promoted claim placed with none.
    deadline_us: ?i64,
};
// Does:  The last placement_work key a page of active claims read: the state walked and the id reached in it.
pub const ClaimCursor = struct { state: placement.State, id: i64 };
pub const ClaimPage = struct { count: usize, next: ?ClaimCursor };
// Why: The start count reads its pages onto the opening thread's stack, so they stay small.
const count_page_rows = 256;

// Does:  The range set a scope's standing claim is built into; null for a host, which its host set holds directly.
pub fn rangeSet(scope: Scope) ?placement.StandingSet {
    return switch (scope.set) {
        .ipv4_range => .ranges4,
        .ipv6_range => .ranges6,
        .ipv4_host, .ipv6_host => null,
    };
}

pub fn decodeFlags(bits: i64, comptime record: bool) Error!placement.Flags {
    // Why: A placement carries only the first five bits; a record adds was_standing and log_only.
    const known: i64 = if (record) 0x7f else 0x1f;
    if (bits < 0 or bits & ~known != 0) return error.InvalidEffect;
    return @bitCast(@as(u8, @intCast(bits)));
}

pub fn decodeEnum(comptime T: type, value: i64) Error!T {
    if (value < 0 or value > std.math.maxInt(u8)) return error.InvalidEffect;
    return std.enums.fromInt(T, @as(u8, @intCast(value))) orelse error.InvalidEffect;
}

// Does:  Checks a stored strike against its origin: 1 to 4 for a detection ban, 0 for anything else.
pub fn decodeStrike(value: i64, origin: placement.Origin) Error!u8 {
    const valid = if (origin == .detection) value >= 1 and value <= 4 else value == 0;
    if (!valid) return error.InvalidEffect;
    return @intCast(value);
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Returns the placer id of a jail, list or import run name, creating it or taking back a retired row of the same name.
        pub fn placerId(self: *Store, kind: placement.PlacerKind, name: []const u8) Error!i64 {
            var row = try self.statement("INSERT INTO placer(kind,name) VALUES(?1,?2) ON CONFLICT(kind,name) DO UPDATE SET retired_seq=NULL RETURNING id;");
            defer row.deinit();
            try row.int(1, @backingInt(kind));
            try row.text(2, name);
            if (!try row.row()) return error.DatabaseFailure;
            const id = try row.signed(0);
            try row.done();
            return id;
        }

        // Holds: A placement takes the tracking slots of every jail in its scope in the same transaction.
        fn placeScope(self: *Store, id: i64, scope: Scope, encoded: []const u8) Error!void {
            {
                var row = try self.statement("INSERT INTO membership(scope,placement) VALUES(?1,?2);");
                defer row.deinit();
                try row.blob(1, encoded);
                try row.int(2, id);
                try row.done();
            }
            if (self.currentBanCounts().tracked == 0) return;
            var erase = try self.statement("DELETE FROM detection_evidence WHERE family=?1 AND subject BETWEEN ?2 AND ?3;");
            defer erase.deinit();
            const width: usize = if (scope.ipv4()) 4 else 16;
            var last = scope.addr;
            if (scope.range()) {
                const byte = scope.prefix / 8;
                last[byte] |= @as(u8, 0xff) >> @intCast(scope.prefix % 8);
                @memset(last[byte + 1 .. width], 0xff);
            }
            try erase.int(1, if (scope.ipv4()) 4 else 6);
            try erase.blob(2, scope.addr[0..width]);
            try erase.blob(3, last[0..width]);
            try erase.done();
            self.ban_delta.tracked -= self.api.changes(self.db);
        }

        // Does:  Writes one active placement with its membership, adds its claim to the scope's evidence and counts it in its hour.
        // Holds: Runs inside the caller's write transaction, so the placement and its claim commit together or not at all.
        pub fn placeActive(self: *Store, ban: ActiveBan, now_us: i64) Error!i64 {
            if (ban.deadline_us <= now_us or now_us < 0) return error.InvalidEffect;
            if (ban.flags.cut != (ban.cut_from_us != null)) return error.InvalidEffect;
            if (ban.cut_from_us) |cut| if (cut <= ban.deadline_us) return error.InvalidEffect;
            var encoded: [18]u8 = undefined;
            const scope = ban.scope.encode(&encoded);
            const id = id: {
                var row = try self.statement("INSERT INTO placement(state,origin,placer,scope,entries,strike,flags,placed_us,deadline_us,uid,cut_from_us) " ++
                    "VALUES(1,?1,?2,?3,1,?4,?5,?6,?7,?8,?9) RETURNING id;");
                defer row.deinit();
                try row.int(1, @backingInt(ban.origin));
                if (ban.placer) |placer| try row.int(2, placer);
                try row.blob(3, scope);
                try row.int(4, ban.strike);
                try row.int(5, @as(u8, @bitCast(ban.flags)));
                try row.int(6, now_us);
                try row.int(7, ban.deadline_us);
                if (ban.uid) |uid| try row.int(8, uid);
                if (ban.cut_from_us) |cut| try row.int(9, cut);
                if (!try row.row()) return error.DatabaseFailure;
                const id = try row.signed(0);
                try row.done();
                break :id id;
            };
            try placeScope(self, id, ban.scope, scope);
            {
                var row = try self.statement("INSERT INTO active_evidence(scope,wanted_rev,confirmed_rev,confirmed_present) VALUES(?1,1,0,0) " ++
                    "ON CONFLICT(scope) DO UPDATE SET wanted_rev=wanted_rev+1;");
                defer row.deinit();
                try row.blob(1, scope);
                try row.done();
            }
            try notePlacementHour(self, now_us, ban.placer);
            if (ban.match) |text| try history.writeMatch(self, id, scope, ban.placer orelse return error.InvalidEffect, text);
            self.noteScope(ban.scope);
            self.ban_delta.active += 1;
            return id;
        }

        // Does:  Writes one standing_pending placement with its membership and counts its hour; a range raises its family's wanted_gen.
        // Holds: Runs inside the caller's write transaction and adds the placement to the standing entries held once.
        pub fn placeStanding(self: *Store, ban: StandingBan, now_us: i64) Error!i64 {
            if (now_us < 0) return error.InvalidEffect;
            var encoded: [18]u8 = undefined;
            const scope = ban.scope.encode(&encoded);
            const id = id: {
                var row = try self.statement("INSERT INTO placement(state,origin,placer,scope,entries,strike,flags,placed_us,uid) VALUES(2,?1,?2,?3,1,?4,0,?5,?6) RETURNING id;");
                defer row.deinit();
                try row.int(1, @backingInt(ban.origin));
                if (ban.placer) |placer| try row.int(2, placer);
                try row.blob(3, scope);
                try row.int(4, ban.strike);
                try row.int(5, now_us);
                if (ban.uid) |uid| try row.int(6, uid);
                if (!try row.row()) return error.DatabaseFailure;
                const id = try row.signed(0);
                try row.done();
                break :id id;
            };
            try placeScope(self, id, ban.scope, scope);
            if (rangeSet(ban.scope)) |set| try raiseWantedGen(self, set);
            try notePlacementHour(self, now_us, ban.placer);
            if (ban.match) |text| try history.writeMatch(self, id, scope, ban.placer orelse return error.InvalidEffect, text);
            self.ban_delta.addSingles(ban.scope, 1, 1);
            return id;
        }

        // Does:  Raises the wanted_gen of a range or ignore set's evidence row and marks the raise, so the runtime queues the set's build.
        // Holds: Runs inside the caller's write transaction, the one that changes what the set must hold.
        pub fn raiseWantedGen(self: *Store, set: placement.StandingSet) Error!void {
            var row = try self.statement("UPDATE standing_evidence SET wanted_gen=wanted_gen+1 WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(set));
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            self.standing.raised = true;
        }

        // Does:  Moves one active placement to retiring with its decided end and gives its scope's evidence a new revision.
        // Holds: Runs inside the caller's write transaction and takes the placement from the active count once.
        pub fn retireActive(self: *Store, id: i64, scope: Scope, reason: placement.EndReason, now_us: i64) Error!void {
            {
                var row = try self.statement("UPDATE placement SET state=5,ended_us=?2,end_reason=?3 WHERE id=?1 AND state=1;");
                defer row.deinit();
                try row.int(1, id);
                try row.int(2, now_us);
                try row.int(3, @backingInt(reason));
                try row.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE active_evidence SET wanted_rev=wanted_rev+1 WHERE scope=?1;");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            self.ban_delta.active -= 1;
            self.noteScope(scope);
        }

        // Does:  Appends the record of a log-only decision: no placement and no strike, its id drawn from placement's sequence.
        pub fn appendLogOnly(self: *Store, placer: i64, scope: Scope, match: ?[]const u8, now_us: i64) Error!void {
            const id = try nextPlacementId(self);
            var encoded: [18]u8 = undefined;
            const seq = seq: {
                var row = try self.statement("INSERT INTO record(id,scope,origin,placer,strike,flags,entries,placed_us,term_s,end_s,end_reason) " ++
                    "VALUES(?1,?2,?3,?4,0,?5,1,?6,0,0,?7) RETURNING seq;");
                defer row.deinit();
                try row.int(1, id);
                try row.blob(2, scope.encode(&encoded));
                try row.int(3, @backingInt(placement.Origin.detection));
                try row.int(4, placer);
                try row.int(5, @as(u8, @bitCast(placement.Flags{ .log_only = true })));
                try row.int(6, now_us);
                try row.int(7, @backingInt(placement.EndReason.log_only));
                if (!try row.row()) return error.DatabaseFailure;
                const seq = try row.signed(0);
                try row.done();
                break :seq seq;
            };
            try noteRecordHour(self, seq, now_us);
            if (match) |text| try history.writeMatch(self, id, scope.encode(&encoded), placer, text);
        }

        // Why: SQLite gives an AUTOINCREMENT row an id above the sqlite_sequence entry, so an id drawn here is never reused (autoinc.html).
        pub fn nextPlacementId(self: *Store) Error!i64 {
            {
                var seed = try self.statement("INSERT INTO sqlite_sequence(name,seq) SELECT 'placement',0 WHERE NOT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='placement');");
                defer seed.deinit();
                try seed.done();
            }
            var row = try self.statement("UPDATE sqlite_sequence SET seq=seq+1 WHERE name='placement' RETURNING seq;");
            defer row.deinit();
            if (!try row.row()) return error.DatabaseFailure;
            const id = try row.signed(0);
            try row.done();
            if (id <= 0) return error.InvalidEffect;
            return id;
        }

        // Does:  Counts one single ban in the row of the hour it was placed in and of its placer.
        pub fn notePlacementHour(self: *Store, placed_us: i64, placer: ?i64) Error!void {
            var row = try self.statement("INSERT INTO ban_hours(hour,placer,placed,confirmed,confirm_ms,slowest_ms) VALUES(?1,?2,1,0,0,0) ON CONFLICT(hour,placer) DO UPDATE SET placed=placed+1;");
            defer row.deinit();
            try row.int(1, @divFloor(placed_us, us_per_hour));
            // Why: An AUTOINCREMENT id is at least 1, so 0 is the row of the bans no placer placed (autoinc.html).
            try row.int(2, placer orelse 0);
            try row.done();
        }

        // Does:  Keeps the first seq closed in each hour, the index a time takes into the journal.
        pub fn noteRecordHour(self: *Store, seq: i64, now_us: i64) Error!void {
            var row = try self.statement("INSERT INTO record_hours(hour,first_seq) VALUES(?1,?2) ON CONFLICT(hour) DO NOTHING;");
            defer row.deinit();
            try row.int(1, @divFloor(now_us, us_per_hour));
            try row.int(2, seq);
            try row.done();
        }

        // Holds: A retired name stays until the record appended by this close has left the head of the journal.
        pub fn noteRecordPlacer(self: *Store, placer: ?i64, seq: i64) Error!void {
            const id = placer orelse return;
            var row = try self.statement("UPDATE placer SET retired_seq=?2 WHERE id=?1 AND retired_seq IS NOT NULL;");
            defer row.deinit();
            try row.int(1, id);
            try row.int(2, seq);
            try row.done();
        }

        // Does:  Looks up a host in the live placements at an instant or in one list edition about to enter force.
        // Holds: Each prefix length is one membership probe of the scope containing the host, never a walk.
        pub fn covered(self: *Store, host: Scope, target: Coverage) Error!bool {
            var row = try self.statement(switch (target) {
                .live => "SELECT p.state,p.deadline_us FROM membership m LEFT JOIN placement p ON p.id=m.placement WHERE m.scope=?1;",
                .loading => "SELECT 1 FROM membership WHERE scope=?1 AND placement=?2;",
            });
            defer row.deinit();
            var prefix = host.prefix;
            while (true) : (prefix -= 1) {
                const scope = host.containing(prefix);
                if (target == .loading and target.loading.sets & setBit(scope.set) == 0) {
                    if (scope.range()) return false;
                    continue;
                }
                var encoded: [18]u8 = undefined;
                try row.blob(1, scope.encode(&encoded));
                if (target == .loading) try row.int(2, target.loading.edition);
                while (try row.row()) {
                    if (target == .loading) return true;
                    const state = try decodeEnum(placement.State, try row.optionalSigned(0) orelse return error.InvalidEffect);
                    switch (state) {
                        .standing_pending, .standing => return true,
                        .active => if ((try row.optionalSigned(1) orelse return error.InvalidEffect) > target.live) return true,
                        .loading, .retiring => {},
                    }
                }
                try row.reset();
                if (prefix == 0) return false;
                // Why: A host-only store can rule out all shorter prefixes with one seek in the membership key.
                if (target == .live and prefix == host.prefix) {
                    const kind = host.containing(prefix - 1).set;
                    var ranges = try self.statement("SELECT 1 FROM membership WHERE scope>=?1 AND scope<?2 LIMIT 1;");
                    defer ranges.deinit();
                    try ranges.blob(1, &.{@backingInt(kind)});
                    try ranges.blob(2, &.{@backingInt(kind) + 1});
                    if (!try ranges.row()) return false;
                }
            }
        }

        // Holds: The sole writer collects matches in read pages and deletes them before yielding to another writer.
        pub fn coveredRows(self: *Store, target: Coverage) Error!std.ArrayListUnmanaged(i64) {
            var ids = std.ArrayListUnmanaged(i64).empty;
            errdefer ids.deinit(self.allocator);
            const tracked = self.currentBanCounts().tracked;
            if (tracked < 0 or tracked > retry.max_pool_subjects) return error.InvalidRetryState;
            var left = tracked;
            var first: i64 = std.math.minInt(i64);
            while (left > 0) {
                try self.beginRead();
                errdefer self.rollback();
                var rows = try self.statement("SELECT rowid,family,subject,last_processed_us FROM detection_evidence WHERE rowid>=?1 ORDER BY rowid LIMIT ?2;");
                defer rows.deinit();
                try rows.int(1, first);
                try rows.int(2, count_page_rows);
                const before = left;
                while (try rows.row()) {
                    const id = try rows.signed(0);
                    const host = hostScope(try self.decodeRetrySubject(&rows, 1, 2));
                    // Why: An old count can predate a ban that expired while stopped, but conversion classified it at the upgrade instant.
                    const check: Coverage = switch (target) {
                        .live => |floor| .{ .live = @max(floor, try rows.signed(3)) },
                        .loading => target,
                    };
                    if (try covered(self, host, check)) try ids.append(self.allocator, id);
                    left -= 1;
                    if (left < 0) return error.InvalidRetryState;
                    if (left == 0) break;
                    first = std.math.add(i64, id, 1) catch return error.InvalidRetryState;
                    if (self.work_remaining < store.Limits.work_callbacks / 2) break;
                }
                if (left == before) return error.InvalidRetryState;
                try rows.reset();
                try self.commitTransaction();
            }
            return ids;
        }

        pub fn clearCoveredRows(self: *Store, ids: []const i64) Error!void {
            if (ids.len == 0) return;
            var erase = try self.statement("DELETE FROM detection_evidence WHERE rowid=?1;");
            defer erase.deinit();
            for (ids) |id| {
                try erase.int(1, id);
                try erase.done();
                if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
                self.ban_delta.tracked -= 1;
                try erase.reset();
            }
        }

        // Does:  Returns the counts as the open transaction leaves them: the committed counts with its own change added.
        pub fn currentBanCounts(self: *const Store) Counts {
            return self.ban_counts.plus(self.ban_delta);
        }

        // Does:  Restores the counts and removes partial counts left under placements by earlier writers.
        // Holds: Runs before intake and outside any transaction, so no open change is counted twice.
        pub fn readBanCounts(self: *Store) Error!void {
            var claims: [count_page_rows]ActiveClaim = undefined;
            var active: i64 = 0;
            var cursor: ?ClaimCursor = null;
            while (true) {
                const page = try activeClaimPage(self, cursor, &claims);
                active += @intCast(page.count);
                cursor = page.next orelse break;
            }
            var rows: [count_page_rows]ActiveRow = undefined;
            var after: ?Scope = null;
            while (true) {
                try self.beginRead();
                const read = read: {
                    errdefer self.rollback();
                    const read = try activePage(self, after, &rows);
                    try self.commitTransaction();
                    break :read read;
                };
                if (read < rows.len) break;
                after = rows[read - 1].scope;
            }
            const tracked = try self.integer("SELECT count(*) FROM detection_evidence;");
            if (tracked < 0) return error.DatabaseFailure;
            var held = Counts{ .active = active, .tracked = tracked };
            var after_id: i64 = 0;
            while (true) {
                try self.beginRead();
                const next = next: {
                    errdefer self.rollback();
                    const next = try standingHeldPage(self, after_id, &held);
                    try self.commitTransaction();
                    break :next next;
                };
                after_id = next orelse break;
            }
            self.ban_counts = held;
            self.ban_delta = .{};
            if (held.tracked != 0 and (held.active != 0 or held.standing != 0)) {
                const instant = try self.integer("SELECT coalesce(max(instant_us),0) FROM upgrade_state;");
                var ids = try coveredRows(self, .{ .live = instant });
                defer ids.deinit(self.allocator);
                if (ids.items.len != 0) {
                    try self.beginWrite();
                    errdefer self.rollback();
                    try clearCoveredRows(self, ids.items);
                    try self.commitTransaction();
                }
            }
        }

        // Does:  Adds one page of placements after the id to the standing counts; returns the last id read, null after the last page.
        // Holds: A page reads at most examine_rows rows of placement, whatever state they are in.
        fn standingHeldPage(self: *Store, after: i64, held: *Counts) Error!?i64 {
            var row = try self.statement("SELECT id,state,entries,scope FROM placement WHERE id>?1 ORDER BY id LIMIT ?2;");
            defer row.deinit();
            try row.int(1, after);
            try row.int(2, limits.examine_rows);
            var read: usize = 0;
            var last = after;
            while (try row.row()) {
                read += 1;
                last = try row.signed(0);
                const entries = try row.signed(2);
                if (entries < 0) return error.InvalidEffect;
                const state = try decodeEnum(placement.State, try row.signed(1));
                switch (state) {
                    .standing_pending, .standing, .loading => held.standing += entries,
                    .active, .retiring => {},
                }
                if (state == .standing_pending) held.pending += 1;
                if (state != .standing_pending and state != .standing) continue;
                const raw = try row.boundedBytes(3, 18);
                // Why: A list edition has no scope of its own, so its row cannot say which sets hold its entries.
                if (raw.len == 0) continue;
                const scope = Scope.decode(raw) catch return error.InvalidEffect;
                held.in_force[setIndex(scope.set)] += entries;
            }
            return if (read < limits.examine_rows) null else last;
        }

        const claim_columns = "SELECT p.id,p.state,p.origin,p.scope,p.strike,p.flags,p.placed_us,p.deadline_us,p.confirmed_us,p.promoted_us,c.kind,c.name ";

        // Does:  Reads one changed scope's active claims from the caller's transaction; null asks for the ordinary paged read.
        pub fn activeClaimsForScope(self: *Store, scope: Scope, out: []ActiveClaim) Error!?usize {
            var row = try self.statement(claim_columns ++ "FROM membership m JOIN placement p ON p.id=m.placement LEFT JOIN placer c ON c.id=p.placer " ++
                "WHERE m.scope=?1 AND " ++ active_claim ++ " LIMIT ?2;");
            defer row.deinit();
            var encoded: [18]u8 = undefined;
            try row.blob(1, scope.encode(&encoded));
            try row.int(2, @intCast(out.len + 1));
            var count: usize = 0;
            while (try row.row()) {
                if (count == out.len) return null;
                const state = try decodeEnum(placement.State, try row.signed(1));
                const claim = try decodeClaim(&row, state) orelse return error.InvalidEffect;
                if (!std.meta.eql(claim.scope, scope)) return error.InvalidEffect;
                out[count] = claim;
                count += 1;
            }
            return count;
        }

        // Does:  Reads active claims in placement_work order after the cursor, at most examine_rows rows; next is null after both states.
        // Holds: Every claim read is decoded and validated, so a malformed one is refused by any page that passes it.
        pub fn activeClaimPage(self: *Store, after: ?ClaimCursor, out: []ActiveClaim) Error!ClaimPage {
            if (out.len == 0) return error.InvalidEffect;
            var cursor = after orelse ClaimCursor{ .state = .active, .id = 0 };
            var count: usize = 0;
            var examined: usize = 0;
            try self.beginRead();
            errdefer self.rollback();
            const next: ?ClaimCursor = next: {
                // Why: SQLite uses a partial index only where the WHERE clause implies the index's own, which a bound state cannot show.
                var row = try self.statement(claim_columns ++
                    "FROM placement p INDEXED BY placement_work LEFT JOIN placer c ON c.id=p.placer WHERE p.state<>3 AND p.state=?1 AND p.id>?2 ORDER BY p.id LIMIT ?3;");
                defer row.deinit();
                while (true) {
                    const limit = @min(out.len - count, limits.examine_rows - examined);
                    try row.int(1, @backingInt(cursor.state));
                    try row.int(2, cursor.id);
                    try row.int(3, @intCast(limit));
                    var read: usize = 0;
                    while (try row.row()) {
                        read += 1;
                        cursor.id = try row.signed(0);
                        out[count] = try decodeClaim(&row, cursor.state) orelse continue;
                        count += 1;
                    }
                    try row.reset();
                    examined += read;
                    if (read == limit) {
                        if (count == out.len or examined == limits.examine_rows) break :next cursor;
                    } else if (cursor.state == .active) {
                        cursor = .{ .state = .standing_pending, .id = 0 };
                    } else break :next null;
                }
            };
            try self.commitTransaction();
            return .{ .count = count, .next = next };
        }

        // Does:  Decodes one placement_work row of the given state as an active claim; null for a standing placement that is not one.
        fn decodeClaim(row: *store.Stmt, state: placement.State) Error!?ActiveClaim {
            if (try decodeEnum(placement.State, try row.signed(1)) != state) return error.InvalidEffect;
            const promoted_us = try row.optionalSigned(9);
            // Why: A standing placement claims no active entry until promoted, and its own reader validates it.
            if (state == .standing_pending and promoted_us == null) return null;
            const origin = try decodeEnum(placement.Origin, try row.signed(2));
            const scope = Scope.decode(try row.bytes(3)) catch return error.InvalidEffect;
            const strike = try decodeStrike(try row.signed(4), origin);
            const flags = try decodeFlags(try row.signed(5), false);
            const placed_us = try row.signed(6);
            const deadline_us = try row.optionalSigned(7);
            if (placed_us < 0 or (state == .active and (deadline_us == null or promoted_us != null))) return error.InvalidEffect;
            for ([_]?i64{ try row.optionalSigned(8), promoted_us }) |at| if (at) |value| if (value < placed_us) return error.InvalidEffect;
            if (deadline_us) |at| if (at <= placed_us) return error.InvalidEffect;
            const kind = try decodeEnum(placement.PlacerKind, try row.optionalSigned(10) orelse return error.InvalidEffect);
            const placed_by: placement.PlacerKind = switch (origin) {
                .detection, .operator, .config => .jail,
                .import => .import_run,
                .list => return error.InvalidEffect,
            };
            if (kind != placed_by) return error.InvalidEffect;
            return .{
                .id = try row.signed(0),
                .origin = origin,
                .jail = if (kind == .jail) (detection.Name.init(try row.bytes(11)) catch return error.InvalidEffect) else null,
                .scope = scope,
                .strike = strike,
                .flags = flags,
                .deadline_us = deadline_us,
            };
        }

        // Does:  Applies a kernel answer sent for the scope's current wanted revision, deleting the row when absent; false if none settles.
        // Holds: An answer for an older revision changes no row, so a late answer never overwrites a newer wanted state.
        pub fn confirmActive(self: *Store, scope: Scope, rev: i64, answer: Answer, now_us: i64) Error!bool {
            var encoded: [18]u8 = undefined;
            const key = scope.encode(&encoded);
            {
                var row = try self.statement("UPDATE active_evidence SET confirmed_rev=?2,confirmed_present=?3,confirmed_deadline_us=?4,confirmed_us=?5 " ++
                    "WHERE scope=?1 AND wanted_rev=?2;");
                defer row.deinit();
                try row.blob(1, key);
                try row.int(2, rev);
                try row.int(3, @intFromBool(answer == .present));
                if (answer == .present) if (answer.present) |deadline| try row.int(4, deadline);
                try row.int(5, now_us);
                try row.done();
            }
            if (self.api.changes(self.db) == 0) return false;
            while (try closeOne(self, key, .retired, if (answer == .absent) now_us else null, now_us)) {}
            if (answer == .absent) {
                var row = try self.statement("DELETE FROM active_evidence WHERE scope=?1 AND NOT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement " ++
                    "WHERE m.scope=?1 AND " ++ active_claim ++ ");");
                defer row.deinit();
                try row.blob(1, key);
                try row.done();
                // Why: Absence is sent only for a revision with no claim, so a claim found here is a claim no revision recorded.
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
                return true;
            }
            var row = try self.statement("UPDATE placement SET confirmed_us=?2 WHERE confirmed_us IS NULL AND state=1 AND id IN (SELECT placement FROM membership WHERE scope=?1) " ++
                "RETURNING placed_us,coalesce(placer,0);");
            defer row.deinit();
            try row.blob(1, key);
            try row.int(2, now_us);
            // Why: The row is the one that counted the ban, so a confirmation adds no row and counts nowhere once retention took it.
            var hour = try self.statement("UPDATE ban_hours SET confirmed=confirmed+1,confirm_ms=confirm_ms+?3,slowest_ms=max(slowest_ms,?3) WHERE hour=?1 AND placer=?2;");
            defer hour.deinit();
            while (try row.row()) {
                const placed_us = try row.signed(0);
                try hour.int(1, @divFloor(placed_us, us_per_hour));
                try hour.int(2, try row.signed(1));
                // Why: The wall clock can step back after the decision, and a time under zero would lower the hour's total.
                try hour.int(3, @max(0, @divFloor(now_us -| placed_us, 1_000)));
                try hour.done();
                try hour.reset();
                self.ban_delta.confirmed +|= 1;
            }
            return true;
        }

        // Does:  Reads a page of active evidence in scope order after the given scope, each with the state its active claims derive.
        pub fn activePage(self: *Store, after: ?Scope, out: []ActiveRow) Error!usize {
            if (out.len == 0 or out.len > active_page_rows) return error.InvalidEffect;
            var row = try self.statement("SELECT e.scope,e.wanted_rev,e.confirmed_rev,e.confirmed_present,m.placement,p.state,p.deadline_us,p.promoted_us " ++
                "FROM (SELECT scope,wanted_rev,confirmed_rev,confirmed_present FROM active_evidence WHERE scope>coalesce(?1,x'') ORDER BY scope LIMIT ?2) e " ++
                "LEFT JOIN membership m ON m.scope=e.scope LEFT JOIN placement p ON p.id=m.placement ORDER BY e.scope;");
            defer row.deinit();
            var encoded: [18]u8 = undefined;
            if (after) |scope| try row.blob(1, scope.encode(&encoded));
            try row.int(2, @intCast(out.len));
            return readActive(&row, out);
        }

        // Does:  Reads one scope's active evidence with the state its active claims derive; null when the scope has no row.
        pub fn activeScope(self: *Store, scope: Scope) Error!?ActiveRow {
            var row = try self.statement("SELECT e.scope,e.wanted_rev,e.confirmed_rev,e.confirmed_present,m.placement,p.state,p.deadline_us,p.promoted_us " ++
                "FROM active_evidence e LEFT JOIN membership m ON m.scope=e.scope LEFT JOIN placement p ON p.id=m.placement WHERE e.scope=?1;");
            defer row.deinit();
            var encoded: [18]u8 = undefined;
            try row.blob(1, scope.encode(&encoded));
            var out: [1]ActiveRow = undefined;
            return if (try readActive(&row, &out) == 0) null else out[0];
        }

        // Holds: Rows arrive grouped by scope; each scope yields one row, and a membership naming no placement is refused.
        fn readActive(row: *store.Stmt, out: []ActiveRow) Error!usize {
            var count: usize = 0;
            while (try row.row()) {
                const raw = try row.boundedBytes(0, 18);
                const scope = Scope.decode(raw) catch return error.InvalidEffect;
                if (count == 0 or !std.meta.eql(out[count - 1].scope, scope)) {
                    if (count == out.len) return error.InvalidEffect;
                    const wanted_rev = try row.signed(1);
                    const confirmed_rev = try row.signed(2);
                    const present = try row.signed(3);
                    if (wanted_rev < 1 or confirmed_rev < 0 or confirmed_rev > wanted_rev or (present != 0 and present != 1)) return error.InvalidEffect;
                    out[count] = .{ .scope = scope, .wanted_rev = wanted_rev, .confirmed_rev = confirmed_rev, .wanted = .absent, .due_us = null, .promoted = false };
                    count += 1;
                }
                if (try row.optionalSigned(4) == null) continue;
                const state = try decodeEnum(placement.State, try row.optionalSigned(5) orelse return error.InvalidEffect);
                const deadline = try row.optionalSigned(6);
                const claim = &out[count - 1];
                switch (state) {
                    .active => {
                        const at = deadline orelse return error.InvalidEffect;
                        if (at <= 0) return error.InvalidEffect;
                        claim.due_us = if (claim.due_us) |prior| @min(prior, at) else at;
                    },
                    .standing_pending => {
                        if (try row.optionalSigned(7) == null) continue;
                        claim.promoted = true;
                    },
                    .standing, .loading, .retiring => continue,
                }
                claim.wanted = switch (claim.wanted) {
                    .absent => .{ .present = deadline },
                    .present => |held| .{ .present = if (held == null or deadline == null) null else @max(held.?, deadline.?) },
                };
            }
            return count;
        }

        // Does:  Closes the due active placements of each scope in one commit: a record each, the open rows gone, the evidence settled.
        // Holds: A scope whose entry was seen gone and that keeps no claim loses its evidence row; any other closed scope gains a revision.
        pub fn closeExpired(self: *Store, items: []const Expiry, now_us: i64) Error!usize {
            if (items.len == 0 or items.len > limits.expiry_group) return error.InvalidEffect;
            try self.beginWrite();
            errdefer self.rollback();
            var closed: usize = 0;
            for (items) |item| {
                var encoded: [18]u8 = undefined;
                const key = item.scope.encode(&encoded);
                var scope_closed: usize = 0;
                while (try closeOne(self, key, .{ .due = now_us }, item.gone_us, now_us)) scope_closed += 1;
                if (scope_closed == 0) continue;
                closed += scope_closed;
                self.noteScope(item.scope);
                const kept = kept: {
                    var row = try self.statement("SELECT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND " ++ active_claim ++ ");");
                    defer row.deinit();
                    try row.blob(1, key);
                    if (!try row.row()) return error.DatabaseFailure;
                    break :kept try row.signed(0) != 0;
                };
                // Why: The evidence row leaves with the entry, and its answer is the only close a retired placement of the scope waits for.
                if (!kept and item.gone_us != null) while (try closeOne(self, key, .retired, item.gone_us, now_us)) {};
                // Why: A scope left with no claim and no observed absence still owes its release, so its row stays with a new revision.
                var row = try self.statement(if (!kept and item.gone_us != null)
                    "DELETE FROM active_evidence WHERE scope=?1;"
                else
                    "UPDATE active_evidence SET wanted_rev=wanted_rev+1 WHERE scope=?1;");
                defer row.deinit();
                try row.blob(1, key);
                try row.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            try self.commitEffectTransaction(self.noted_count != 0 or self.noted_ambiguous);
            return closed;
        }

        // Does:  Closes one placement of the scope that the close takes: its record appended, its placement and membership rows deleted.
        // Holds: A retired placement left the active count when it retired, so only a due one is taken from the count here.
        fn closeOne(self: *Store, key: []const u8, close: Close, gone_us: ?i64, now_us: i64) Error!bool {
            const columns = "SELECT p.id,p.origin,p.placer,p.strike,p.flags,p.placed_us,p.deadline_us,p.cut_from_us,p.confirmed_us,p.uid,p.ended_us,p.end_reason " ++
                "FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND ";
            var row = try self.statement(switch (close) {
                .due => columns ++ "p.state=1 AND p.deadline_us<=?2 ORDER BY p.id LIMIT 1;",
                .retired => columns ++ "p.state=5 AND p.promoted_us IS NULL AND (p.deadline_us IS NOT NULL OR p.end_reason=12) ORDER BY p.id LIMIT 1;",
            });
            defer row.deinit();
            try row.blob(1, key);
            if (close == .due) try row.int(2, close.due);
            if (!try row.row()) return false;
            const id = try row.signed(0);
            const origin = try decodeEnum(placement.Origin, try row.signed(1));
            const placer = try row.optionalSigned(2);
            const strike = try decodeStrike(try row.signed(3), origin);
            const flags = try decodeFlags(try row.signed(4), false);
            const placed_us = try row.signed(5);
            const deadline_us = try row.optionalSigned(6);
            const cut_from_us = try row.optionalSigned(7);
            const confirmed_us = try row.optionalSigned(8);
            const uid = try row.optionalSigned(9);
            const ended_us = try row.optionalSigned(10);
            const reason = try row.optionalSigned(11);
            try row.done();
            const end_us, const end_reason = switch (close) {
                .due => .{ deadline_us orelse return error.InvalidEffect, placement.EndReason.expired },
                .retired => .{
                    ended_us orelse return error.InvalidEffect,
                    try decodeEnum(placement.EndReason, reason orelse return error.InvalidEffect),
                },
            };
            if (placed_us < 0 or end_us < placed_us) return error.InvalidEffect;
            if (deadline_us) |deadline| if (deadline <= placed_us) return error.InvalidEffect;
            if (cut_from_us) |cut| if (cut <= (deadline_us orelse return error.InvalidEffect)) return error.InvalidEffect;
            if (confirmed_us) |at| if (at < placed_us) return error.InvalidEffect;
            if (gone_us) |at| if (at < placed_us) return error.InvalidEffect;
            const seq = seq: {
                var record = try self.statement("INSERT INTO record(id,scope,origin,placer,strike,flags,entries,uid,placed_us,confirm_ms,term_s,cut_s,end_s,release_s,end_reason) " ++
                    "VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8,?9,?10,?11,?12,?13,?14) RETURNING seq;");
                defer record.deinit();
                try record.int(1, id);
                try record.blob(2, key);
                try record.int(3, @backingInt(origin));
                if (placer) |value| try record.int(4, value);
                try record.int(5, strike);
                try record.int(6, @as(u8, @bitCast(flags)));
                if (uid) |value| try record.int(7, value);
                try record.int(8, placed_us);
                if (confirmed_us) |at| try record.int(9, @divFloor(at - placed_us, 1_000));
                if (deadline_us) |deadline| try record.int(10, @divFloor(deadline - placed_us, us_per_s));
                if (cut_from_us) |cut| try record.int(11, @divFloor(cut - placed_us, us_per_s));
                try record.int(12, @divFloor(end_us - placed_us, us_per_s));
                if (gone_us) |at| try record.int(13, @divFloor(at - placed_us, us_per_s));
                try record.int(14, @backingInt(end_reason));
                if (!try record.row()) return error.DatabaseFailure;
                const seq = try record.signed(0);
                try record.done();
                break :seq seq;
            };
            try noteRecordHour(self, seq, now_us);
            try noteRecordPlacer(self, placer, seq);
            {
                var gone = try self.statement("DELETE FROM membership WHERE scope=?1 AND placement=?2;");
                defer gone.deinit();
                try gone.blob(1, key);
                try gone.int(2, id);
                try gone.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            var gone = try self.statement("DELETE FROM placement WHERE id=?1;");
            defer gone.deinit();
            try gone.int(1, id);
            try gone.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            if (close == .due) self.ban_delta.active -= 1;
            return true;
        }

        // Does:  Reads an address's strike: its open detection placement's, else its last strike-bearing record's inside the window.
        // Holds: A forgiven row and a record ended over strike_window_s ago count 0; a forgiven open placement is never passed over.
        pub fn strikeCount(self: *Store, host: Scope, now_us: i64) Error!Strike {
            var encoded: [18]u8 = undefined;
            const key = host.encode(&encoded);
            {
                var row = try self.statement("SELECT p.strike,p.flags,p.state FROM membership m JOIN placement p ON p.id=m.placement " ++
                    "WHERE m.scope=?1 AND p.origin=1 ORDER BY m.placement DESC LIMIT 1;");
                defer row.deinit();
                try row.blob(1, key);
                if (try row.row()) {
                    _ = try decodeEnum(placement.State, try row.signed(2));
                    const strike = try decodeStrike(try row.signed(0), .detection);
                    const flags = try decodeFlags(try row.signed(1), false);
                    return .{ .count = if (flags.forgiven) 0 else strike, .ended_us = null };
                }
            }
            var row = try self.statement("SELECT strike,flags,origin,placed_us,end_s,end_reason FROM record " ++
                "WHERE scope=?1 AND end_reason<>11 AND strike>0 ORDER BY seq DESC LIMIT 1;");
            defer row.deinit();
            try row.blob(1, key);
            if (!try row.row()) return .{ .count = 0, .ended_us = null };
            _ = try decodeEnum(placement.EndReason, try row.signed(5));
            const strike = try decodeStrike(try row.signed(0), try decodeEnum(placement.Origin, try row.signed(2)));
            const flags = try decodeFlags(try row.signed(1), true);
            const end_s = try row.signed(4);
            if (end_s < 0) return error.InvalidEffect;
            const ended_us = std.math.add(i64, try row.signed(3), std.math.mul(i64, end_s, us_per_s) catch return error.InvalidEffect) catch return error.InvalidEffect;
            if (flags.forgiven or now_us -| ended_us > limits.strike_window_s * us_per_s) return .{ .count = 0, .ended_us = null };
            return .{ .count = strike, .ended_us = ended_us };
        }
    };
}
