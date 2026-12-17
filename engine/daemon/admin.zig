// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Parses admin_v1 requests, hands each to the worker, executes it there and renders the outcome after store and kernel readback.
// Holds: One request is in flight from staging to reply; no step on the event loop waits for the worker.

const std = @import("std");
const shared = @import("shared");
const effect = @import("../effect/effect.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const durable = @import("../store/store.zig");
const audit = @import("../platform/audit.zig");
const ban_origin = @import("../effect/ban_origin.zig");
const ban_scope = @import("../ban/scope.zig");
const ban_placement = @import("../ban/placement.zig");
const query_history = @import("query_history.zig");
const query_status = @import("query_status.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const ban_limits = @import("../ban/limits.zig");
const source_repair = @import("../store/source_repair.zig");
const ipc = @import("../net/ipc.zig");
const daemon = @import("daemon.zig");
const Jail = daemon.Jail;
const AdminReadback = enum { pending, uncertain, coherent };

pub fn adminReadback(effect_health: effect_runtime.Health, cached_epoch: ?u64, store_epoch: u64) AdminReadback {
    if (effect_health.uncertain) return .uncertain;
    if (effect_health.ready and cached_epoch != null and cached_epoch.? == store_epoch) return .coherent;
    return .pending;
}

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const AdminOutcomeView = Coordinator.AdminOutcomeView;
        const AdminRequest = Coordinator.AdminRequest;
        const IgnoreEntryState = Coordinator.IgnoreEntryState;
        const IgnoreWork = Coordinator.IgnoreWork;
        const formatListSubject = Coordinator.formatListSubject;
        const ignoreCell = Coordinator.ignoreCell;
        const ignoreSourceText = Coordinator.ignoreSourceText;
        const monotonic = Coordinator.monotonic;
        const setJailPaused = Coordinator.setJailPaused;
        const stopRequested = Coordinator.stopRequested;
        pub const max_listed_bans = 256;
        const ignore_unban_wait_ms: u64 = 4000;
        // Does:  Renders the records an unban or release ended and up to 8 still covering its target, and counts all of them, in one read.
        fn unbanRecordsJson(self: *Coordinator, target: ban_scope.Scope, reason: ban_placement.EndReason, now_us: i64, retired: u32, remaining_total: *u64) ![]u8 {
            const released = try self.allocator.alloc(durable.Store.record_reads.Record, retired);
            defer self.allocator.free(released);
            // Why: The reply lists at most 8 of the placements that still cover its target, with remaining_total counting them all.
            var remaining: [8]durable.Store.record_reads.Record = undefined;
            const counts = try self.store.unbanRecords(target, reason, now_us, released, &remaining);
            remaining_total.* = counts.total;
            var bytes: std.Io.Writer.Allocating = .init(self.allocator);
            errdefer bytes.deinit();
            var out: std.json.Stringify = .{ .writer = &bytes.writer };
            try out.beginObject();
            try out.objectField(if (retired == 0) "covering" else "released");
            try out.beginArray();
            for (released[0..counts.released]) |record| try query_history.writeRecord(&out, record, null, false);
            if (retired == 0) for (remaining[0..counts.remaining]) |record| try query_history.writeRecord(&out, record, null, false);
            try out.endArray();
            if (retired != 0) {
                try out.objectField("remaining");
                try out.beginArray();
                for (remaining[0..counts.remaining]) |record| try query_history.writeRecord(&out, record, null, false);
                try out.endArray();
            }
            try out.endObject();
            return spliceKeys(self, try bytes.toOwnedSlice());
        }
        // Does:  Renders a standing placement as the reply's record key; null when the placement is gone.
        fn placementRecordJson(self: *Coordinator, id: i64) ![]u8 {
            var bytes: std.Io.Writer.Allocating = .init(self.allocator);
            errdefer bytes.deinit();
            var out: std.json.Stringify = .{ .writer = &bytes.writer };
            try out.beginObject();
            try out.objectField("record");
            if (try self.store.placementRecord(id)) |record| try query_history.writeRecord(&out, record, null, false) else try out.write(null);
            try out.endObject();
            return spliceKeys(self, try bytes.toOwnedSlice());
        }
        fn spliceKeys(self: *Coordinator, object: []u8) ![]u8 {
            defer self.allocator.free(object);
            // Why: The reply splices these keys into its own object, so the braces of this one are dropped.
            return self.allocator.dupe(u8, object[1 .. object.len - 1]);
        }
        pub fn freeAdminRequest(self: *Coordinator, request: *AdminRequest) void {
            if (request.ignore) |ignore_state| self.allocator.destroy(ignore_state);
            if (request.unban_records) |bytes| self.allocator.free(bytes);
            self.allocator.destroy(request);
        }
        // Holds: The worker never touches the request after this, since the event loop may free it as soon as the mutex is released.
        pub fn completeAdmin(self: *Coordinator, request: *AdminRequest, outcome: AdminOutcomeView) void {
            std.log.info("native admin: kind={s} outcome={s} request={s}", .{ @tagName(outcome.kind), @tagName(outcome.outcome), &std.fmt.bytesToHex(request.request_id, .lower) });
            self.mutex.lockUncancelable(shared.runtime.io());
            request.phase = .{ .done = outcome };
            self.mutex.unlock(shared.runtime.io());
            self.wakeLoop();
        }
        const OwnerView = union(enum) { published, wait, missing: anyerror };
        // Does:  Publishes the owner view that list reads after an owner change and says whether a reply describing it may leave now.
        // Holds: published only once the view includes every committed owner change; wait only while the request's deadline has not passed.
        pub fn publishChangedOwners(self: *Coordinator, request: *const AdminRequest) OwnerView {
            // Why: A log-only daemon keeps no owner view; list reads each jail's own decisions instead.
            if (self.effects == null) return .published;
            const cause: anyerror = cause: {
                self.publishOwners() catch |failure| break :cause failure;
                if (self.owner_rebuild != null or self.owner_publication_pending) break :cause error.EffectReconciliationRequired;
                return .published;
            };
            const transient = cause == error.StaleEffect or cause == error.EffectReconciliationRequired;
            if (transient and monotonic(self) < request.deadline_ms) return .wait;
            if (!transient) recoverAdminStorageIfNeeded(self, cause);
            std.log.warn("native admin: kind={s} owner view not published: {s}", .{ @tagName(request.kind), @errorName(cause) });
            return .{ .missing = cause };
        }
        pub fn ownerViewMissing(view: AdminOutcomeView, cause: anyerror) AdminOutcomeView {
            return (view.withOutcome(.partial)).withReason("committed and confirmed in the kernel; the owner list was not updated: {s}; run list to check", .{@errorName(cause)});
        }
        // Holds: When the outcome row cannot be recorded the reply is uncertain, never the outcome that failed to record.
        pub fn adminDetail(self: *Coordinator, request: *AdminRequest, view: AdminOutcomeView, state: ?durable.Store.JailAdminState) AdminOutcomeView {
            var out = view;
            out.generation = self.published_generation;
            const now = self.clock.wallUs();
            const revision = self.store.finishAdminRequest(.{ .request_id = request.request_id, .kind = request.kind, .subject = request.jailName(), .outcome = view.outcome, .generation = self.published_generation, .committed_us = @max(0, now), .detail = view.reason.slice(), .admission_revision = request.expected_revision }, state) catch |err| {
                recoverAdminStorageIfNeeded(self, err);
                std.log.err("native admin: outcome {s} could not be recorded: {s}", .{ @tagName(view.outcome), @errorName(err) });
                return (out.withOutcome(.uncertain)).withReason("{s} outcome not recorded: {s}; inspect before retrying", .{ @tagName(view.outcome), @errorName(err) });
            };
            self.mutex.lockUncancelable(shared.runtime.io());
            self.published_revision = revision;
            self.mutex.unlock(shared.runtime.io());
            out.mutation_revision = revision;
            return out;
        }
        fn recoverAdminStorageIfNeeded(self: *Coordinator, failure: anyerror) void {
            if (!self.store.reopen_required and self.store.rollback_error_code == null and self.store.api.get_autocommit(self.store.db) != 0) return;
            self.gate.failed(failure, .{ .sqlite_code = self.store.last_error_code, .rollback_code = self.store.rollback_error_code, .reopen_required = true });
        }
        pub fn adminScope(self: *Coordinator, request: *AdminRequest) !ban_scope.Scope {
            const host = hostScope(request.address orelse return error.AdminAddressRequired);
            const prefix = request.prefix orelse return host;
            const manager = self.effects orelse return error.AdminEnforcementRequired;
            if (manager.installation.backend == .iptables) return error.AdminNetworkScopeUnsupported;
            if (prefix > host.prefix) return error.InvalidSubject;
            const scope = host.containing(prefix);
            if (!std.mem.eql(u8, &scope.addr, &host.addr)) return error.NonCanonicalNetwork;
            return scope;
        }
        pub fn executeAdmin(self: *Coordinator, request: *AdminRequest) void {
            const was_clean = self.storeClean();
            const outcome = executeAdminInner(self, request) catch |err| blk: {
                if (request.mutation_committed) {
                    if (request.kind == .group_disable) break :blk disableAcceptedView(self, request, err);
                    const failed = switch (request.kind) {
                        .migration_activate => (AdminOutcomeView{ .outcome = .partial, .kind = request.kind, .generation = self.published_generation }).withReason(
                            "migration owner activation committed before {s}; inspect state before retrying",
                            .{@errorName(err)},
                        ),
                        else => (AdminOutcomeView{
                            .outcome = .partial,
                            .kind = request.kind,
                            .generation = self.published_generation,
                        }).withReason("mutation committed before {s}; inspect state before retrying", .{@errorName(err)}),
                    };
                    if (request.pending_state) |state| if (self.findJail(state.jail)) |jail| {
                        setJailPaused(jail, !state.enabled or state.paused);
                        self.mutex.lockUncancelable(shared.runtime.io());
                        jail.admin_paused = state.paused;
                        jail.admin_enabled = state.enabled;
                        self.mutex.unlock(shared.runtime.io());
                    };
                    break :blk self.adminDetail(request, failed, request.pending_state);
                }
                // Why: A failed commit or rollback leaves the store flagged for reopen, so whether the change landed is unknown.
                if (was_clean and !self.storeClean()) {
                    recoverAdminStorageIfNeeded(self, err);
                    break :blk (AdminOutcomeView{ .outcome = .uncertain, .kind = request.kind, .generation = self.published_generation }).withReason(
                        "commit result uncertain after {s}; storage reopens before the next change; inspect status before retrying",
                        .{@errorName(err)},
                    );
                }
                if (err == error.StorageCapacity) break :blk (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind, .generation = self.published_generation }).withReason(
                    "state file at capacity (StorageCapacity); nothing was recorded; retry when fail2zig status shows intake open",
                    .{},
                );
                break :blk (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind, .generation = self.published_generation }).withReason("{s}", .{@errorName(err)});
            };
            if (outcome) |view| self.completeAdmin(request, view);
        }
        // Holds: A null outcome leaves the request with the worker for settlement on its next turn.
        fn executeAdminInner(self: *Coordinator, request: *AdminRequest) !?AdminOutcomeView {
            const kind = request.kind;
            const base = AdminOutcomeView{ .outcome = .applied, .kind = kind, .generation = self.published_generation };
            if (kind == .firewall_withdraw) return self.withdrawFirewall(request);
            // Why: A replayed disable is answered from its record ahead of the storage gate, so it reads back while mutations are refused.
            if (kind == .group_disable) {
                if (!self.store_open or self.store.reopen_required) return base.withOutcome(.uncertain).withReason(
                    "storage is unavailable; recorded disable outcome cannot be read; inspect status before retrying",
                    .{},
                );
                const admitted = self.store.admitAdminRequest(request.request_id, request.expected_revision) catch |failure| switch (failure) {
                    error.StaleAdminRevision, error.InvalidAdminRequest => return failure,
                    else => return base.withOutcome(.uncertain).withReason("disable outcome could not be read: {s}; inspect status before retrying", .{@errorName(failure)}),
                };
                switch (admitted) {
                    .replayed => |prior| return disableReplayView(self, prior),
                    .fresh => {},
                }
            }
            const ignore_kind = kind == .ignore_add or kind == .ignore_remove;
            if (ignore_kind) {
                const ignore_state = try self.allocator.create(IgnoreWork);
                ignore_state.* = .{};
                request.ignore = ignore_state;
            }
            self.gate.admitMutation() catch |failure| {
                if (kind == .repair_source and self.gate.rebuilding() and self.storeClean()) return try replayRepair(self, request, base);
                if (!ignore_kind) return failure;
                const cause = if (self.gate.snapshot().last_failure) |last| @errorName(last.cause) else @errorName(failure);
                return base.withOutcome(.rejected).withReason("storage is not accepting changes ({s}); retry when fail2zig status shows storage healthy", .{cause});
            };
            switch (if (kind == .group_disable) @as(durable.Store.AdminAdmission, .fresh) else try self.store.admitAdminRequest(request.request_id, request.expected_revision)) {
                .replayed => |prior| return .{ .outcome = prior.outcome, .kind = prior.kind, .generation = self.published_generation, .mutation_revision = prior.mutation_revision },
                .fresh => {},
            }
            if (!std.mem.eql(u8, &request.expected_generation, &self.published_generation)) return self.adminDetail(
                request,
                base.withOutcome(.rejected).withReason("stale generation; reload happened", .{}),
                null,
            );
            const now = self.clock.wallUs();
            switch (kind) {
                .setting_batch => return self.adminDetail(
                    request,
                    (AdminOutcomeView{ .outcome = .rejected, .kind = kind }).withReason("runtime-only settings are not supported; edit the configuration and reload", .{}),
                    null,
                ),
                .repair_source => return try self.executeRepairSource(request, base, now),
                .ignore_add => return self.executeIgnoreAdd(request),
                .ignore_remove => return try self.executeIgnoreRemove(request),
                .group_enable, .group_disable, .group_pause, .group_resume => {
                    const jail = self.findJail(request.jailName()) orelse return self.adminDetail(
                        request,
                        (AdminOutcomeView{ .outcome = .absent, .kind = kind }).withReason("unknown jail", .{}),
                        null,
                    );
                    if (jail.retiring and (kind == .group_enable or kind == .group_resume)) return self.adminDetail(
                        request,
                        base.withOutcome(.rejected).withReason("jail retirement in progress; retry after completion", .{}),
                        null,
                    );
                    var state = durable.Store.JailAdminState{
                        .jail = jail.name,
                        .enabled = true,
                        .paused = false,
                        .generation = self.published_generation,
                        .changed_us = @max(0, now),
                        .request_id = request.request_id,
                    };
                    var existing: durable.Store.JailAdminState = undefined;
                    if (try self.store.jailAdminState(jail.name, &existing)) {
                        state.enabled = existing.enabled;
                        state.paused = existing.paused;
                        if (!existing.enabled and (kind == .group_pause or kind == .group_resume)) state.request_id = existing.request_id;
                    }
                    switch (kind) {
                        .group_pause => state.paused = true,
                        .group_resume => state.paused = false,
                        .group_enable => {
                            state.enabled = true;
                            state.paused = false;
                        },
                        .group_disable => {
                            state.enabled = false;
                            state.paused = true;
                            const partial = base.withOutcome(.partial).withReason(
                                "jail disabled; owner releases continue automatically, including after restart; enabling cancels remaining releases",
                                .{},
                            );
                            const revision = self.store.finishAdminRequest(.{ .request_id = request.request_id, .kind = kind, .subject = jail.name, .outcome = .partial, .generation = self.published_generation, .committed_us = @max(0, now), .detail = partial.reason.slice(), .admission_revision = request.expected_revision }, state) catch |failure| {
                                recoverAdminStorageIfNeeded(self, failure);
                                return base.withOutcome(.uncertain).withReason("disable acceptance not confirmed: {s}; inspect status and replay the same request", .{@errorName(failure)});
                            };
                            request.mutation_committed = true;
                            request.disable_revision = revision;
                            jail.disable_progress = .{ .request_id = request.request_id };
                            setJailPaused(jail, true);
                            request.deadline_ms = monotonic(self) + 2000;
                            self.mutex.lockUncancelable(shared.runtime.io());
                            self.published_revision = revision;
                            jail.admin_enabled = false;
                            jail.admin_paused = true;
                            jail.disable_cleanup_pending = true;
                            self.mutex.unlock(shared.runtime.io());
                            return null;
                        },
                        else => unreachable,
                    }
                    const view = self.adminDetail(request, base, state);
                    if (view.outcome != .applied) return view;
                    setJailPaused(jail, !state.enabled or state.paused);
                    if (state.enabled) jail.disable_progress = null;
                    // Why: A disable retired the jail's configured bans, so enabling it places its banip list again.
                    if (kind == .group_enable) jail.banlist_pending = true;
                    self.mutex.lockUncancelable(shared.runtime.io());
                    jail.admin_paused = state.paused;
                    jail.admin_enabled = state.enabled;
                    if (state.enabled) jail.disable_cleanup_pending = false;
                    self.mutex.unlock(shared.runtime.io());
                    return view;
                },
                .ban => {
                    const jail = self.findJail(request.jailName()) orelse return self.adminDetail(
                        request,
                        (AdminOutcomeView{ .outcome = .absent, .kind = kind }).withReason("unknown jail", .{}),
                        null,
                    );
                    if (jail.retiring) return self.adminDetail(request, base.withOutcome(.rejected).withReason("jail retirement in progress; retry after completion", .{}), null);
                    if (!jail.admin_enabled) return self.adminDetail(request, base.withOutcome(.rejected).withReason("jail is disabled; enable it before adding a ban", .{}), null);
                    // Why: Enforcement is chosen per jail, so a log-only jail refuses a ban while another jail keeps the backend running.
                    const manager = (if (self.jailEnforces(jail)) self.effects else null) orelse return self.adminDetail(
                        request,
                        (AdminOutcomeView{ .outcome = .rejected, .kind = kind }).withReason("jail is log-only; manual bans require an enforcing backend", .{}),
                        null,
                    );
                    const target = try banScope(self, request);
                    const term_s: u32 = if (request.duration_s) |seconds| std.math.cast(u32, seconds) orelse return error.InvalidEffect else ban_limits.default_operator_term_s;
                    noteIgnoredTarget(request, jail);
                    self.store.banOperator(jail.name, target, term_s, request.peer_uid, now) catch |failure| switch (failure) {
                        error.RetryCapacity => return self.adminDetail(
                            request,
                            base.withOutcome(.rejected).withReason("active ban limit reached: {d} active bans held; unban one or wait for one to end", .{ban_limits.active_cap}),
                            null,
                        ),
                        else => return failure,
                    };
                    jail.manual_bans +|= 1;
                    request.scope_key = try (try effect_runtime.kernelScope(target)).key(manager.installation);
                    request.expect_absent = false;
                    request.deadline_ms = monotonic(self) + 2000;
                    return null;
                },
                .unban => {
                    const jail: ?[]const u8 = if (request.jail_len == 0) null else request.jailName();
                    if (jail) |name| if (self.findJail(name) == null) return self.adminDetail(
                        request,
                        (AdminOutcomeView{ .outcome = .absent, .kind = kind }).withReason("unknown jail", .{}),
                        null,
                    );
                    const target = try banScope(self, request);
                    const unbanned = try self.store.unbanAddress(target, hostScope(request.address.?), jail, now);
                    if (unbanned.refusal) |refusal| return self.adminDetail(request, switch (refusal) {
                        .config_owned => base.withRefusal(.rejected, "config_owned").withReason("{s}", .{ban_origin.refused_config_text}),
                        .standing_only => base.withRefusal(.rejected, "standing_only").withReason("standing: use release", .{}),
                    }, null);
                    if (unbanned.retired == 0) return self.adminDetail(request, base.withRefusal(.absent, "no_active_ban").withReason("no active ban", .{}), null);
                    request.mutation_committed = true;
                    request.strikes_cleared = unbanned.strikes_cleared;
                    request.unban_records = try unbanRecordsJson(self, target, .unban, now, unbanned.retired, &request.remaining_total);
                    if (self.effects) |manager| request.scope_key = try (try effect_runtime.kernelScope(target)).key(manager.installation);
                    request.expect_absent = true;
                    request.deadline_ms = monotonic(self) + 2000;
                    return null;
                },
                .ban_permanent, .promote => {
                    const ipset_missing = query_status.standingUnavailableCause(self.startup_standing, self.startup_backend) != null;
                    const unavailable = base.withRefusal(.rejected, "standing_unavailable").withReason("standing unavailable: {s}", .{
                        if (ipset_missing) "ipset is not installed" else "no enforcement backend holds rules",
                    });
                    const manager = self.effects orelse return self.adminDetail(request, unavailable, null);
                    if (!manager.inspector.standing_available) return self.adminDetail(request, unavailable, null);
                    const target = try standingScope(request);
                    const ceiling = standingCeiling(self);
                    const placed = if (kind == .ban_permanent) try self.store.banPermanent(target, request.peer_uid, ceiling, now) else switch (try self.store.promote(target, request.peer_uid, ceiling, now)) {
                        .done => |done| done,
                        .refused => |refusal| return self.adminDetail(request, switch (refusal) {
                            .no_active_ban => base.withRefusal(.absent, "no_active_ban").withReason("no active ban", .{}),
                            .config_owned => base.withRefusal(.rejected, "config_owned").withReason("{s}", .{ban_origin.refused_config_text}),
                        }, null),
                    };
                    noteStandingEntries(self, ceiling);
                    switch (placed) {
                        .ceiling => |held| {
                            request.ceiling = .{ .held = held, .ceiling = ceiling };
                            return self.adminDetail(request, base.withRefusal(.rejected, "ceiling").withReason(
                                "standing ceiling reached: {d} of {d} entries; raise standing_ceiling",
                                .{ held, ceiling },
                            ), null);
                        },
                        .unchanged => |id| {
                            noteGlobalIgnored(self, request, target);
                            request.changed = false;
                            request.unban_records = try placementRecordJson(self, id);
                            var view = base;
                            view.enforced = try self.store.standingPublished(id);
                            return self.adminDetail(request, view, null);
                        },
                        .placed => |id| {
                            if (comptime build_options.diag) if (kind == .promote) diag_mod.stopPoint(.promote_claimed);
                            noteGlobalIgnored(self, request, target);
                            request.mutation_committed = true;
                            request.changed = true;
                            request.standing = .{ .publish = id };
                            manager.standing_publish = 0;
                            request.deadline_ms = monotonic(self) + 2000;
                            return null;
                        },
                    }
                },
                .release => {
                    const target = try standingScope(request);
                    const released = try self.store.releaseStanding(target, hostScope(request.address.?), now);
                    if (released.refusal) |refusal| switch (refusal) {
                        .config_owned => return self.adminDetail(request, base.withRefusal(.rejected, "config_owned").withReason("{s}", .{ban_origin.refused_config_text}), null),
                        .no_standing_entry => {
                            request.unban_records = try unbanRecordsJson(self, target, .release, now, 0, &request.remaining_total);
                            return self.adminDetail(request, base.withRefusal(.absent, "no_standing_entry").withReason("no standing entry", .{}), null);
                        },
                    };
                    request.mutation_committed = true;
                    noteStandingEntries(self, standingCeiling(self));
                    request.strikes_cleared = released.strikes_cleared;
                    request.unban_records = try unbanRecordsJson(self, target, .release, now, released.retired, &request.remaining_total);
                    if (self.effects) |manager| if (manager.inspector.standing_available) {
                        manager.standing_retire = 0;
                        request.standing = .{ .retire = target };
                    };
                    if (request.standing == null) try closeRetiredStanding(self, now);
                    request.deadline_ms = monotonic(self) + 2000;
                    return null;
                },
                .blocklist_load_begin, .blocklist_load_commit, .blocklist_load_abort, .blocklist_remove => return try self.executeListAdmin(request, base, now),
                .migration_activate => return self.activateMigration(request, base, now),
                .migration_rollback => return self.rollbackMigration(request, now),
                .firewall_withdraw => unreachable,
                .history_reset => {
                    request.strikes_cleared = try self.store.clearStrikes(hostScope(request.address orelse return error.AdminAddressRequired), now);
                    request.mutation_committed = true;
                    return self.adminDetail(request, base, null);
                },
            }
        }
        fn repairRequest(request: *const AdminRequest) source_repair.Request {
            return .{
                .jail = request.jailName(),
                .path = request.repair_path[0..request.repair_path_len],
                .token = request.repair_token[0..request.repair_token_len],
            };
        }

        // Holds: Reading a committed token never records a second mutation or advances the revision.
        fn repairReplayView(request: *AdminRequest, base: AdminOutcomeView, prior: source_repair.Outcome, revision: u64) AdminOutcomeView {
            request.resumed_offset = prior.resumedOffset();
            var reply = base.withReason("{s}", .{source_repair.headline(prior)});
            reply.mutation_revision = revision;
            return reply;
        }

        // Why: A repair requests its own rebuild, during which even recording another admin outcome would be a new write.
        fn replayRepair(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView) !AdminOutcomeView {
            if (!std.mem.eql(u8, &request.expected_generation, &self.published_generation)) return error.PersistenceUnavailable;
            const jail = self.findJail(request.jailName()) orelse return error.PersistenceUnavailable;
            if (jail.retiring) return error.PersistenceUnavailable;
            const revision = switch (try self.store.admitAdminRequest(request.request_id, request.expected_revision)) {
                .replayed => |prior| if (prior.kind == .repair_source and prior.outcome == .applied) prior.mutation_revision else return error.PersistenceUnavailable,
                .fresh => request.expected_revision,
            };
            const prior = switch (try source_repair.lookup(&self.store, self.store.allocator, repairRequest(request))) {
                .recorded => |outcome| outcome,
                .unused => return error.PersistenceUnavailable,
            };
            defer prior.deinit(self.store.allocator);
            return repairReplayView(request, base, prior, revision);
        }

        pub fn executeRepairSource(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now: i64) !AdminOutcomeView {
            const name = request.jailName();
            const jail = self.findJail(name) orelse return self.adminDetail(request, (AdminOutcomeView{ .outcome = .absent, .kind = request.kind }).withReason("unknown jail", .{}), null);
            if (jail.retiring) return self.adminDetail(request, base.withOutcome(.rejected).withReason("jail retirement in progress; retry after completion", .{}), null);
            var diagnostic: source_repair.Diagnostic = .{};
            const outcome = self.store.repairSourceOnline(repairRequest(request), now, &diagnostic) catch |failure| {
                request.repair_shape = diagnostic.shape;
                if (failure == error.LossAlreadyRecorded) return self.adminDetail(request, base.withReason("{s}", .{source_repair.Headline.loss_recorded}), null);
                return self.adminDetail(request, (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("{s}", .{@errorName(failure)}), null);
            };
            defer outcome.deinit(self.store.allocator);
            if (outcome.replayed) return repairReplayView(request, base, outcome, request.expected_revision);
            request.repair_shape = diagnostic.shape;
            request.resumed_offset = outcome.resumedOffset();
            request.mutation_committed = true;
            jail.rekeyed = true;
            self.gate.requestRebuild() catch |failure| std.log.warn(
                "native: jail={f} source repaired; reading resumes with the next recovery: {s}",
                .{ shared.types.fmtEscapes(name), @errorName(failure) },
            );
            return self.adminDetail(request, base.withReason("{s}", .{source_repair.headline(outcome)}), null);
        }
        // Does:  Closes the retired standing singles of a daemon that holds no standing sets: log-only, or with standing unavailable.
        // Holds: Every page closes with no kernel call and records no removal, since no standing set of this start held them.
        fn closeRetiredStanding(self: *Coordinator, now_us: i64) !void {
            var items: [64]durable.Store.standing_work.Single = undefined;
            var after: ?i64 = 0;
            while (after) |cursor| {
                const page = try self.store.retirementPage(cursor, &items, .standing);
                for (items[0..page.kept]) |*item| item.delete = false;
                if (page.kept != 0) try self.store.closeStandingNow(items[0..page.kept], now_us);
                after = page.next;
            }
        }
        // Does:  Puts the global ignore list's warning on a standing request whose target it covers: recorded, accepted while ignored.
        fn noteGlobalIgnored(self: *Coordinator, request: *AdminRequest, target: ban_scope.Scope) void {
            const source = self.globalIgnored(target) orelse return;
            var text: [64]u8 = undefined;
            const written = std.fmt.bufPrint(
                &request.warning.bytes,
                "{s} is on the ignore list ({s})",
                .{ formatAdminTarget(request, &text), ignoreSourceText(source).? },
            ) catch request.warning.bytes[0..0];
            request.warning.len = @intCast(written.len);
        }
        fn standingCeiling(self: *Coordinator) u64 {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return self.live_cfg.global.standing_ceiling;
        }
        fn noteStandingEntries(self: *Coordinator, ceiling: u64) void {
            if (comptime build_options.diag) diag_mod.limit(.standing_entries, std.math.cast(u64, self.store.currentBanCounts().standing) orelse 0, ceiling);
        }
        // Does:  Returns the scope a standing request names, the address alone or its prefix's range, which any standing backend holds.
        fn standingScope(request: *const AdminRequest) !ban_scope.Scope {
            const host = hostScope(request.address orelse return error.AdminAddressRequired);
            return if (request.prefix) |prefix| host.containing(prefix) else host;
        }
        // Does:  Returns the scope a ban request names, the address alone or its prefix's range, after today's scope refusals.
        fn banScope(self: *Coordinator, request: *AdminRequest) !ban_scope.Scope {
            _ = try self.adminScope(request);
            const host = hostScope(request.address.?);
            return if (request.prefix) |prefix| host.containing(prefix) else host;
        }
        fn hostScope(address: shared.IpAddress) ban_scope.Scope {
            return switch (address) {
                .ipv4 => |value| blk: {
                    var addr: [16]u8 = @splat(0);
                    std.mem.writeInt(u32, addr[0..4], value, .big);
                    break :blk .{ .set = .ipv4_host, .addr = addr, .prefix = 32 };
                },
                .ipv6 => |value| blk: {
                    var addr: [16]u8 = undefined;
                    std.mem.writeInt(u128, &addr, value, .big);
                    break :blk .{ .set = .ipv6_host, .addr = addr, .prefix = 128 };
                },
            };
        }
        pub fn noteIgnoredTarget(request: *AdminRequest, jail: *const Jail) void {
            const cell = ignoreCell(jail) orelse return;
            const item = cell.*.check(request.address.?) orelse return;
            var text: [64]u8 = undefined;
            const written = std.fmt.bufPrint(
                &request.warning.bytes,
                "{s} is on the ignore list ({s})",
                .{ formatAdminTarget(request, &text), ignoreSourceText(item.source).? },
            ) catch request.warning.bytes[0..0];
            request.warning.len = @intCast(written.len);
        }
        pub fn formatAdminTarget(request: *const AdminRequest, buffer: *[64]u8) []const u8 {
            const address = request.address orelse return "-";
            return (if (request.prefix) |prefix| std.fmt.bufPrint(buffer, "{f}/{d}", .{ address, prefix }) else std.fmt.bufPrint(buffer, "{f}", .{address})) catch "-";
        }
        pub fn withdrawFirewall(self: *Coordinator, request: *AdminRequest) AdminOutcomeView {
            const base = AdminOutcomeView{ .outcome = .applied, .kind = request.kind, .generation = self.published_generation, .mutation_revision = self.published_revision };
            const manager = self.effects orelse return base.withOutcome(.rejected).withReason("log-only: no enforcement backend holds rules", .{});
            if (manager.withdrawn and !manager.stopping) {
                std.log.info("native: firewall withdraw removed 0 realized rules; enforcement already withdrawn until the next start", .{});
                return base.withReason("0 rules removed; enforcement already withdrawn until the next start", .{});
            }
            const before = manager.residualInstalled();
            const installed = before.installed orelse return base.withOutcome(.rejected).withReason("firewall readback failed: {s}; no rules removed", .{@errorName(before.cause.?)});
            const healthy = self.gate.snapshot().phase == .healthy and self.store_open and !self.store.reopen_required;
            if (healthy and !manager.stopping) {
                var settle: usize = 0;
                while (settle < 64) : (settle += 1) {
                    if (manager.status.ready and manager.cached_epoch != null and manager.cached_epoch.? == self.store.effect_publication_epoch) break;
                    switch (manager.runSlice(.{}, null).outcome) {
                        .fatal => |err| return base.withOutcome(.rejected).withReason("firewall reconciliation failed: {s}; no rules removed", .{@errorName(err)}),
                        .progress, .wait, .idle, .stop => {},
                    }
                }
            }
            const epoch = manager.repair_epoch;
            var cause: ?anyerror = error.WithdrawalBoundReached;
            var turns: usize = 0;
            while (turns <= effect.max_effects) : (turns += 1) {
                if (stopRequested(self)) {
                    cause = error.StopRequested;
                    break;
                }
                switch (manager.withdrawStep(epoch)) {
                    .idle => {
                        cause = null;
                        break;
                    },
                    .fatal => |err| {
                        cause = err;
                        break;
                    },
                    .progress, .wait, .stop => {},
                }
            }
            if (manager.withdrawn) self.withdrawn_warned_ms = monotonic(self);
            const failure = cause orelse {
                std.log.info("native: firewall withdraw removed {d} realized rules in {d} turns; enforcement withdrawn until the next start; owners and deadlines retained", .{ installed, turns });
                return base.withReason("{d} rules removed; enforcement withdrawn until the next start", .{installed});
            };
            if (!manager.withdrawn) return base.withOutcome(.rejected).withReason("{s}; no rules removed", .{@errorName(failure)});
            const after = manager.residualInstalled();
            const remaining = after.installed orelse {
                std.log.warn(
                    "native: firewall withdraw stopped by {s}; remaining rules unreadable: {s}; enforcement withdrawn until the next start",
                    .{ @errorName(failure), @errorName(after.cause.?) },
                );
                return base.withOutcome(.uncertain).withReason("{s}; remaining rules unreadable: {s}", .{ @errorName(failure), @errorName(after.cause.?) });
            };
            const outcome: durable.Store.AdminOutcome = if (failure == error.WithdrawalBoundReached or failure == error.StopRequested or effect_runtime.transientCause(failure)) .partial else .uncertain;
            std.log.warn("native: firewall withdraw removed {d} of {d} realized rules: {s}; enforcement withdrawn until the next start", .{ installed -| remaining, installed, @errorName(failure) });
            return base.withOutcome(outcome).withReason("{d} of {d} rules removed: {s}; run firewall withdraw again", .{ installed -| remaining, installed, @errorName(failure) });
        }
        fn disableReplayView(self: *Coordinator, prior: durable.Store.AdminReplay) AdminOutcomeView {
            const view = AdminOutcomeView{ .outcome = prior.outcome, .kind = prior.kind, .generation = self.published_generation, .mutation_revision = prior.mutation_revision };
            if (prior.kind == .group_disable and (prior.outcome == .partial or prior.outcome == .uncertain)) return view.withReason(
                "jail disable continues automatically while disabled, including after restart; inspect jail/status; enabling cancels remaining releases",
                .{},
            );
            return view;
        }
        fn disableAcceptedView(self: *Coordinator, request: *AdminRequest, cause: ?anyerror) AdminOutcomeView {
            const view = AdminOutcomeView{ .outcome = .partial, .kind = .group_disable, .generation = self.published_generation, .mutation_revision = request.disable_revision };
            if (cause) |failure| return view.withReason(
                "disable accepted; cleanup is waiting on {s} and resumes automatically after recovery; enabling cancels remaining releases",
                .{@errorName(failure)},
            );
            return view.withReason("jail disabled; owner releases continue automatically, including after restart; inspect jail/status; enabling cancels remaining releases", .{});
        }
        fn syncDisableOutcome(self: *Coordinator, jail: *Jail, next: durable.Store.AdminOutcome, detail: []const u8) !void {
            const progress = &jail.disable_progress.?;
            switch (try self.store.admitAdminRequest(progress.request_id, self.published_revision)) {
                .fresh => return,
                .replayed => |prior| {
                    // Why: A disable outcome already recorded as applied is final; only partial or uncertain outcomes advance.
                    if (prior.kind != .group_disable or (prior.outcome != .partial and prior.outcome != .uncertain)) return;
                    if (try self.store.updateJailDisableOutcome(jail.name, progress.request_id, prior.outcome, next, detail, self.store.effect_publication_epoch, @max(0, self.clock.wallUs()))) |revision| {
                        self.mutex.lockUncancelable(shared.runtime.io());
                        self.published_revision = revision;
                        self.mutex.unlock(shared.runtime.io());
                    }
                },
            }
        }
        pub fn advanceDisabledJails(self: *Coordinator) !void {
            for (0..self.jails.len) |_| {
                const index = self.disable_next_jail % self.jails.len;
                self.disable_next_jail = (index + 1) % self.jails.len;
                const jail = &self.jails[index];
                if (jail.retiring or jail.admin_enabled) continue;
                const progress = if (jail.disable_progress) |*value| value else continue;
                if (progress.phase == .complete) continue;
                if (progress.phase == .releasing) {
                    const page = self.store.retireDisabledJailPage(jail.name, progress.request_id, progress.after, self.clock.wallUs()) catch |failure| {
                        progress.cause = failure;
                        self.gate.failed(failure, .{ .sqlite_code = self.store.last_error_code, .rollback_code = self.store.rollback_error_code, .reopen_required = self.store.reopen_required });
                        return failure;
                    };
                    progress.after = page.after;
                    progress.cause = null;
                    if (page.done) progress.phase = .verifying;
                    if (page.standing_retired != 0) if (self.effects) |manager| {
                        manager.standing_retire = 0;
                    };
                    self.effect_backlog = true;
                }
                const readback: AdminReadback = if (self.effects) |manager|
                    adminReadback(manager.status, manager.cached_epoch, self.store.effect_publication_epoch)
                else if ((try self.store.readInstallation()) == null)
                    .coherent
                else
                    .uncertain;
                if (readback == .uncertain) {
                    progress.cause = if (self.effects) |manager| manager.status.cause orelse error.EffectBackendUncertain else error.EffectBackendUncertain;
                    try syncDisableOutcome(self, jail, .uncertain, "effect outcome uncertain; disabled cleanup continues after recovery");
                } else if (progress.phase == .verifying and readback == .coherent) {
                    try syncDisableOutcome(self, jail, .applied, "all jail owners released; current kernel readback coherent");
                    progress.phase = .complete;
                    progress.cause = null;
                    self.mutex.lockUncancelable(shared.runtime.io());
                    jail.disable_cleanup_pending = false;
                    self.mutex.unlock(shared.runtime.io());
                } else try syncDisableOutcome(self, jail, .partial, "jail disabled; owner releases and kernel confirmation continue automatically");
                return;
            }
        }
        fn settleJailDisable(self: *Coordinator, request: *AdminRequest) void {
            const jail = self.findJail(request.jailName());
            const active = if (jail) |value| blk: {
                if (value.admin_enabled or value.retiring) break :blk false;
                const progress = value.disable_progress orelse break :blk false;
                break :blk std.mem.eql(u8, &progress.request_id, &request.request_id);
            } else false;
            const cause: ?anyerror = if (active) jail.?.disable_progress.?.cause else null;
            var view = disableAcceptedView(self, request, cause);
            if (!self.store_open or self.store.reopen_required) {
                self.completeAdmin(request, (view.withOutcome(.uncertain)).withReason("disable accepted; storage is unavailable for outcome readback; cleanup resumes after recovery", .{}));
                return;
            }
            const admitted = self.store.admitAdminRequest(request.request_id, request.expected_revision) catch |failure| {
                self.completeAdmin(
                    request,
                    (view.withOutcome(.uncertain)).withReason("disable accepted; recorded outcome temporarily unreadable: {s}; inspect status before retrying", .{@errorName(failure)}),
                );
                return;
            };
            switch (admitted) {
                .fresh => {},
                .replayed => |prior| {
                    view.outcome = prior.outcome;
                    view.mutation_revision = prior.mutation_revision;
                    if (prior.outcome == .applied) {
                        const released = view.withReason("all jail owners released; current kernel readback coherent", .{});
                        switch (publishChangedOwners(self, request)) {
                            .published => self.completeAdmin(request, released),
                            .wait => {},
                            .missing => |missing| self.completeAdmin(request, ownerViewMissing(released, missing)),
                        }
                        return;
                    }
                },
            }
            if (!active) {
                self.completeAdmin(request, view.withReason("disable continuation superseded by enable, replacement disable or jail removal; committed releases are retained", .{}));
                return;
            }
            if (self.effects) |manager| if (manager.status.uncertain) {
                view = (view.withOutcome(.uncertain)).withReason(
                    "effect outcome uncertain: {s}; disabled cleanup continues after recovery",
                    .{if (manager.status.cause) |failure| @errorName(failure) else "unknown"},
                );
                syncDisableOutcome(self, jail.?, .uncertain, view.reason.slice()) catch |failure| {
                    self.completeAdmin(request, view.withReason("effect outcome uncertain; uncertainty could not be recorded: {s}; inspect status", .{@errorName(failure)}));
                    return;
                };
                view.mutation_revision = self.published_revision;
                self.completeAdmin(request, view);
                return;
            };
            if (view.outcome != .uncertain and (cause == null or cause.? == error.EffectReconciliationRequired) and monotonic(self) < request.deadline_ms) return;
            self.completeAdmin(request, view);
        }
        // Holds: A ban or unban reports applied only after a coherent kernel readback and the owner view that shows it; otherwise partial.
        pub fn settleAdmin(self: *Coordinator, request: *AdminRequest) void {
            if (request.kind == .group_disable and request.mutation_committed) return settleJailDisable(self, request);
            if (request.ignore) |ignore_state| if (ignore_state.lifting) return self.settleIgnoreLifts(request, ignore_state);
            const manager = self.effects orelse {
                const view = if (request.run_id != null) (AdminOutcomeView{
                    .outcome = .uncertain,
                    .kind = request.kind,
                    .destination = "uncertain",
                }).withReason("no enforcement backend to verify activation", .{}) else AdminOutcomeView{ .outcome = .applied, .kind = request.kind };
                if (request.run_id != null) self.finishMigrationVerify(request, view);
                self.completeAdmin(request, self.adminDetail(request, view, request.pending_state));
                return;
            };
            if (request.run_id != null) {
                const view = self.settleMigration(request, manager) orelse return;
                const reply = if (view.outcome != .applied) view else switch (publishChangedOwners(self, request)) {
                    .published => view,
                    .wait => return,
                    .missing => |cause| ownerViewMissing(view, cause),
                };
                self.finishMigrationVerify(request, view);
                self.completeAdmin(request, self.adminDetail(request, reply, null));
                return;
            }
            if (request.standing) |wait| return settleStanding(self, request, wait);
            var view = AdminOutcomeView{ .outcome = .partial, .kind = request.kind, .enforced = false };
            var settled = false;
            const readback = adminReadback(manager.status, manager.cached_epoch, self.store.effect_publication_epoch);
            if (readback == .uncertain) {
                view.outcome = .uncertain;
                view = view.withReason("effect outcome uncertain: {s}", .{if (manager.status.cause) |cause| @errorName(cause) else "unknown"});
                settled = true;
            } else if (readback == .coherent) {
                if (std.mem.allEqual(u8, &request.scope_key, 0)) {
                    view.outcome = .applied;
                    settled = true;
                } else {
                    const now = self.clock.wallUs();
                    const wanted = manager.wantedKey(request.scope_key, now);
                    if (request.expect_absent) {
                        if (manager.settledKey(request.scope_key)) {
                            view.outcome = .applied;
                            settled = true;
                            if (wanted) view = view.withReason("unbanned; another ban still covers this address", .{});
                        }
                    } else if (manager.appliedKey(request.scope_key, now)) {
                        view.outcome = .applied;
                        view.enforced = true;
                        settled = true;
                    }
                }
            }
            if (!settled and monotonic(self) < request.deadline_ms) return;
            if (!settled) view = view.withReason("intent committed; kernel confirmation not observed within the deadline", .{});
            if (view.outcome == .applied and (request.kind == .ban or request.kind == .unban)) switch (publishChangedOwners(self, request)) {
                .published => {},
                .wait => return,
                .missing => |cause| view = ownerViewMissing(view, cause),
            };
            self.completeAdmin(request, self.adminDetail(request, view, request.pending_state));
        }
        // Does:  Settles a standing request once its placement is published or its scope's released singles are closed, or at the deadline.
        fn settleStanding(self: *Coordinator, request: *AdminRequest, wait: Coordinator.StandingWait) void {
            const settled = switch (wait) {
                .publish => |id| self.store.standingPublished(id),
                .retire => |scope| if (self.store.standingRetiring(scope)) |retiring| !retiring else |failure| failure,
            } catch |failure| {
                const view = (AdminOutcomeView{ .outcome = .uncertain, .kind = request.kind }).withReason("standing outcome could not be read: {s}", .{@errorName(failure)});
                return self.completeAdmin(request, self.adminDetail(request, view, null));
            };
            if (!settled and monotonic(self) < request.deadline_ms) return;
            var view = AdminOutcomeView{ .outcome = if (settled) .applied else .partial, .kind = request.kind, .enforced = settled and wait == .publish };
            if (!settled) view = view.withReason("intent committed; kernel confirmation not observed within the deadline", .{});
            if (wait == .publish) {
                const keys = placementRecordJson(self, wait.publish) catch |failure| blk: {
                    view = view.withReason("record could not be read: {s}", .{@errorName(failure)});
                    break :blk null;
                };
                if (request.unban_records) |prior| self.allocator.free(prior);
                request.unban_records = keys;
            }
            self.completeAdmin(request, self.adminDetail(request, view, null));
        }
        const AdminBody = struct {
            schema_version: u32,
            kind: []const u8,
            jail: ?[]const u8 = null,
            address: ?[]const u8 = null,
            prefix: ?u8 = null,
            duration_s: ?u64 = null,
            all: bool = false,
            unban: ?bool = null,
            run_id: ?[]const u8 = null,
            source: ?[]const u8 = null,
            token: ?[]const u8 = null,
            origin: ?[]const u8 = null,
            name: ?[]const u8 = null,
            entries: ?u64 = null,
            sha256: ?[]const u8 = null,
            allow_wide: ?bool = null,
            load_id: ?i64 = null,
            entries_sent: ?u64 = null,
            expected_generation: []const u8,
            expected_mutation_revision: u64,
        };
        pub fn auditCommand(kind: durable.Store.AdminKind) []const u8 {
            return switch (kind) {
                .ban => "ban",
                .unban => "unban",
                .ignore_add => "ignore add",
                .ignore_remove => "ignore remove",
                .group_pause => "jail pause",
                .group_resume => "jail resume",
                .group_enable => "jail enable",
                .group_disable => "jail disable",
                .history_reset => "history reset",
                .repair_source => "repair-source",
                .setting_batch => "setting batch",
                .migration_activate => "migrate activate",
                .migration_rollback => "migrate rollback",
                .firewall_withdraw => "firewall withdraw",
                .ban_permanent => "ban permanent",
                .promote => "promote",
                .release => "release",
                .blocklist_load_begin => "blocklist load begin",
                .blocklist_load_commit => "blocklist load commit",
                .blocklist_load_abort => "blocklist load abort",
                .blocklist_remove => "blocklist remove",
            };
        }
        pub fn auditAdmin(request: *const AdminRequest, outcome: []const u8) void {
            if (Coordinator.isListKind(request.kind)) return Coordinator.auditList(request, outcome);
            var buffer: [96]u8 = undefined;
            const address = request.address_text[0..request.address_text_len];
            const target: []const u8 = switch (request.kind) {
                .group_pause, .group_resume, .group_enable, .group_disable => if (request.jail_len != 0) request.jailName() else "-",
                .repair_source => if (request.repair_path_len != 0) request.repair_path[0..request.repair_path_len] else "-",
                else => if (address.len == 0) "-" else if (request.prefix) |prefix| std.fmt.bufPrint(&buffer, "{s}/{d}", .{ address, prefix }) catch address else address,
            };
            const id = std.fmt.bytesToHex(request.request_id, .lower);
            audit.write(.{
                .command = auditCommand(request.kind),
                .target = target,
                .jail = if (request.jail_len != 0) request.jailName() else null,
                .peer_uid = request.peer_uid,
                .outcome = outcome,
                .request = &id,
            });
        }
        const ParsedAdmin = union(enum) { request: *AdminRequest, refused: shared.Response };
        fn refuse(a: std.mem.Allocator, message: []const u8) !ParsedAdmin {
            return .{ .refused = .{ .err = .{ .code = 400, .message = try a.dupe(u8, message) } } };
        }
        fn parseAdmin(self: *Coordinator, a: std.mem.Allocator, frame: shared.Command.Request) !ParsedAdmin {
            const parsed = std.json.parseFromSlice(AdminBody, a, frame.body.slice(), .{ .ignore_unknown_fields = false }) catch return refuse(a, "malformed admin_v1 request");
            defer parsed.deinit();
            const body = parsed.value;
            if (body.schema_version != 1) return refuse(a, "unsupported schema_version");
            const kind = std.meta.stringToEnum(durable.Store.AdminKind, body.kind) orelse return refuse(a, "unknown admin kind");
            if (body.unban != null and kind != .ignore_add) return refuse(a, "unban is valid only with ignore_add");
            if (body.expected_generation.len != 64) return refuse(a, "expected_generation must be 64 hex characters");
            const request = try self.allocator.create(AdminRequest);
            var destroy_on_exit = true;
            defer if (destroy_on_exit) self.freeAdminRequest(request);
            request.* = .{ .request_id = frame.request_id, .kind = kind, .expected_generation = undefined, .expected_revision = body.expected_mutation_revision };
            _ = std.fmt.hexToBytes(&request.expected_generation, body.expected_generation) catch return refuse(a, "expected_generation is not hex");
            if (body.jail) |jail| {
                if (jail.len == 0 or jail.len > 64) return refuse(a, "jail name length");
                @memcpy(request.jail[0..jail.len], jail);
                request.jail_len = @intCast(jail.len);
            }
            if (body.address) |text| {
                request.address = shared.IpAddress.parse(text) catch return refuse(a, "invalid address");
                if (text.len > request.address_text.len) return refuse(a, "invalid address");
                @memcpy(request.address_text[0..text.len], text);
                request.address_text_len = @intCast(text.len);
            }
            request.prefix = body.prefix;
            request.duration_s = body.duration_s;
            request.all = body.all;
            request.unban = body.unban orelse false;
            if (Coordinator.parseListAdmin(kind, body, &request.list)) |message| return refuse(a, message);
            if (body.run_id) |text| {
                if (text.len != 64) return refuse(a, "run_id must be 64 hex characters");
                var run_id: [32]u8 = undefined;
                _ = std.fmt.hexToBytes(&run_id, text) catch return refuse(a, "run_id is not hex");
                request.run_id = run_id;
            }
            if ((kind == .migration_activate or kind == .migration_rollback) and request.run_id == null) return refuse(a, "run_id is required");
            if (kind == .repair_source) {
                const path = body.source orelse return refuse(a, "source is required");
                const token = body.token orelse return refuse(a, "token is required");
                if (path.len == 0 or path.len > request.repair_path.len) return refuse(a, "source path length");
                if (token.len == 0 or token.len > request.repair_token.len) return refuse(a, "token length");
                @memcpy(request.repair_path[0..path.len], path);
                request.repair_path_len = path.len;
                @memcpy(request.repair_token[0..token.len], token);
                request.repair_token_len = token.len;
            }
            if (kind == .ignore_add) if (request.duration_s) |seconds| if (seconds == 0 or seconds > shared.types.TimedEntry.max_duration_s)
                return refuse(a, "invalid duration");
            if (kind == .ban) if (request.duration_s) |seconds| {
                if (seconds == 0) return refuse(a, "invalid duration");
                if (seconds > shared.types.max_active_term_s) return refuse(a, "duration over 7 days: an active ban lasts at most 7 days; use a permanent ban");
            };
            const needs_jail = switch (kind) {
                .unban, .history_reset, .setting_batch, .migration_activate, .migration_rollback, .firewall_withdraw, .ban_permanent, .promote, .release, .blocklist_load_begin, .blocklist_load_commit, .blocklist_load_abort, .blocklist_remove => false,
                else => true,
            };
            if (needs_jail and request.jail_len == 0) return refuse(a, "jail is required");
            const scoped = kind == .ban or kind == .unban or kind == .ban_permanent or kind == .promote or kind == .release;
            if ((scoped or kind == .history_reset or kind == .ignore_add or kind == .ignore_remove) and request.address == null) return refuse(a, "address is required");
            if (request.prefix) |prefix| {
                const address = request.address orelse return refuse(a, "address is required");
                const max: u8 = if (address == .ipv4) 32 else 128;
                const ignore_kind = kind == .ignore_add or kind == .ignore_remove;
                if ((prefix == 0 and !ignore_kind) or prefix > max) return refuse(a, "invalid prefix");
                if (scoped) {
                    var text: [shared.types.IgnoreEntry.max_text_bytes]u8 = undefined;
                    const printed = std.fmt.bufPrint(&text, "{f}/{d}", .{ address, prefix }) catch return refuse(a, "invalid address");
                    _ = shared.types.IgnoreEntry.parseStrict(printed) catch |failure| return refuse(a, switch (failure) {
                        error.HostBitsSet => "host bits set",
                        error.InvalidPrefix => "invalid prefix",
                        error.InvalidAddress => "invalid address",
                    });
                }
            }
            if (kind == .ignore_add or kind == .ignore_remove) {
                var text: [shared.types.IgnoreEntry.max_text_bytes]u8 = undefined;
                const printed = (if (request.prefix) |prefix|
                    std.fmt.bufPrint(&text, "{f}/{d}", .{ request.address.?, prefix })
                else
                    std.fmt.bufPrint(&text, "{f}", .{request.address.?})) catch return refuse(a, "invalid address");
                request.ignore_entry = shared.types.IgnoreEntry.parse(printed) catch |failure| return refuse(a, if (failure == error.InvalidPrefix) "invalid prefix" else "invalid address");
            }
            request.reply_wait_ms = if (kind == .migration_activate or kind == .migration_rollback or kind == .firewall_withdraw) 10_000 else if (request.unban) ignore_unban_wait_ms else 3000;
            destroy_on_exit = false;
            return .{ .request = request };
        }
        // Does:  Stages an admin request for the worker and returns deferred; the reply follows completion or the reply deadline.
        pub fn adminSubmit(self: *Coordinator, a: std.mem.Allocator, frame: shared.Command.Request, peer: ipc.Peer) !ipc.Reply {
            const request = switch (try parseAdmin(self, a, frame)) {
                .refused => |response| return .{ .now = response },
                .request => |value| value,
            };
            request.ticket = peer.ticket;
            request.peer_uid = peer.uid;
            var staged = false;
            defer if (!staged) self.freeAdminRequest(request);
            const refusal: ?AdminOutcomeView = blk: {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                const base = AdminOutcomeView{ .outcome = .rejected, .kind = request.kind };
                if (self.admin_request != null) break :blk base.withReason("administration already in progress", .{});
                self.admin_reply_timer = self.armReplyDeadline(request.reply_wait_ms, Coordinator.onAdminDeadline) catch |failure|
                    break :blk base.withReason("reply deadline timer unavailable: {s}; no state was changed", .{@errorName(failure)});
                self.admin_request = request;
                break :blk null;
            };
            if (refusal) |view| {
                auditAdmin(request, @tagName(view.outcome));
                return .{ .now = try adminReply(a, request, view, .final) };
            }
            staged = true;
            return .deferred;
        }
        pub const ReplyMode = enum { final, pending };
        // Does:  Renders the admin_v1 reply; a pending reply reads only fields fixed at staging, since the worker still holds the request.
        pub fn adminReply(a: std.mem.Allocator, request: *const AdminRequest, view: AdminOutcomeView, mode: ReplyMode) !shared.Response {
            const kind = request.kind;
            const final = mode == .final;
            var out: std.ArrayListUnmanaged(u8) = .empty;
            defer out.deinit(a);
            {
                var aw: std.Io.Writer.Allocating = .fromArrayList(a, &out);
                defer out = aw.toArrayList();
                const w = &aw.writer;
                try w.print(
                    "{{\"schema_version\":{d},\"kind\":\"{s}\",\"outcome\":\"{s}\",\"request_id\":\"{s}\",\"generation\":\"{s}\",\"mutation_revision\":{d},\"enforced\":{},\"reasons\":[",
                    .{
                        if (kind == .ignore_add) shared.protocol.admin_schemas.ignore_add else @as(u32, 1),
                        @tagName(view.kind),
                        if (final and !Coordinator.listPending(kind, view.outcome)) @tagName(view.outcome) else "pending",
                        &std.fmt.bytesToHex(request.request_id, .lower),
                        &std.fmt.bytesToHex(view.generation, .lower),
                        view.mutation_revision,
                        view.enforced,
                    },
                );
                const ignore_state: ?*const IgnoreWork = if (final) request.ignore else null;
                var wrote_reason = false;
                if (view.reason.len != 0) {
                    try std.json.Stringify.encodeJsonString(view.reason.slice(), .{}, w);
                    wrote_reason = true;
                }
                if (ignore_state) |value| if (request.unban) for (value.bans[0..value.ban_count]) |ban| if (ban.lift == .refused) {
                    var scope_buffer: [64]u8 = undefined;
                    var line_buffer: [240]u8 = undefined;
                    const line = std.fmt.bufPrint(&line_buffer, "{s}: {s}", .{ try formatListSubject(ban.canonical, &scope_buffer), ban.reason orelse "not lifted" }) catch line_buffer[0..0];
                    if (wrote_reason) try w.writeByte(',');
                    try std.json.Stringify.encodeJsonString(line, .{}, w);
                    wrote_reason = true;
                };
                try w.writeAll("]");
                if (final) if (view.refusal) |word| try w.print(",\"refusal\":\"{s}\"", .{word});
                if (final and (kind == .unban or kind == .release or kind == .history_reset)) if (request.strikes_cleared) |cleared| try w.print(",\"strikes_cleared\":{}", .{cleared});
                // Why: An unban or release reply that is not a refusal always names what still covers the target, an empty list included.
                if (final and (kind == .unban or kind == .release) and view.outcome != .rejected and view.outcome != .absent)
                    try w.print(",{s},\"remaining_total\":{d}", .{ request.unban_records orelse "\"released\":[],\"remaining\":[]", request.remaining_total });
                if (final and (kind == .ban_permanent or kind == .promote)) if (request.changed) |changed| try w.print(",\"changed\":{}", .{changed});
                if (final and (kind == .ban_permanent or kind == .promote or (kind == .release and view.outcome == .absent))) if (request.unban_records) |keys| try w.print(",{s}", .{keys});
                if (final and Coordinator.isListKind(kind)) if (request.unban_records) |keys| try w.print(",{s}", .{keys});
                if (final) if (request.ceiling) |value|
                    try w.print(",\"standing_entries\":{d},\"ceiling\":{d},\"ceiling_setting\":\"standing_ceiling\"", .{ value.held, value.ceiling });
                if (final and (kind == .ban or kind == .ban_permanent or kind == .promote) and request.warning.len != 0) {
                    try w.writeAll(",\"warning\":");
                    try std.json.Stringify.encodeJsonString(request.warning.slice(), .{}, w);
                }
                if (final and kind == .repair_source) {
                    if (request.repair_shape) |shape| try w.print(",\"shape\":\"{s}\"", .{@tagName(shape)});
                    if (view.outcome == .applied) if (request.resumed_offset) |offset| try w.print(",\"resumed_offset\":{d}", .{offset});
                }
                if (kind == .ignore_add or kind == .ignore_remove) try writeIgnoreFields(w, request, request.ignore_entry.?, ignore_state);
                if (kind == .migration_activate or kind == .migration_rollback) try w.print(
                    ",\"observed_protection\":{{\"destination\":\"{s}\",\"source\":\"unknown\"}}",
                    .{if (final) view.destination orelse "unknown" else "unknown"},
                );
                try w.writeAll("}");
            }
            if (!final or Coordinator.listPending(kind, view.outcome)) return .{ .err = .{ .code = 508, .message = try out.toOwnedSlice(a) } };
            return switch (view.outcome) {
                .applied => .{ .ok = .{ .payload = try out.toOwnedSlice(a) } },
                .rejected => .{ .err = .{ .code = 409, .message = try out.toOwnedSlice(a) } },
                .absent => .{ .err = .{ .code = 404, .message = try out.toOwnedSlice(a) } },
                .partial => .{ .err = .{ .code = 507, .message = try out.toOwnedSlice(a) } },
                .uncertain => .{ .err = .{ .code = 508, .message = try out.toOwnedSlice(a) } },
            };
        }
        pub fn writeIgnoreEntries(w: *std.Io.Writer, entries: []const shared.types.IgnoreEntry) !void {
            try w.writeAll("[");
            for (entries, 0..) |item, i| {
                if (i > 0) try w.writeByte(',');
                var buffer: [64]u8 = undefined;
                try std.json.Stringify.encodeJsonString(item.canonical(&buffer), .{}, w);
            }
            try w.writeAll("]");
        }
        pub fn writeIgnoreFields(w: *std.Io.Writer, request: *const AdminRequest, entry: shared.types.IgnoreEntry, ignore_state: ?*const IgnoreWork) !void {
            const add = request.kind == .ignore_add;
            var buffer: [64]u8 = undefined;
            try w.writeAll(",\"jail\":");
            try std.json.Stringify.encodeJsonString(request.jailName(), .{}, w);
            try w.writeAll(",\"address\":");
            try std.json.Stringify.encodeJsonString(entry.canonical(&buffer), .{}, w);
            const state: IgnoreEntryState = if (ignore_state) |value| value.entry_state else .not_recorded;
            const reported = if (!add and state == .not_recorded) IgnoreEntryState.not_removed else state;
            try w.print(",\"entry\":\"{s}\",\"source\":", .{@tagName(reported)});
            if (ignoreSourceText(if (ignore_state) |value| value.source else null)) |text| try std.json.Stringify.encodeJsonString(text, .{}, w) else try w.writeAll("null");
            try w.writeAll(if (add) ",\"covered_by\":" else ",\"still_ignored_by\":");
            try writeIgnoreEntries(w, if (ignore_state) |value| value.configured[0..value.configured_count] else &.{});
            if (!add) return;
            if (request.duration_s != null) if (ignore_state) |value| if (value.expires_us) |deadline| try w.print(",\"expires_us\":{d}", .{deadline});
            if (ignore_state) |value| try w.print(",\"jail_enabled\":{},\"jail_paused\":{}", .{ value.jail_enabled, value.jail_paused });
            try w.print(",\"unban_requested\":{},\"bans_total\":{d},\"bans\":[", .{ request.unban, if (ignore_state) |value| value.bans_total else 0 });
            if (ignore_state) |value| for (value.bans[0..@min(value.ban_count, max_listed_bans)], 0..) |ban, i| {
                var scope_buffer: [64]u8 = undefined;
                if (i > 0) try w.writeByte(',');
                try w.writeAll("{\"scope\":");
                try std.json.Stringify.encodeJsonString(try formatListSubject(ban.canonical, &scope_buffer), .{}, w);
                try w.writeAll(",\"deadline_us\":");
                if (ban.deadline_us) |deadline| try w.print("{d}", .{deadline}) else try w.writeAll("null");
                try w.print(",\"permanent\":{},\"confirmed\":", .{ban.deadline_us == null});
                try std.json.Stringify.value(ban.confirmed, .{}, w);
                try w.print(",\"relation\":\"{s}\",\"lift\":\"{s}\",\"lift_reason\":", .{ @tagName(ban.relation), @tagName(ban.lift) });
                if (ban.reason) |text| try std.json.Stringify.encodeJsonString(text, .{}, w) else try w.writeAll("null");
                try w.writeAll("}");
            };
            try w.writeAll("]");
        }
    };
}
