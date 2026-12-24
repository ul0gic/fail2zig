// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs the worker thread: each tick takes staged work, polls sources, steps effects and maintenance, and publishes health.
// Holds: Before the gate has ever been healthy, a tick failure other than the named pending or clock causes drains the log and exits.

const std = @import("std");
const shared = @import("shared");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const consumer_runtime = @import("../runtime/consumer_runtime.zig");
const resource = @import("../runtime/resource_budget.zig");
const pipeline = @import("../source/record_pipeline.zig");
const native_banip = @import("../config/banip.zig");
const health = @import("../platform/storage_health.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const ban_origin = @import("../effect/ban_origin.zig");
const durable = @import("../store/store.zig");
const StandingConfig = @import("../store/standing_config.zig").Methods(durable.Store);
const daemon = @import("daemon.zig");
const tick_wait_ns = daemon.tick_wait_ns;
const MaintenanceMark = daemon.MaintenanceMark;
const MaintenanceGates = daemon.MaintenanceGates;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const monotonic = Coordinator.monotonic;
        const stopRequested = Coordinator.stopRequested;
        const wallClockEffect = Coordinator.wallClockEffect;
        const observationMs = Coordinator.observationMs;
        const journalFailureDetail = Coordinator.journalFailureDetail;
        const logJournalFailure = Coordinator.logJournalFailure;
        const quiet_interval_ms = Coordinator.quiet_interval_ms;
        const maintenance_idle_ms = Coordinator.maintenance_idle_ms;
        const records_notice_interval_ms = Coordinator.records_notice_interval_ms;
        const retention_interval_ms = Coordinator.retention_interval_ms;
        const findConfigJail = Coordinator.findConfigJail;

        pub fn start(self: *Coordinator) !void {
            const thread = try std.Thread.spawn(.{ .stack_size = resource.worker_stack_bytes }, work, .{self});
            daemon.nameThread(thread, "f2z-worker");
            self.thread = thread;
        }

        fn work(self: *Coordinator) void {
            if (comptime build_options.diag) diag_mod.attach();
            defer if (comptime build_options.diag) diag_mod.detach();
            while (true) {
                if (comptime build_options.diag) diag_mod.count(.wakes, 1);
                self.stop_mutex.lockUncancelable(shared.runtime.io());
                if (self.stopping) {
                    self.stop_mutex.unlock(shared.runtime.io());
                    self.leaveRealizedEffects();
                    return;
                }
                self.stop_mutex.unlock(shared.runtime.io());
                self.mutex.lockUncancelable(shared.runtime.io());
                self.worker_observation.begin(observationMs(), self.observationWall());
                if (self.reload_request) |request| {
                    self.reload_request = null;
                    self.mutex.unlock(shared.runtime.io());
                    self.applyReload(request);
                    self.mutex.lockUncancelable(shared.runtime.io());
                }
                if (self.admin_request) |request| admin: {
                    const first = switch (request.phase) {
                        .staged => true,
                        .held => false,
                        .done => break :admin,
                    };
                    if (first) request.phase = .held;
                    self.mutex.unlock(shared.runtime.io());
                    const diag_span = if (comptime build_options.diag) diag_mod.enter(.admin) else {};
                    if (first) self.executeAdmin(request) else self.settleAdmin(request);
                    if (comptime build_options.diag) diag_mod.leave(diag_span);
                    self.mutex.lockUncancelable(shared.runtime.io());
                }
                self.mutex.unlock(shared.runtime.io());
                self.effect_backlog = false;
                tick(self) catch |failure| pending: {
                    if (failure == error.NativeStartupStopped and stopRequested(self)) break :pending;
                    if (!self.gate.snapshot().has_been_healthy and failure != error.ReceiptClockReversed) {
                        for (self.jails) |jail| if (jail.source_error) |cause| {
                            std.log.err("native: jail={s} source={s} continuity failure: {s}", .{ jail.name, @tagName(jail.plan), @errorName(cause) });
                        };
                        std.log.err("native: startup recovery failed: {s}; refusing to start", .{@errorName(failure)});
                        // Why: process.exit skips the event loop's periodic drain, so a file log target would lose the refusal cause.
                        if (daemon.log_sink) |sink| sink.drain();
                        if (comptime build_options.diag) diag_mod.detach();
                        std.process.exit(1);
                    }
                    if (comptime build_options.diag) diag_mod.event(.storage_failed, .{ .cause = @errorName(failure) });
                    if (!self.store_open or self.store.reopen_required) self.clearRetryPublication();
                    if (self.gate.snapshot().phase == .healthy) self.gate.failed(
                        failure,
                        .{
                            .sqlite_code = if (self.store_open) self.store.last_error_code else null,
                            .reopen_required = !self.store_open or self.store.reopen_required,
                            .operation = if (self.store_open) self.store.maintenance_operation else null,
                        },
                    );
                };
                self.publishHealth();
                if (comptime build_options.diag) diag_mod.emitIfDue(&self.resources);
                self.mutex.lockUncancelable(shared.runtime.io());
                self.worker_observation.complete(observationMs(), self.observationWall());
                self.mutex.unlock(shared.runtime.io());
                self.stop_mutex.lockUncancelable(shared.runtime.io());
                if (!self.stopping and !self.effect_backlog) self.wake.waitTimeout(shared.runtime.io(), &self.stop_mutex, .{ .duration = .{ .clock = .awake, .raw = .fromNanoseconds(if (comptime build_options.diag) self.clock.loopWaitNs(tick_wait_ns) else tick_wait_ns) } }) catch {};
                const stopped = self.stopping;
                self.stop_mutex.unlock(shared.runtime.io());
                if (stopped) {
                    self.leaveRealizedEffects();
                    return;
                }
            }
        }

        fn tick(self: *Coordinator) !void {
            if (comptime build_options.diag) if (self.effects) |manager| manager.setClockRate(self.clock.rate());
            self.store.standing.available = if (self.effects) |manager| manager.inspector.standing_available else false;
            self.store.standing.ceiling = self.live_cfg.global.standing_ceiling;
            if (self.effects) |manager| if (self.store.standing.owed) {
                manager.standing_publish = 0;
                self.store.standing.owed = false;
            };
            if (self.gate.snapshot().phase != .healthy) {
                const diag_span = if (comptime build_options.diag) diag_mod.enter(.recovery) else {};
                defer if (comptime build_options.diag) diag_mod.leave(diag_span);
                if (self.effects) |manager| manager.expireDuringOutage() catch |failure| {
                    manager.status.cause = failure;
                };
                var recovery_driver = self.driver();
                _ = try recovery_driver.poll();
                if (fullStateFile(self)) try reclaimUnderPressure(self);
                return;
            }
            if (self.store.intake_closed) try reclaimUnderPressure(self);
            var view_idle = self.effects == null;
            if (self.effects) |manager| {
                view_idle = try self.effectSlice(manager);
                if (!view_idle and stopRequested(self)) return;
                reportViewProgress(self, manager);
            }
            owner_page: {
                if (self.owner_rebuild != null) {
                    self.publishOwners() catch |failure| {
                        if (failure != error.StaleEffect) return failure;
                        break :owner_page;
                    };
                    if (self.owner_rebuild != null) return;
                }
            }
            if (self.dns) |resolver| {
                const result = try resolver.pollDns();
                if (result.kind == .ready) {
                    const owner = result.source orelse return error.UnboundRequiredConsumer;
                    for (self.jails) |*jail| if (jail.consumer) |consumer| {
                        if (jail.retiring or !std.mem.eql(u8, consumer.settings.jail, owner.settings.jail)) continue;
                        jail.session.?.resumeConsumer(owner.incarnation) catch |failure| {
                            if (failure == error.SourceRepairPending or failure == error.SourceInterventionRequired) {
                                try self.publishSource(jail);
                                break;
                            }
                            if (pipeline.Pipeline.commitBlocked(failure)) {
                                try self.publishBlocked(jail, failure);
                            } else if (failure != error.ConsumerPending and failure != error.ConsumerExpired and failure != error.EffectExpired) return failure;
                        };
                        try self.publishJail(jail);
                        break;
                    };
                }
            }
            publishDnsHolds(self);
            if (try self.retireRemovedJail()) return;
            try self.advanceDisabledJails();
            try applyBanLists(self);
            const now_ms = monotonic(self);
            try self.expireIgnoreEntries(now_ms);
            try self.retrySelfAddresses(now_ms);
            const committed = self.gate.snapshot().committed_records;
            const quiet = view_idle and !self.effect_backlog and !self.maintenance_progress and committed == self.last_committed_records;
            const slow_due = self.published_pool.pending or !quiet or now_ms -| (self.last_slow_tick_ms orelse 0) >= quiet_interval_ms;
            self.last_committed_records = committed;
            if (slow_due) {
                self.last_slow_tick_ms = now_ms;
                if (self.effects) |manager| {
                    if (view_idle or manager.last_readback_ns != null) {
                        const published = owners: {
                            self.publishOwners() catch |failure| {
                                if (failure != error.StaleEffect) return failure;
                                break :owners false;
                            };
                            break :owners true;
                        };
                        if (published and self.owner_rebuild != null) return;
                        for (self.jails) |*jail| if (!jail.retiring) try self.publishJail(jail);
                    }
                } else for (self.jails) |*jail| if (!jail.retiring) try self.publishJail(jail);
                try self.publishPool(now_ms);
            }
            const effect_epoch = self.store.effect_publication_epoch;
            // Why: A record committed below can create effect work after this turn's effect slice ran, so that turn must not sleep first.
            defer if (self.effects != null and self.store.effect_publication_epoch != effect_epoch) {
                self.effect_backlog = true;
            };
            for (self.jails) |*jail| {
                if (jail.retiring) continue;
                jail.session.?.poll() catch |failure| {
                    if (failure == error.SourceRepairPending or failure == error.SourceInterventionRequired) {
                        try self.publishSource(jail);
                        continue;
                    }
                    if (pipeline.Pipeline.commitBlocked(failure)) {
                        if (comptime build_options.diag) diag_mod.event(.commit_refused, .{ .subject = jail.name, .cause = @errorName(failure) });
                        try self.publishBlocked(jail, failure);
                        continue;
                    }
                    if (failure == error.EffectExpired or failure == error.ConsumerExpired or failure == error.ConsumerPending) continue;
                    if (self.gate.snapshot().phase != .healthy) return failure;
                    const diagnostic = journalFailureDetail(jail, failure);
                    self.mutex.lockUncancelable(shared.runtime.io());
                    const changed = jail.source_error == null or jail.source_error.? != failure or !std.meta.eql(jail.source_diagnostic, diagnostic);
                    jail.source_error = failure;
                    jail.source_diagnostic = diagnostic;
                    jail.healthy = false;
                    self.mutex.unlock(shared.runtime.io());
                    if (changed) {
                        if (comptime build_options.diag) diag_mod.event(.source_paused, .{ .subject = jail.name, .cause = @errorName(failure) });
                        if (jail.session.? == .journal) logJournalFailure(jail, failure, diagnostic) else std.log.err(
                            "native jail {s}: {s}; source stuck, retried on every poll; see fail2zig status",
                            .{ jail.name, @errorName(failure) },
                        );
                        try self.refreshSourceStatus(jail);
                    }
                    continue;
                };
                try self.publishSource(jail);
            }
            // Why: Natural expiries run after this turn's admissions and confirmations, one group per turn, so they never delay a new ban.
            if (self.effects) |manager| if (try manager.expireGroup()) {
                self.effect_backlog = true;
            };
            // Why: At most one list chunk a turn, after the active work and the expiry group and before the standing batch.
            if (try self.listTurn()) self.effect_backlog = true;
            // Why: One standing batch a turn, after the active work and the expiry group, so a load delays a new ban by one batch at most.
            if (self.effects) |manager| if (try manager.standingStep()) {
                self.effect_backlog = true;
            };
            try retainRecords(self, now_ms);
            if (slow_due) self.gates.slow += 1;
            if (slow_due and self.fairness.maintenanceDue(now_ms)) {
                self.gates.due += 1;
                self.fairness.maintained(now_ms);
                maintenanceTurn(self) catch |failure| switch (failure) {
                    error.MaintenancePinned, error.StaleMaintenance => {},
                    else => return failure,
                };
            }
            if (slow_due) reportMaintenanceGates(self, now_ms);
            if (slow_due) {
                if (try self.store.admissionClock()) |floor| {
                    self.mutex.lockUncancelable(shared.runtime.io());
                    self.worker_observation.wall_floor_us = if (self.worker_observation.wall_floor_us) |prior| @max(prior, floor.us) else floor.us;
                    self.mutex.unlock(shared.runtime.io());
                }
            }
            if (comptime build_options.diag) diag_mod.ingestBacklog(self.jails);
            if (comptime build_options.diag) self.store.diagSweep();
        }

        // Holds: A jail's dns_hold changes only under the coordinator mutex, so a status capture never reads a half-copied path.
        fn publishDnsHolds(self: *Coordinator) void {
            var found: [daemon.max_jails * daemon.max_sources_per_jail]consumer_runtime.Hold = undefined;
            const count = if (self.dns) |resolver| resolver.holds(&found) else 0;
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            for (self.jails) |*jail| {
                const hold = for (found[0..count]) |candidate| {
                    if (std.mem.eql(u8, candidate.jail, jail.name)) break candidate;
                } else {
                    jail.dns_hold = null;
                    continue;
                };
                const path: ?[]const u8 = if (jail.session) |session| switch (session) {
                    .file => |file| file.sourcePath(hold.source),
                    else => null,
                } else null;
                if (jail.dns_hold) |*prior| {
                    const prior_path: ?[]const u8 = if (prior.path_len) |len| prior.path[0..len] else null;
                    const same_path = if (path) |text| prior_path != null and std.mem.eql(u8, prior_path.?, text) else prior_path == null;
                    if (prior.since_ms == hold.since_ms and std.mem.eql(u8, prior.cause, hold.cause) and same_path) continue;
                }
                jail.dns_hold = .{ .cause = hold.cause, .since_ms = hold.since_ms, .path_len = null, .path = undefined };
                // Why: A path longer than PATH_MAX cannot be opened (open(2) ENAMETOOLONG), so a held source never has one.
                if (path) |text| if (text.len <= jail.dns_hold.?.path.len) {
                    @memcpy(jail.dns_hold.?.path[0..text.len], text);
                    jail.dns_hold.?.path_len = text.len;
                };
            }
        }

        fn applyBanLists(self: *Coordinator) !void {
            for (self.jails) |*jail| {
                if (!jail.banlist_pending or jail.retiring or !jail.admin_enabled) continue;
                if (jail.banlist_waiting != 0 and monotonic(self) -| jail.banlist_retry_ms < quiet_interval_ms) continue;
                const jail_cfg = findConfigJail(self.live_cfg, jail.name) orelse {
                    jail.banlist_pending = false;
                    continue;
                };
                var entries: [native_banip.max_banip_entries]ban_origin.BanListEntry = undefined;
                const count = try native_banip.effectiveBanList(self.live_cfg, jail_cfg, &entries);
                if (self.effects == null or !self.jailEnforces(jail)) {
                    if (count != 0) std.log.warn("native: jail={f} is log-only; its {d} banip entries are not enforced", .{ shared.types.fmtEscapes(jail.name), count });
                    jail.banlist_pending = false;
                    continue;
                }
                var timed: usize = 0;
                for (0..count) |index| if (entries[index].duration_s != null) {
                    std.mem.swap(ban_origin.BanListEntry, &entries[timed], &entries[index]);
                    timed += 1;
                };
                const now = self.clock.wallUs();
                const change = try self.store.applyBanList(jail.name, entries[0..timed], now);
                const ceiling = self.live_cfg.global.standing_ceiling;
                const standing = try StandingConfig.applyStandingBanList(&self.store, jail.name, entries[timed..count], ceiling, now);
                if (comptime build_options.diag) diag_mod.limit(.standing_entries, std.math.cast(u64, self.store.currentBanCounts().standing) orelse 0, ceiling);
                if (self.effects) |manager| {
                    if (standing.added != 0) manager.standing_publish = 0;
                    if (standing.lifted != 0) manager.standing_retire = 0;
                }
                const waiting = change.pending +| standing.pending;
                const moved = waiting != jail.banlist_waiting;
                jail.banlist_pending = waiting != 0;
                jail.banlist_retry_ms = monotonic(self);
                jail.config_bans +|= change.added +| standing.added;
                if (change.added != 0 or change.lifted != 0 or change.expired != 0 or moved)
                    std.log.info(
                        "native: jail={f} banip applied: {d} added, {d} lifted, {d} unchanged, {d} expired, {d} waiting for the active cap or state-file capacity",
                        .{ shared.types.fmtEscapes(jail.name), change.added, change.lifted, change.unchanged, change.expired, change.pending },
                    );
                if (standing.added != 0 or standing.lifted != 0 or (moved and standing.pending != 0))
                    std.log.info(
                        "native: jail={f} permanent banip applied: {d} added, {d} lifted, {d} unchanged, {d} waiting for the standing ceiling or state-file capacity",
                        .{ shared.types.fmtEscapes(jail.name), standing.added, standing.lifted, standing.unchanged, standing.pending },
                    );
                jail.banlist_waiting = waiting;
            }
        }

        fn reportMaintenanceGates(self: *Coordinator, now_ms: u64) void {
            if (self.last_gate_report_ms) |last| if (now_ms -| last < 10_000) return;
            const g = self.gates;
            if (std.meta.eql(g, MaintenanceGates{})) return;
            std.log.debug(
                "native: maintenance gates: slow={d} due={d} turns={d} unhealthy_gate={d} step={d}/{d}/{d} record_passes={d} record_deletes={d} records_parked={d}",
                .{ g.slow, g.due, g.turns, g.unhealthy_gate, g.step_progress, g.step_returned, g.step_wait, g.record_passes, g.record_deletes, g.records_parked },
            );
            self.last_gate_report_ms = now_ms;
            self.gates = .{};
        }

        fn reportViewProgress(self: *Coordinator, manager: *effect_runtime.Manager) void {
            const now_ms = monotonic(self);
            if (self.last_view_report_ms) |last| if (now_ms -| last < 10_000) return;
            const c = manager.counters;
            if (std.meta.eql(c, self.last_view_counters)) return;
            std.log.debug(
                "native: effect view: rebuilds={d} restarted={d} incremental={d} readbacks={d} interrupted={d} entries={d} installed={d} ready={} pending={d} overdue={d} blocking={d} expiry_batches={d}/{d} retired={d}/{d} examined={d} pinned={d}/{d} refused={d}",
                .{
                    c.rebuilds_completed,
                    c.rebuild_restarts,
                    c.incremental_updates,
                    c.full_readbacks,
                    c.dump_interrupted,
                    manager.count,
                    manager.installed_live,
                    manager.status.ready,
                    c.pending,
                    c.overdue,
                    c.overdue_blocking,
                    c.expiries_prepared,
                    c.expiry_batches,
                    self.retired_total,
                    self.retire_batches,
                    self.retire_examined,
                    self.retire_pinned_state,
                    self.retire_pinned_effect,
                    self.retire_refused,
                },
            );
            self.last_view_report_ms = now_ms;
            self.last_view_counters = c;
        }

        fn maintenanceMark(self: *Coordinator) !MaintenanceMark {
            return .{ .committed = self.gate.snapshot().committed_records, .epoch = self.store.effect_publication_epoch };
        }

        fn cleanupRecords(self: *Coordinator) !void {
            const now_ms = monotonic(self);
            if (std.meta.eql(self.records_idle, try maintenanceMark(self)) and now_ms -| self.records_idle_since_ms < maintenance_idle_ms) {
                self.gates.records_parked += 1;
                return;
            }
            self.records_idle = null;
            self.gates.record_passes += 1;
            switch (try self.store.cleanupRecords(.{ .prepared_us = self.clock.wallUs(), .context = self, .read = wallClockEffect })) {
                .deleted => {
                    self.gates.record_deletes += 1;
                    self.maintenance_progress = true;
                },
                .scanned => self.maintenance_progress = true,
                .idle => {
                    self.records_idle = try maintenanceMark(self);
                    self.records_idle_since_ms = now_ms;
                },
            }
        }

        fn fullStateFile(self: *Coordinator) bool {
            const gate = self.gate.snapshot();
            if (gate.phase != .paused or !gate.has_been_healthy or !self.store_open or self.store.reopen_required or self.store.api.get_autocommit(self.store.db) == 0) return false;
            const failure = gate.last_failure orelse return false;
            return failure.cause == error.StorageFull or failure.cause == error.StorageCapacity;
        }

        fn reclaimUnderPressure(self: *Coordinator) !void {
            const now_ms = monotonic(self);
            if (self.reclaim_ms) |last| if (now_ms -| last < health.Fairness.maintenance_interval_ms) return;
            self.reclaim_ms = now_ms;
            defer self.store.maintenance_operation = null;
            const cleanup = self.store.cleanupRecords(.{ .prepared_us = self.clock.wallUs(), .context = self, .read = wallClockEffect }) catch |failure| switch (failure) {
                error.MaintenancePinned, error.StaleMaintenance => .idle,
                else => return failure,
            };
            if (cleanup == .idle) _ = try self.store.shedStep(&self.shed);
            noteRecordsShed(self, now_ms);
        }

        // Does:  Runs a retention pass on the first healthy turn, every retention_interval_ms after, and each turn while one leaves more.
        fn retainRecords(self: *Coordinator, now_ms: u64) !void {
            if (self.retention_due_ms) |due| if (now_ms < due) return;
            const pass = try self.store.retainRecords(self.clock.wallUs(), self.live_cfg.global.history_retention);
            self.retention_due_ms = if (pass.more) now_ms else now_ms +| retention_interval_ms;
        }

        fn noteRecordsShed(self: *Coordinator, now_ms: u64) void {
            const through_us = self.shed.records_through_us orelse return;
            if (self.shed.records == self.records_logged) return;
            if (self.records_notice_ms) |last| if (now_ms -| last < records_notice_interval_ms) return;
            self.records_notice_ms = now_ms;
            self.records_logged = self.shed.records;
            const older_s = @divFloor(@max(0, self.clock.wallUs() -| through_us), std.time.us_per_s);
            std.log.warn("state file full: ban records older than {d}s removed; history_retention asks for {d}s", .{ older_s, self.live_cfg.global.history_retention });
        }

        fn maintenanceTurn(self: *Coordinator) !void {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.maintenance) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            self.gates.turns += 1;
            if (self.gate.snapshot().phase != .healthy or self.jails.len == 0) {
                self.gates.unhealthy_gate += 1;
                return;
            }
            self.maintenance_progress = false;
            try self.retirementStep();
            try cleanupRecords(self);
            const now_ms = monotonic(self);
            const step_idle = !self.store.intake_closed and std.meta.eql(self.maintenance_idle, try maintenanceMark(self)) and now_ms -| self.maintenance_idle_since_ms < maintenance_idle_ms;
            var record_idle = false;
            // Why: The mark is taken after this turn's own writes, so only changes made elsewhere end the idle period.
            defer if (record_idle or step_idle) {
                self.maintenance_idle = maintenanceMark(self) catch null;
                if (record_idle) self.maintenance_idle_since_ms = now_ms;
            };
            if (!step_idle) self.maintenance_idle = null;
            switch (if (step_idle) .idle else try self.store.maintenanceStep(.{ .shed = &self.shed })) {
                .progress => {
                    self.maintenance_progress = true;
                    self.gates.step_progress += 1;
                    self.gates.step_returned += 1;
                },
                .wait => {
                    self.maintenance_progress = true;
                    self.gates.step_wait += 1;
                },
                .idle => record_idle = !step_idle,
            }
            noteRecordsShed(self, now_ms);
        }

        pub fn stop(self: *Coordinator) void {
            self.stop_mutex.lockUncancelable(shared.runtime.io());
            self.stopping = true;
            self.wake.signal(shared.runtime.io());
            self.stop_mutex.unlock(shared.runtime.io());
            if (self.thread) |thread| {
                thread.join();
                self.thread = null;
            }
        }
    };
}
