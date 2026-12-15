// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Retires removed and unconfigured jails and old retry subjects in bounded steps.
// Holds: A retry-retirement batch that yields halves the next batch size and never drops it below one row.

const std = @import("std");
const shared = @import("shared");
const effect = @import("../effect/effect.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const firewall = @import("../firewall/inspection.zig");
const durable = @import("../store/store.zig");
const daemon = @import("daemon.zig");
const max_jails = daemon.max_jails;
const tick_wait_ns = daemon.tick_wait_ns;
const Jail = daemon.Jail;
const destroyZone = daemon.destroyZone;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const stopRequested = Coordinator.stopRequested;
        const wallClockEffect = Coordinator.wallClockEffect;
        const dropRuntimeJail = Coordinator.dropRuntimeJail;
        const findConfigJail = Coordinator.findConfigJail;

        fn retirementWait(self: *Coordinator) void {
            self.stop_mutex.lockUncancelable(shared.runtime.io());
            defer self.stop_mutex.unlock(shared.runtime.io());
            if (!self.stopping) self.wake.waitTimeout(shared.runtime.io(), &self.stop_mutex, .{ .duration = .{ .clock = .awake, .raw = .fromNanoseconds(tick_wait_ns) } }) catch {};
        }

        fn finishRetirementTurn(self: *Coordinator, intent: durable.Store.JailRetirementIntent) !?durable.Store.JailRetirementPage {
            const now = self.clock.wallUs();
            const clock: effect.Clock = .{ .prepared_us = now, .context = self, .read = wallClockEffect };
            if (try self.store.readInstallation() == null)
                return try self.store.finishJailRetirement(.{ .intent = intent, .verification = .no_installation }, clock);
            try self.ensureRetirementEffects();
            const manager = self.effects.?;
            const before = .{ self.store.effect_publication_epoch, manager.view_revision, manager.counters.full_readbacks };
            const outcome = manager.observeRetirement(intent) catch |failure| {
                if (failure != error.InstallationLost) return failure;
                _ = manager.installationLost();
                return null;
            };
            const after = .{ self.store.effect_publication_epoch, manager.view_revision, manager.counters.full_readbacks };
            if (self.gate.snapshot().phase != .healthy and !std.meta.eql(before, after)) {
                self.startup_retirement_progress +|= 1;
                self.reportStartup(.maintenance, "jail retirement withdrawal", self.startup_retirement_progress, 0);
            }
            switch (outcome) {
                .verified => |proof| return try self.store.finishJailRetirement(proof, clock),
                .step => |step| switch (step) {
                    .fatal => |failure| return failure,
                    .idle, .progress => return null,
                    .stop => if (stopRequested(self)) return error.NativeStartupStopped else return null,
                    .wait => {
                        if (self.gate.snapshot().phase != .healthy) retirementWait(self);
                        return null;
                    },
                },
            }
        }

        const Retired = struct { bans: u32, deleted: u64 };

        fn prepareRetirement(self: *Coordinator, intent: durable.Store.JailRetirementIntent) !Retired {
            var cursor: durable.Store.JailRetirementCursor = .{};
            var max_rows: u8 = 64;
            var bans_lifted: u32 = 0;
            var deleted_rows: u64 = 0;
            while (cursor.phase != .finish) {
                if (stopRequested(self)) return error.NativeStartupStopped;
                const now = self.clock.wallUs();
                const page = try self.store.retireJailPage(intent.jail.slice(), cursor, max_rows, now, .{ .prepared_us = now, .context = self, .read = wallClockEffect });
                if (page.yielded) {
                    max_rows = @max(1, max_rows / 2);
                    continue;
                }
                cursor = page.next;
                if (page.standing_retired != 0) if (self.effects) |manager| {
                    manager.standing_retire = 0;
                };
                bans_lifted = std.math.add(u32, bans_lifted, page.bans_lifted) catch return error.EffectCapacity;
                deleted_rows +|= page.deleted_rows;
                self.startup_retirement_progress +|= 1;
                var label: [96]u8 = undefined;
                self.reportStartup(
                    .maintenance,
                    std.fmt.bufPrint(&label, "jail retirement: {d} bans retired, {d} deleted", .{ bans_lifted, deleted_rows }) catch "jail retirement",
                    self.startup_retirement_progress,
                    0,
                );
            }
            return .{ .bans = bans_lifted, .deleted = deleted_rows };
        }

        // Why: A previous start can have left the placement and its kernel work after deleting the jail intent.
        fn settleRetirements(self: *Coordinator) !void {
            var authority: effect_runtime.RetirementAuthority = .withdraw_only;
            var after: i64 = 0;
            var items: [firewall.max_withdraw_messages]durable.Store.standing_work.Single = undefined;
            while (true) {
                if (stopRequested(self)) return error.NativeStartupStopped;
                const page = try self.store.retirementPage(after, &items, .jail);
                if (page.kept == 0) {
                    after = page.next orelse return;
                    continue;
                }
                after = std.math.sub(i64, items[0].id, 1) catch return error.InvalidEffect;
                try self.ensureRetirementEffects();
                const manager = self.effects.?;
                const step = manager.settleRetirement(items[0..page.kept], page.active, authority) catch |failure| switch (failure) {
                    error.InstallationLost => manager.installationLost(),
                    error.EffectReconciliationRequired => {
                        if (self.retirement_manager_only or manager.withdrawn or authority == .enforcing) return failure;
                        // Why: A surviving claim can need a shorter deadline or a range rebuild under the ordinary runtime bindings.
                        try self.validateAdmission();
                        // Why: Restored ranges must respect effective exceptions before the new configuration takes its deadlines.
                        try self.rebuildIgnoreLists(.preview);
                        manager.storageReopened();
                        authority = .enforcing;
                        continue;
                    },
                    else => return failure,
                };
                switch (step) {
                    .fatal => |failure| return failure,
                    .stop => return error.NativeStartupStopped,
                    .wait => retirementWait(self),
                    .idle, .progress => {
                        self.startup_retirement_progress +|= 1;
                        self.reportStartup(.maintenance, "jail retirement withdrawal", self.startup_retirement_progress, 0);
                    },
                }
            }
        }

        fn completeStartupRetirement(self: *Coordinator, intent: durable.Store.JailRetirementIntent, retired: Retired) !void {
            while (true) {
                if (stopRequested(self)) return error.NativeStartupStopped;
                if (try finishRetirementTurn(self, intent) != null) break;
            }
            std.log.info(
                "native: jail={f} retirement completed this start: {d} bans retired, {d} operational rows deleted",
                .{ shared.types.fmtEscapes(intent.jail.slice()), retired.bans, retired.deleted },
            );
        }

        fn dropRetiringJail(self: *Coordinator, intent: durable.Store.JailRetirementIntent) !void {
            if (self.findJail(intent.jail.slice())) |jail| if (jail.retiring) {
                const index = (@intFromPtr(jail) - @intFromPtr(self.jails.ptr)) / @sizeOf(Jail);
                try removeJail(self, index);
            };
        }

        pub fn retireUnconfiguredJails(self: *Coordinator) !void {
            const cfg = self.live_cfg;
            const names = try self.allocator.alloc([]const u8, cfg.jails.len + self.jails.len);
            defer self.allocator.free(names);
            var named: usize = 0;
            for (cfg.jails) |jail| if (jail.enabled) {
                names[named] = jail.name;
                named += 1;
            };
            for (self.jails) |jail| if (!jail.retiring) {
                names[named] = jail.name;
                named += 1;
            };
            var found: [max_jails][64]u8 = undefined;
            const count = try self.store.unconfiguredJails(names[0..named], &found);
            for (found[0..count]) |*raw| {
                const name = std.mem.sliceTo(raw, 0);
                const disabled = if (findConfigJail(cfg, name)) |jail| !jail.enabled else false;
                try self.store.beginJailRetirement(name, disabled);
            }
            // Why: Until all departing claims have retired, one can look like a surviving owner of another's address.
            var intents: [max_jails]durable.Store.JailRetirementIntent = undefined;
            const pending = try self.store.jailRetirements(&intents);
            var retired: [max_jails]Retired = undefined;
            for (intents[0..pending], 0..) |intent, i| retired[i] = try prepareRetirement(self, intent);
            for (intents[0..pending]) |intent| try dropRetiringJail(self, intent);
            try self.retireUnusedSharedDns();
            try self.rekeySavedGenerations();
            try self.completeGenerationRekeys();
            settleRetirements(self) catch |failure| {
                std.log.err("native: jail retirement still awaits firewall settlement ({s})", .{@errorName(failure)});
                return failure;
            };
            for (intents[0..pending], 0..) |intent, i| try completeStartupRetirement(self, intent, retired[i]);
            if (self.retirement_manager_only) self.destroyEffects();
        }

        pub fn retireUnusedSharedDns(self: *Coordinator) !void {
            if (Coordinator.customJailCount(self.jails) != 0) return;
            if (self.dns) |resolver| {
                if (resolver.count != 0) return error.ConsumerBusy;
                resolver.destroy();
                self.dns = null;
            }
            while (true) {
                if (stopRequested(self)) return error.NativeStartupStopped;
                switch (try self.store.retireUnusedSharedDnsPage()) {
                    .done => return,
                    .pinned => return error.MaintenancePinned,
                    .progressed => {
                        self.startup_retirement_progress +|= 1;
                        self.reportStartup(.maintenance, "unused shared DNS retirement", self.startup_retirement_progress, 0);
                    },
                }
            }
        }

        fn logJailRemoved(name: []const u8, bans_lifted: u32) void {
            std.log.info("native: jail={f} removed: {d} bans lifted", .{ shared.types.fmtEscapes(name), bans_lifted });
        }

        pub fn retireRemovedJail(self: *Coordinator) !bool {
            var visited: usize = 0;
            while (visited < self.jails.len) : (visited += 1) {
                const index = self.removal_next_jail % self.jails.len;
                self.removal_next_jail = (index + 1) % self.jails.len;
                const jail = &self.jails[index];
                if (!jail.retiring) continue;
                const intent = try self.store.jailRetirement(jail.name) orelse return error.InvalidRecord;
                if (jail.removal_cursor.phase == .finish) {
                    if (self.effects) |manager| if (manager.withdrawn) return false;
                    if (try self.store.jailHoldsPlacements(jail.name)) return false;
                    self.effect_backlog = true;
                    const finished = finishRetirementTurn(self, intent) catch |failure| {
                        if (failure != error.StaleEffect) return failure;
                        jail.removal_cursor = .{};
                        return false;
                    };
                    if (finished == null) return false;
                    logJailRemoved(jail.name, jail.removal_bans_lifted);
                    try removeJail(self, index);
                    try self.gate.requestRebuild();
                    return true;
                }
                self.effect_backlog = true;
                const now = self.clock.wallUs();
                const page = self.store.retireJailPage(jail.name, jail.removal_cursor, jail.removal_max_rows, now, .{ .prepared_us = now, .context = self, .read = wallClockEffect }) catch |failure| {
                    if (failure == error.EffectReconciliationRequired) return false;
                    return failure;
                };
                if (page.yielded) {
                    jail.removal_max_rows = @max(1, jail.removal_max_rows / 2);
                    return false;
                }
                jail.removal_cursor = page.next;
                if (page.standing_retired != 0) if (self.effects) |manager| {
                    manager.standing_retire = 0;
                };
                jail.removal_bans_lifted = std.math.add(u32, jail.removal_bans_lifted, page.bans_lifted) catch return error.EffectCapacity;
                return false;
            }
            return false;
        }

        fn removeJail(self: *Coordinator, index: usize) !void {
            for (self.jails[index + 1 ..]) |*later| if (later.session) |source| {
                const snapshot = try source.exportRecovery();
                if (later.source_snapshot) |old| old.destroy();
                later.source_snapshot = snapshot;
            };
            for (self.jails[index..]) |*jail| dropRuntimeJail(jail);
            const removed = &self.jails[index];
            if (removed.source_snapshot) |value| value.destroy();
            removed.source_snapshot = null;
            self.mutex.lockUncancelable(shared.runtime.io());
            var gone = removed.*;
            std.mem.copyForwards(Jail, self.jails[index..], self.jails[index + 1 ..]);
            self.jails = self.jail_storage[0 .. self.jails.len - 1];
            self.mutex.unlock(shared.runtime.io());
            self.releaseJail(&gone);
        }

        pub fn retirementStep(self: *Coordinator) !void {
            var visited: usize = 0;
            while (visited < self.jails.len) : (visited += 1) {
                const jail = &self.jails[self.retire_jail % self.jails.len];
                self.retire_jail = (self.retire_jail + 1) % self.jails.len;
                if (jail.retiring) continue;
                const session = jail.session orelse continue;
                const now_us = self.clock.wallUs();
                const generation = session.generation();
                const effect_revision = try self.store.maintenanceEffectRevision();
                var pass = jail.retirement;
                const changed = (if (pass.effect_revision) |mark| mark != effect_revision else false) or
                    (if (pass.generation) |mark| !std.mem.eql(u8, &mark, &generation) else false);
                if (pass.parked) {
                    if (!changed and (pass.next_us == null or now_us < pass.next_us.?)) continue;
                    pass = .{ .max = pass.max };
                } else if (changed) pass.dirty = true;
                const fence = durable.Store.CleanupFence{
                    .jail = jail.name,
                    .source = "@retired",
                    .generation = generation,
                    .jail_revision = try self.store.revision(jail.name),
                    .consumer_revision = try self.store.maintenanceConsumerRevision(),
                    .effect_revision = effect_revision,
                    .clock = .{ .prepared_us = now_us, .context = self, .read = wallClockEffect },
                };
                const batch = self.store.retireRetrySubjects(fence, pass.after, now_us, jail.policy.window_us, pass.max) catch |failure| switch (failure) {
                    error.StaleMaintenance, error.MaintenancePinned, error.RetryAdmissionRequired => {
                        self.retire_refused += 1;
                        return;
                    },
                    else => return failure,
                };
                if (batch.yielded) {
                    // Why: A yielded batch rolled back cleanly, so jail.retirement keeps its marks and cursor; only the batch size halves.
                    jail.retirement.max = @max(1, pass.max / 2);
                    self.maintenance_progress = true;
                    return;
                }
                if (batch.last) |last| pass.after = last;
                if (batch.next_check_us) |next| pass.next_us = if (pass.next_us) |prior| @min(prior, next) else next;
                pass.effect_revision = batch.effect_revision;
                pass.generation = generation;
                var restarted = false;
                if (batch.exhausted) {
                    if (pass.dirty or (if (pass.next_us) |next| now_us >= next else false)) {
                        // Why: Restarting from the first subject revisits those behind the cursor after outside changes or a due recheck.
                        pass = .{ .effect_revision = batch.effect_revision, .generation = generation, .max = pass.max };
                        restarted = true;
                    } else {
                        pass.after = null;
                        pass.parked = true;
                    }
                }
                jail.retirement = pass;
                self.retire_examined += batch.examined;
                self.retire_pinned_state += batch.pinned_state;
                self.retire_pinned_effect += batch.pinned_effect;
                self.retire_batches += @intFromBool(batch.retired != 0);
                self.retired_total += batch.retired;
                if (batch.examined != 0 or restarted) {
                    self.maintenance_progress = true;
                    return;
                }
            }
        }

        pub fn releaseJail(self: *Coordinator, jail: *Jail) void {
            if (jail.custom_plan) |value| value.destroy();
            jail.plan.deinit(self.allocator);
            destroyZone(self.allocator, jail.zone);
            if (jail.source_status_arena) |*arena| arena.deinit();
            self.allocator.free(jail.name);
        }
    };
}
