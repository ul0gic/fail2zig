// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Recovers storage, effects, ownership and sources into runtime state at startup and after a storage failure.
// Holds: The state path must still name, without following a symlink, the regular file whose lock is held; anything else refuses.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const effect = @import("../effect/effect.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const consumer_runtime = @import("../runtime/consumer_runtime.zig");
const resource = @import("../runtime/resource_budget.zig");
const durable = @import("../store/store.zig");
const sessions = @import("../source/file_session.zig");
const journal_sessions = @import("../source/journal_session.zig");
const health = @import("../platform/storage_health.zig");
const recovery = @import("../source/recovery.zig");
const build_options = @import("build_options");
const clock_mod = @import("../time/clock.zig");
const daemon = @import("daemon.zig");
const max_jails = daemon.max_jails;
const max_sources_per_jail = daemon.max_sources_per_jail;
const recovery_validation_budget_ns = daemon.recovery_validation_budget_ns;
const Source = daemon.Source;
const Jail = daemon.Jail;
const logStateOpenFailure = daemon.logStateOpenFailure;
const lockFirewallNamespace = daemon.lockFirewallNamespace;
const preflightBackend = daemon.preflightBackend;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const monotonic = Coordinator.monotonic;
        const bindDecay = Coordinator.bindDecay;
        const setJailPaused = Coordinator.setJailPaused;
        const wallClock = Coordinator.wallClock;
        const sessionProcessor = Coordinator.sessionProcessor;
        const journalFailureDetail = Coordinator.journalFailureDetail;
        const logJournalFailure = Coordinator.logJournalFailure;
        const verify_interval_ns = Coordinator.verify_interval_ns;
        const audit_interval_ns = Coordinator.audit_interval_ns;

        pub fn driver(self: *Coordinator) recovery.Driver {
            return .{
                .store = &self.store,
                .gate = &self.gate,
                .clock = .{ .generation = @as([32]u8, @splat(0)), .clock_context = &self.clock, .clock = clock_mod.wallTimestamp },
                .hooks = .{ .context = self, .storage = recoverStorage, .state = recoverState, .ownership = recoverOwnership, .sources = recoverSources, .turn = recoverTurn },
            };
        }

        fn recoverTurn(stage: health.RecoveryStep, ctx: ?*anyopaque) !bool {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const generation = self.gate.snapshot().generation;
            if (self.recovery_generation == null or self.recovery_generation.? != generation) {
                self.recovery_generation = generation;
                self.restore_jail = 0;
                self.verify_jail = 0;
                self.ownership_fenced = false;
                self.rebuild_phase = .maintenance;
                if (self.gate.snapshot().has_been_healthy) {
                    self.maintenance_validation = .{};
                    self.maintenance_validated = false;
                }
                self.validation_phase = .sources;
                self.validation_jail = 0;
                self.consumer_cursor_len = 0;
                self.consumer_scan_revision = null;
            }
            switch (stage) {
                .storage => try recoverStorage(ctx),
                .state => {
                    try recoverState(ctx);
                    return self.rebuild_phase == .done;
                },
                .ownership => {
                    if (!self.ownership_fenced) {
                        try self.store.finishMaintenanceValidation(&self.maintenance_validation);
                        self.ownership_fenced = true;
                    }
                    try ensureEffects(self);
                    if (self.effects) |manager| if (!try self.effectSlice(manager)) return false;
                    try recoverOwnership(ctx);
                },
                .sources => {
                    recoverSources(ctx) catch |failure| {
                        if (failure == error.SourceRepairPending) return false;
                        return failure;
                    };
                    if (self.validation_phase != .done) {
                        // Why: A successful partial turn advanced validation, so the next worker turn resumes it without the idle wait.
                        self.effect_backlog = true;
                        return false;
                    }
                },
            }
            return true;
        }

        fn verifyNamespace(self: *Coordinator) !void {
            const selected = try std.Io.Dir.openFileAbsolute(shared.runtime.io(), self.cfg.global.firewall_namespace, .{});
            defer selected.close(shared.runtime.io());
            const current = try std.Io.Dir.openFileAbsolute(shared.runtime.io(), "/proc/self/ns/net", .{});
            defer current.close(shared.runtime.io());
            const a = try sys.fstat(selected.handle);
            const b = try sys.fstat(current.handle);
            if (a.dev != b.dev or a.ino != b.ino) return error.FirewallNamespaceMismatch;
            const held = try sys.fstat((self.namespace_lock orelse return error.NativeNamespaceLockRequired).handle);
            if (a.dev != held.dev or a.ino != held.ino) return error.FirewallNamespaceMismatch;
        }

        // Holds: The state path must still name, without following a symlink, the regular file whose lock is held; anything else refuses.
        pub fn verifyStateIdentity(self: *Coordinator) !void {
            return verifyStateIdentityUnguarded(self) catch |failure| {
                if (!std.meta.eql(self.last_identity_failure, @as(?anyerror, failure))) {
                    logStateOpenFailure("authority identity check", self.cfg.global.state_file, failure, .{});
                    self.last_identity_failure = failure;
                }
                return failure;
            };
        }

        fn verifyStateIdentityUnguarded(self: *Coordinator) !void {
            const held = try sys.fstat((self.authority_lock orelse return error.NativeAuthorityLockRequired).handle);
            const selected = try sys.fstatat(std.posix.AT.FDCWD, self.cfg.global.state_file, std.posix.AT.SYMLINK_NOFOLLOW);
            if (held.dev != selected.dev or held.ino != selected.ino or !std.posix.S.ISREG(selected.mode)) return error.NativeStateReplaced;
            self.last_identity_failure = null;
        }

        // Holds: A saved installation must equal the startup one; a new one is recorded only when none was persisted before the probe.
        fn ensureEffects(self: *Coordinator) !void {
            if (self.effects != null) {
                try verifyNamespace(self);
                return;
            }
            var enforcing = false;
            for (self.jails) |*jail| enforcing = enforcing or self.jailEnforces(jail);
            if (!enforcing) return;
            try verifyNamespace(self);
            var installation = try self.store.readInstallation();
            const selected = self.startup_installation orelse return error.NoFirewallBackend;
            if (installation) |saved| {
                if (!std.meta.eql(saved, selected)) return error.InstallationMismatch;
            } else if (self.startup_installation_persisted) return error.InstallationMismatch else {
                try self.store.admitInstallation(selected, .{ .selector = selected.selector(), .disposition = .verified_absent });
                installation = selected;
            }
            try constructEffects(self, installation.?);
        }

        pub fn carryUpgrade(self: *Coordinator) !void {
            const upgrade = @import("../runtime/upgrade30.zig");
            const phase = try upgrade.progress(&self.store) orelse return;
            try ensureEffects(self);
            const manager = self.effects orelse return error.NoFirewallBackend;
            try upgrade.run(manager, phase, if (self.startup_progress) |progress| progress.migrationHook() else null);
            try self.store.readBanCounts();
        }

        fn constructEffects(self: *Coordinator, installation: effect.Installation) !void {
            const manager = try effect_runtime.Manager.create(self.allocator, &self.store, installation);
            errdefer manager.destroy();
            manager.inspector.standing_available = self.startup_standing;
            manager.wall_context = &self.clock;
            manager.wall = clock_mod.wallRead;
            manager.monotonic_context = &self.clock;
            manager.monotonic = clock_mod.monotonicNsRead;
            manager.last_wall_us = self.clock.wallUs();
            if (comptime build_options.diag) manager.setClockRate(self.clock.rate());
            manager.verify_interval_ns = verify_interval_ns;
            if (manager.inspector.installation.transport == .nftables) {
                if (manager.inspector.subscribe()) {
                    manager.events_subscribed = true;
                    manager.verify_interval_ns = audit_interval_ns;
                } else |failure| std.log.warn("firewall nftables: kernel event subscription unavailable ({s}); verifying every {d} s instead", .{ @errorName(failure), verify_interval_ns / std.time.ns_per_s });
            }
            if (self.firewall_observation_cache) |cache| manager.attachObservationCache(cache);
            try self.publishGlobalIgnoreTo(manager, self.clock.wallUs());
            // Why: The query thread reads the manager's global ignore list under the mutex, so the pointer changes under it too.
            self.mutex.lockUncancelable(shared.runtime.io());
            self.effects = manager;
            self.mutex.unlock(shared.runtime.io());
        }

        pub fn destroyEffects(self: *Coordinator) void {
            self.mutex.lockUncancelable(shared.runtime.io());
            const effects = self.effects;
            self.effects = null;
            self.mutex.unlock(shared.runtime.io());
            if (effects) |manager| manager.destroy();
            if (self.retirement_effect_reservation) |token| self.resources.release(token) catch |failure| {
                std.log.err("native: retirement effect reservation release failed: {s}", .{@errorName(failure)});
            };
            self.retirement_effect_reservation = null;
            self.retirement_manager_only = false;
            if (self.retirement_namespace_only) {
                if (self.namespace_lock) |file| file.close(shared.runtime.io());
                self.namespace_lock = null;
                self.retirement_namespace_only = false;
            }
        }

        pub fn ensureRetirementEffects(self: *Coordinator) !void {
            if (self.effects != null) {
                try verifyNamespace(self);
                return;
            }
            var enforcing = false;
            for (self.jails) |*jail| enforcing = enforcing or self.jailEnforces(jail);
            if (enforcing) return ensureEffects(self);
            const saved = try self.store.readInstallation() orelse return error.InstallationRequired;
            if (!std.meta.eql(@as(?effect.Installation, saved), self.preflight_installation)) return error.InstallationMismatch;
            switch (preflightBackend(self.allocator, self.live_cfg, true, saved, .{})) {
                .selected => |selected| {
                    if (!std.meta.eql(selected.installation, saved)) return error.InstallationMismatch;
                    // Why: A start whose jails were all log-only detected no backend, so this is the start's one standing decision.
                    self.mutex.lockUncancelable(shared.runtime.io());
                    defer self.mutex.unlock(shared.runtime.io());
                    self.startup_standing = selected.standing;
                },
                .unavailable => |failure| return failure,
                .not_needed => return error.NoFirewallBackend,
            }
            if (comptime build_options.diag) if (self.clock.rate() == 0) return error.DiagStepModeEnforcing;
            var included = false;
            for (self.cfg.jails) |jail| if (jail.enabled and jail.effectiveBanaction(self.cfg.defaults) != .@"log-only") {
                included = true;
                break;
            };
            var cost: resource.Cost = .{};
            if (!included) {
                const component = try resource.effectCost(try resource.currentEnvironment());
                cost = try component.live.plus(component.workspace);
            }
            if (self.namespace_lock == null) cost.fds = std.math.add(usize, cost.fds, 1) catch return error.ResourceOverflow;
            self.retirement_effect_reservation = try self.resources.reserve(.effect, cost);
            self.retirement_manager_only = true;
            errdefer self.destroyEffects();
            if (self.namespace_lock == null) {
                self.namespace_lock = try lockFirewallNamespace(self.live_cfg);
                self.retirement_namespace_only = true;
            }
            try verifyNamespace(self);
            try constructEffects(self, saved);
        }

        fn recoverStorage(ctx: ?*anyopaque) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            errdefer if (self.retirement_manager_only) self.destroyEffects();
            if (self.gate.snapshot().has_been_healthy) {
                try self.verifyStateIdentity();
                if (!self.store_open or self.store.reopen_required) {
                    self.clearRetryPublication();
                    if (self.effects) |manager| manager.storageReopened();
                    if (self.store_open) {
                        self.store.close();
                        self.store_open = false;
                        self.store.last_error_code = null;
                        self.store.rollback_error_code = null;
                        self.store.reopen_required = true;
                    }
                    var open_diag: durable.OpenDiagnostic = .{};
                    self.store = durable.Store.openRuntimeDetailed(self.allocator, self.cfg.global.state_file, &open_diag) catch |err| {
                        if (!std.meta.eql(self.last_open_failure, @as(?durable.OpenDiagnostic, open_diag))) {
                            logStateOpenFailure("runtime reopen", self.cfg.global.state_file, err, open_diag);
                            self.last_open_failure = open_diag;
                        }
                        return err;
                    };
                    if (self.last_open_failure != null) std.log.info("native: state runtime reopened; recovery checks pending", .{});
                    self.last_open_failure = null;
                    self.store_open = true;
                    self.bindEffectInvalidation();
                    try self.verifyStateIdentity();
                }
                try self.admitStore();
            }
        }

        pub fn dropRuntimeJail(jail: *Jail) void {
            if (sessionProcessor(jail)) |processor| {
                jail.failures_carried +|= processor.failures_counted;
                jail.ignored_carried +|= processor.ignored_detections;
            }
            if (jail.session) |value| {
                jail.decisions_carried +|= value.decisions();
                value.destroy();
            }
            jail.session = null;
            jail.source_signature = .{};
            if (jail.consumer) |value| value.destroy();
            jail.consumer = null;
        }

        pub fn destroyRuntime(self: *Coordinator) void {
            for (self.jails) |*jail| {
                dropRuntimeJail(jail);
                if (jail.source_snapshot) |value| value.destroy();
                jail.source_snapshot = null;
            }
            if (self.dns) |value| value.destroy();
            self.dns = null;
        }

        fn validateMaintenancePages(self: *Coordinator) !bool {
            var timer = shared.clock.Timer.start() catch return self.store.validateMaintenanceTurn(&self.maintenance_validation);
            while (!try self.store.validateMaintenanceTurn(&self.maintenance_validation)) {
                if (timer.read() >= recovery_validation_budget_ns) return false;
            }
            return true;
        }

        fn recoverState(ctx: ?*anyopaque) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            switch (self.rebuild_phase) {
                .maintenance => {
                    if (!self.maintenance_validated) {
                        if (!try validateMaintenancePages(self)) return;
                        try self.store.finishMaintenanceValidation(&self.maintenance_validation);
                        self.maintenance_validated = true;
                    }
                    self.rebuild_phase = .capture;
                },
                .capture => {
                    if (self.restore_jail < self.jails.len) {
                        const jail = &self.jails[self.restore_jail];
                        if (jail.rekeyed) {
                            if (jail.source_snapshot) |old| old.destroy();
                            jail.source_snapshot = null;
                        } else if (jail.session) |source| {
                            const next = try source.exportRecovery();
                            if (jail.source_snapshot) |old| old.destroy();
                            jail.source_snapshot = next;
                        }
                        self.restore_jail += 1;
                    } else {
                        self.restore_jail = 0;
                        self.rebuild_phase = .drop;
                    }
                },
                .drop => {
                    if (self.restore_jail < self.jails.len) {
                        dropRuntimeJail(&self.jails[self.restore_jail]);
                        self.restore_jail += 1;
                    } else {
                        if (self.dns) |value| value.destroy();
                        self.dns = null;
                        self.restore_jail = 0;
                        self.rebuild_phase = .resolver;
                    }
                },
                .resolver => {
                    if (self.custom_jails != 0) {
                        if (self.dns == null) self.dns = try consumer_runtime.DnsRuntime.create(self.allocator, &self.store, .{
                            .generation = self.dns_generation,
                            .server = self.dns_server,
                            .capacity = 1024,
                            .max_sources = self.custom_jails * max_sources_per_jail,
                            .max_owned_bytes = @as(usize, self.cfg.global.native_memory_ceiling_mb) * 1024 * 1024,
                            .clock = .{ .context = self, .read_us = wallClock, .read_ms = monotonic },
                        });
                        if (!try self.dns.?.restoreTurn()) return;
                    }
                    self.rebuild_phase = .owners;
                },
                .owners => {
                    if (self.restore_jail == self.jails.len) {
                        self.validation_phase = .begin;
                        self.validation_jail = 0;
                        self.rebuild_phase = .validation;
                        return;
                    }
                    const jail = &self.jails[self.restore_jail];
                    if (jail.custom_plan) |assets| {
                        var settings = assets.settings;
                        settings.journal_origin = switch (jail.plan) {
                            .file => null,
                            .journal => |value| &value.profile,
                            .internal => null,
                        };
                        jail.consumer = try consumer_runtime.JailRuntime.create(self.allocator, &self.store, self.dns.?, .{
                            .settings = settings,
                            .programs = assets.programs,
                            .initial_ignore = assets.initial_ignore,
                            .ignore_options = assets.ignore_options,
                            .max_sources = if (jail.plan == .journal) 1 else max_sources_per_jail,
                            .max_owned_bytes = @as(usize, self.cfg.global.native_memory_ceiling_mb) * 1024 * 1024,
                        });
                    }
                    errdefer if (jail.consumer) |value| {
                        value.destroy();
                        jail.consumer = null;
                    };
                    const next: Source = switch (jail.plan) {
                        .file => |*plan| blk: {
                            var options = plan.sessionOptions();
                            options.retry = jail.policy;
                            options.on_truncation = jail.on_truncation;
                            options.suppress_retry_enforcement = self.suppress_enforcement;
                            options.gate = &self.gate;
                            options.monotonic_clock = .{ .context = self, .read = monotonic };
                            options.wall_clock = .{ .context = &self.clock, .read = clock_mod.wallRead };
                            options.clock = clock_mod.wallTimestamp;
                            options.clock_context = &self.clock;
                            if (jail.consumer) |value| {
                                options.staged_detection = value.stagedConsumer();
                                options.consumer_sources = value.consumerSources();
                            }
                            break :blk .{ .file = try sessions.Session.createDeferred(self.allocator, &self.store, options, plan.specs) };
                        },
                        .journal => |plan| blk: {
                            var options = plan.sessionOptions();
                            options.retry = jail.policy;
                            options.suppress_retry_enforcement = self.suppress_enforcement;
                            options.gate = &self.gate;
                            options.monotonic_clock = .{ .context = self, .read = monotonic };
                            options.clock = clock_mod.wallTimestamp;
                            options.clock_context = &self.clock;
                            if (jail.consumer) |value| {
                                options.staged_detection = value.stagedConsumer();
                                options.consumer_sources = value.consumerSources();
                            }
                            break :blk .{ .journal = try journal_sessions.Session.createDeferred(self.allocator, &self.store, options) };
                        },
                        .internal => |generation| .{ .internal = generation },
                    };
                    errdefer next.destroy();
                    if (jail.source_snapshot) |snapshot| try next.importRecovery(snapshot);
                    jail.session = next;
                    jail.rekeyed = false;
                    setJailPaused(jail, !jail.admin_enabled or jail.admin_paused);
                    bindDecay(jail);
                    if (jail.plan == .internal) try self.store.admitRetry(jail.name, next.generation(), jail.policy);
                    if (jail.consumer != null) {
                        self.consumer_cursor_len = 0;
                        self.consumer_scan_revision = null;
                        self.rebuild_phase = .consumers;
                    } else self.restore_jail += 1;
                },
                .consumers => {
                    const jail = &self.jails[self.restore_jail];
                    var keys: [1]durable.Store.ManifestKey = undefined;
                    const page = try self.store.consumerManifestKeysPage(
                        self.allocator,
                        jail.name,
                        if (self.consumer_cursor_len == 0) null else self.consumer_cursor[0..self.consumer_cursor_len],
                        self.consumer_scan_revision,
                        &keys,
                    );
                    defer for (keys[0..page.count]) |key| key.deinit(self.allocator);
                    self.consumer_scan_revision = page.revision;
                    for (keys[0..page.count]) |key| {
                        if (key.status != .ready) return error.MissingRequiredConsumer;
                        const expected = jail.session.?.generation();
                        if (!std.mem.eql(u8, &key.generation, &expected)) return error.ConsumerGenerationMismatch;
                        try jail.consumer.?.admitSource(key.source, expected);
                        @memcpy(self.consumer_cursor[0..key.source.len], key.source);
                        self.consumer_cursor_len = key.source.len;
                    }
                    if (!page.more) {
                        self.restore_jail += 1;
                        self.rebuild_phase = .owners;
                    }
                },
                .validation => {
                    try recoverSources(ctx);
                    if (self.validation_phase == .done) {
                        self.validation_phase = .sources;
                        self.validation_jail = 0;
                        self.rebuild_phase = .done;
                    }
                },
                .done => {},
            }
        }

        pub fn clearRetryPublication(self: *Coordinator) void {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            self.published_pool = .{};
            self.owner_publication_pending = true;
            self.published_owners_mark = null;
            self.owner_read_epoch = null;
            self.owner_rebuild = null;
            self.metrics_state.setPoolSample(false, true, null);
        }

        fn recoverOwnership(ctx: ?*anyopaque) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            self.mutex.lockUncancelable(shared.runtime.io());
            self.owner_read_epoch = null;
            self.owner_publication_pending = true;
            self.owner_rebuild = null;
            self.mutex.unlock(shared.runtime.io());
            for (self.jails) |*jail| {
                try self.publishJail(jail);
            }
        }

        fn recoverSources(ctx: ?*anyopaque) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            switch (self.validation_phase) {
                .sources => {
                    if (self.verify_jail == self.jails.len) {
                        self.maintenance_validation = .{};
                        self.maintenance_validated = false;
                        self.validation_phase = .begin;
                        return;
                    }
                    const jail = &self.jails[self.verify_jail];
                    const verified = jail.session.?.verify() catch |failure| {
                        if (try self.startupSourceRefusal(jail, failure)) return;
                        try self.publishSource(jail);
                        if (jail.source_error == null and jail.session.? == .journal)
                            logJournalFailure(jail, failure, journalFailureDetail(jail, failure));
                        return failure;
                    };
                    if (!verified) return;
                    if (jail.session.? == .journal) {
                        try self.publishSource(jail);
                    } else {
                        self.mutex.lockUncancelable(shared.runtime.io());
                        jail.source_error = null;
                        self.mutex.unlock(shared.runtime.io());
                    }
                    self.verify_jail += 1;
                },
                .begin => {
                    if (self.dns) |resolver| {
                        try resolver.beginValidation();
                        for (self.jails) |jail| if (jail.consumer) |owner| try owner.beginValidation();
                        self.validation_phase = .resolver;
                    } else self.validation_phase = .final;
                },
                .resolver => {
                    if (try self.dns.?.validateTurn()) self.validation_phase = .owners;
                },
                .owners => {
                    if (self.validation_jail == self.jails.len) {
                        self.validation_phase = .final;
                        return;
                    }
                    if (self.jails[self.validation_jail].consumer) |owner| if (!try owner.validateTurn()) return;
                    self.validation_jail += 1;
                },
                .final => {
                    if (!self.maintenance_validated) {
                        if (!try validateMaintenancePages(self)) return;
                        self.maintenance_validated = true;
                    }
                    var names: [max_jails][]const u8 = undefined;
                    for (self.jails, 0..) |jail, i| names[i] = jail.name;
                    var manifests: usize = 0;
                    var consumer_revision: u64 = undefined;
                    if (self.dns) |resolver| {
                        var owners: [max_jails]*consumer_runtime.JailRuntime = undefined;
                        var count: usize = 0;
                        for (self.jails, 0..) |jail, i| {
                            names[i] = jail.name;
                            if (jail.consumer) |owner| {
                                owners[count] = owner;
                                count += 1;
                            }
                        }
                        try resolver.finishValidation(owners[0..count]);
                        manifests += resolver.count + resolver.validation.count + @intFromBool(resolver.authority_ready);
                        consumer_revision = resolver.validation.revision.?;
                    } else {
                        var keys: [1]durable.Store.ManifestKey = undefined;
                        const page = try self.store.consumerManifestKeysPage(self.allocator, "@shared", null, null, &keys);
                        defer for (keys[0..page.count]) |key| key.deinit(self.allocator);
                        if (page.count != 0) return error.UnboundRequiredConsumer;
                        consumer_revision = page.revision;
                    }
                    try self.store.validateConsumerOwnership(names[0..self.jails.len], manifests, consumer_revision);
                    try self.store.finishMaintenanceValidation(&self.maintenance_validation);
                    self.validation_phase = .done;
                },
                .done => {},
            }
        }
    };
}
