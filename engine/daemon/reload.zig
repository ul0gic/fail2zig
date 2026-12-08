// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Stages a configuration reload from a request or signal without waiting and applies it on the worker as one generation commit.
// Holds: Live state changes only after commitReloadGeneration succeeds, except a host address refresh, which never empties a known list.

const std = @import("std");
const shared = @import("shared");
const config = @import("../config/config.zig");
const paths = @import("../config/paths.zig");
const retry = @import("../detect/retry.zig");
const resource = @import("../runtime/resource_budget.zig");
const durable = @import("../store/store.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const reload_mod = @import("../runtime/reload.zig");
const log_level = @import("../platform/log_level.zig");
const audit = @import("../platform/audit.zig");
const ipc = @import("../net/ipc.zig");
const daemon = @import("daemon.zig");
const max_jails = daemon.max_jails;
const SelfAddresses = shared.self_addresses.SelfAddresses;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const ReloadOutcome = Coordinator.ReloadOutcome;
        const ReloadRequest = Coordinator.ReloadRequest;
        const bindDecay = Coordinator.bindDecay;
        const decayWindow = Coordinator.decayWindow;
        const findConfigJail = Coordinator.findConfigJail;
        const ignoreCell = Coordinator.ignoreCell;
        const includeJail = Coordinator.includeJail;
        const resolvedSource = Coordinator.resolvedSource;
        const wallClockEffect = Coordinator.wallClockEffect;
        const IgnoreMethods = @import("ignore.zig").Methods(Coordinator);
        pub fn jailReservationCost(jail: *const config.JailConfig, source: config.LogSource) !resource.Cost {
            var plan: resource.Plan = .{ .live = .{} };
            try includeJail(&plan, jail, source, try resource.currentEnvironment());
            var cost = try plan.live.plus(plan.restore_overlap);
            for (plan.workspaces) |workspace| cost = try cost.plus(workspace);
            return cost;
        }
        pub const ReloadOrigin = struct { request_id: [32]u8, ticket: ?ipc.Ticket, peer_uid: u32 };
        pub const Staged = union(enum) { finished: ReloadOutcome, staged };
        // Does:  Reads and classifies the configuration, then hands a live or unchanged one to the worker; the outcome is delivered later.
        pub fn stageReload(self: *Coordinator, origin: ReloadOrigin) Staged {
            const outcome = stageReloadInner(self, origin) orelse return .staged;
            return .{ .finished = outcome };
        }
        fn stageReloadInner(self: *Coordinator, origin: ReloadOrigin) ?ReloadOutcome {
            const arena = self.allocator.create(std.heap.ArenaAllocator) catch return ReloadOutcome.single(.rejected, "out of memory", .{});
            arena.* = std.heap.ArenaAllocator.init(self.allocator);
            var keep_arena = false;
            defer if (!keep_arena) {
                arena.deinit();
                self.allocator.destroy(arena);
            };
            var diag: config.Diagnostic = .{};
            const bytes = config.Config.readFile(arena.allocator(), self.config_path, &diag) catch |err|
                return ReloadOutcome.single(.rejected, "config: {s}: {s}", .{ self.config_path, @errorName(err) });
            const proposed = arena.allocator().create(config.Config) catch return ReloadOutcome.single(.rejected, "out of memory", .{});
            proposed.* = config.Config.parseDiag(arena.allocator(), bytes, &diag) catch |err| {
                var out = ReloadOutcome.single(.rejected, "config: {s}:{d}:{d}: {s}", .{ self.config_path, diag.line, diag.col, @errorName(err) });
                if (diag.hint.len != 0) addReason(&out, "{s}", .{diag.hint});
                return out;
            };
            var validation_diag: config.ValidationDiagnostic = .{};
            config.validateDiag(proposed, &validation_diag) catch |err| {
                var out = ReloadOutcome.single(.rejected, "config: validation failed: {s}", .{@errorName(err)});
                const detail = validation_diag.render(&out.reasons[1].bytes);
                out.reasons[1].len = @intCast(detail.len);
                out.reason_count = 2;
                return out;
            };
            _ = Coordinator.enabledJailCount(proposed) catch return ReloadOutcome.single(.rejected, "config: enable between 1 and {d} jails", .{max_jails});
            var collision: paths.Collision = .{};
            paths.checkCollisions(arena.allocator(), proposed, &collision) catch |err| return if (err == error.NativePathAlias)
                ReloadOutcome.single(.rejected, "config: {s} and {s}{s} are the same file", .{ collision.first, collision.second, collision.suffix })
            else
                ReloadOutcome.single(.rejected, "config: path collision check failed: {s}", .{@errorName(err)});
            const digest = reload_mod.digestBytes(bytes);
            const classified = self.inspectPublicationLocked(ReloadClassificationInput{ .proposed = proposed }, classifyReloadLocked);
            const current_generation = classified.generation;
            const classification = classified.classification;
            const out = ReloadOutcome{ .kind = switch (classification.kind) {
                .noop => .noop,
                .live => .applied,
                .restart_required => .restart_required,
                .rejected => .rejected,
            }, .generation = current_generation, .reasons = classification.reasons, .reason_count = classification.reason_count };
            // Why: The worker re-reads the host addresses and each custom jail's ignore_file, so an unchanged configuration goes there too.
            if (classification.kind != .live and classification.kind != .noop) return out;
            const request = self.allocator.create(ReloadRequest) catch return ReloadOutcome.single(.rejected, "out of memory", .{});
            request.* = .{ .config_digest = digest, .proposed = proposed, .arena = arena, .request_id = origin.request_id, .ticket = origin.ticket, .peer_uid = origin.peer_uid };
            keep_arena = true;
            self.mutex.lockUncancelable(shared.runtime.io());
            if (self.reload_active != null) {
                self.mutex.unlock(shared.runtime.io());
                self.freeRequest(request);
                return ReloadOutcome.single(.rejected, "reload already in progress", .{});
            }
            self.reload_reply_timer = self.armReplyDeadline(reload_wait_ms, Coordinator.onReloadDeadline) catch |failure| {
                self.mutex.unlock(shared.runtime.io());
                self.freeRequest(request);
                return ReloadOutcome.single(.rejected, "reply deadline timer unavailable: {s}; no state was changed", .{@errorName(failure)});
            };
            self.reload_active = request;
            self.reload_request = request;
            self.mutex.unlock(shared.runtime.io());
            return null;
        }
        pub const reload_wait_ms: u64 = 2000;
        pub fn applyReload(self: *Coordinator, request: *ReloadRequest) void {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.reload) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const was_clean = self.storeClean();
            const outcome = self.applyReloadInner(request) catch |err| switch (err) {
                error.StorageRebuilding => if (deferReload(self, request)) return else recoveringRefusal(),
                // Why: A failed commit or rollback leaves the store flagged for reopen, so whether the generation landed is unknown.
                else => if (was_clean and !self.storeClean()) ReloadOutcome.single(
                    .uncertain,
                    "reload commit result uncertain after {s}; storage reopens before the next change; run fail2zig status to see the generation in force",
                    .{@errorName(err)},
                ) else if (err == error.StorageCapacity)
                    ReloadOutcome.single(.rejected, "state file at capacity (StorageCapacity); nothing was committed and the running generation is kept; retry when fail2zig status shows intake open", .{})
                else
                    ReloadOutcome.single(.rejected, "reload rolled back before commit: {s}; nothing was committed and the running generation is kept", .{@errorName(err)}),
            };
            std.log.info("native reload: outcome={s} request={s}", .{ @tagName(outcome.kind), &std.fmt.bytesToHex(request.request_id, .lower) });
            // Why: The event loop frees the request once done is set and the mutex is released, so the worker touches nothing after this.
            self.mutex.lockUncancelable(shared.runtime.io());
            request.outcome = outcome;
            request.done = true;
            self.mutex.unlock(shared.runtime.io());
            self.wakeLoop();
        }
        // Does:  Requeues a reload for the worker's next turn while storage rebuilds after a change; false once its deadline reply is sent.
        // Holds: A requeued request carries the recovery refusal, so a deadline that finds it queued replies with that refusal.
        fn deferReload(self: *Coordinator, request: *ReloadRequest) bool {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            if (request.deadline_replied or self.reload_request != null) return false;
            request.outcome = recoveringRefusal();
            self.reload_request = request;
            return true;
        }
        fn recoveringRefusal() ReloadOutcome {
            return ReloadOutcome.single(.rejected, "reload refused: storage is still recovering from the previous change; retry", .{});
        }
        pub fn notifyReloadReady(self: *Coordinator) void {
            if (!self.reload_ready_pending or !self.readinessReport().ready) return;
            self.reload_ready_pending = false;
            if (self.notifier) |notifier| _ = notifier.ready() catch |err| std.log.warn("sd_notify READY failed after reload: {s}", .{@errorName(err)});
        }
        pub fn namedIn(names: []const []const u8, name: []const u8) bool {
            for (names) |value| if (std.mem.eql(u8, value, name)) return true;
            return false;
        }
        pub fn applyReloadInner(self: *Coordinator, request: *ReloadRequest) !ReloadOutcome {
            const proposed = request.proposed;
            // Why: Another reload can publish between staging and this turn, so the proposal is classified again against current state.
            const classified = self.inspectPublicationLocked(ReloadClassificationInput{ .proposed = proposed }, classifyReloadLocked);
            const classification = &classified.classification;
            // Why: A host address refresh writes no durable state, so an unchanged configuration needs no mutation admission.
            if (classification.kind == .noop and !self.hasAllowlistFiles()) return refreshHostAddresses(self, classified.generation);
            // Why: A rebuild after a change turns healthy without a retry, so the reload waits for it instead of being refused.
            if (self.gate.rebuilding()) return error.StorageRebuilding;
            try self.gate.admitMutation();
            if (self.notifier) |notifier| {
                _ = notifier.reloading() catch {};
                self.reload_ready_pending = true;
            }
            defer self.notifyReloadReady();
            const now = self.clock.wallUs();
            const generation = reload_mod.generationId(request.config_digest, now);
            if (classification.kind == .restart_required or classification.kind == .rejected) return .{
                .kind = if (classification.kind == .rejected) .rejected else .restart_required,
                .generation = classified.generation,
                .reasons = classification.reasons,
                .reason_count = classification.reason_count,
            };
            // Holds: A jail name still retiring is refused before any jail is built or durable state changes.
            for (proposed.jails) |jail_cfg| if (jail_cfg.enabled) {
                const runtime_retiring = if (self.findJail(jail_cfg.name)) |jail| jail.retiring else false;
                if (runtime_retiring or try self.store.jailRetirement(jail_cfg.name) != null)
                    return ReloadOutcome.single(.rejected, "jails.{s}: retirement in progress; retry after completion", .{jail_cfg.name});
            };
            if (try self.standingBanListRefusal(proposed, classification.banipSlice(), classification.jails.addedSlice())) |refusal| return refusal;
            const removed = classification.jails.removedSlice();
            var reservations: [max_jails]?resource.Token = @as([max_jails]?resource.Token, @splat(null));
            var reserved: usize = 0;
            defer for (reservations[0..reserved]) |pending| if (pending) |token| self.resources.release(token) catch |failure| {
                std.log.err("native reload: jail reservation release failed: {s}", .{@errorName(failure)});
            };
            for (classification.jails.addedSlice()) |name| {
                const jail_cfg = findConfigJail(proposed, name) orelse return error.UnknownJail;
                if (!jail_cfg.enabled) continue;
                const cost = try jailReservationCost(jail_cfg, resolvedSource(proposed, jail_cfg));
                reservations[reserved] = self.resources.reserve(.configuration, cost) catch |failure|
                    return ReloadOutcome.single(.rejected, "jails.{s}: not admitted: {s}; nothing was applied", .{ name, @errorName(failure) });
                reserved += 1;
            }
            var transitions: [max_jails]durable.Store.PolicyTransition = undefined;
            var digests: [max_jails]durable.Store.ConfigGenerationJail = undefined;
            var count: usize = 0;
            for (classification.policySlice()) |change| {
                const jail = self.findJail(change.jail) orelse return error.UnknownJail;
                const current_generation = try self.plannedGeneration(jail, .planned);
                const previous = jail.policy;
                const next_policy = change.next;
                jail.policy = next_policy;
                const next_generation = self.plannedGeneration(jail, .planned) catch |err| {
                    jail.policy = previous;
                    return err;
                };
                jail.policy = previous;
                const rebinding: ?durable.Store.CursorRebinding = switch (jail.plan) {
                    .file => |*plan| blk: {
                        const processing = plan.sessionOptions().processing;
                        break :blk .{
                            .old = @import("../source/durable_file_source.zig").FileSource.framingBinding(processing.encoding, current_generation, processing.max_record_bytes),
                            .new = @import("../source/durable_file_source.zig").FileSource.framingBinding(processing.encoding, next_generation, processing.max_record_bytes),
                        };
                    },
                    else => null,
                };
                transitions[count] = .{
                    .jail = jail.name,
                    .generation = current_generation,
                    .next_generation = next_generation,
                    .expected = previous,
                    .next = next_policy,
                    .cursor_rebinding = rebinding,
                };
                count += 1;
            }
            var custom_policies: [max_jails]?Coordinator.PreparedCustomPolicy = @as([max_jails]?Coordinator.PreparedCustomPolicy, @splat(null));
            defer for (&custom_policies) |*value| if (value.*) |*prepared| prepared.deinit(self);
            var custom_updates: [max_jails]durable.Store.ConfigConsumerUpdate = undefined;
            var custom_count: usize = 0;
            var refreshed: usize = 0;
            for (self.jails, 0..) |*jail, i| {
                if (jail.retiring or namedIn(removed, jail.name)) continue;
                custom_policies[i] = try self.prepareCustomPolicy(jail, proposed, now, false);
                if (custom_policies[i]) |*prepared| {
                    refreshed += 1;
                    if (prepared.policy.update()) |update| {
                        custom_updates[custom_count] = update;
                        custom_count += 1;
                    }
                }
            }
            var outcome = ReloadOutcome{ .kind = .applied, .generation = generation };
            var fresh_self = readHostAddresses(self, &outcome);
            defer if (fresh_self) |*list| list.deinit(self.allocator);
            const host_changed = if (fresh_self) |list| !sameAddresses(list.addresses, self.selfAddressList()) else false;
            const fresh_own: []const shared.IpAddress = if (fresh_self) |list| list.addresses else self.selfAddressList();
            var next_lists: [max_jails]?*ignore_set.EffectiveIgnore = @as([max_jails]?*ignore_set.EffectiveIgnore, @splat(null));
            defer for (next_lists) |pending| if (pending) |list| list.deinit(self.allocator);
            var next_deadlines: [max_jails]?Coordinator.PreparedIgnoreDeadlines = @as([max_jails]?Coordinator.PreparedIgnoreDeadlines, @splat(null));
            defer for (next_deadlines) |pending| if (pending) |deadlines| deadlines.deinit(self.allocator);
            var ignore_changes: usize = 0;
            for (self.jails, 0..) |*jail, i| {
                if (jail.retiring or namedIn(removed, jail.name)) continue;
                const changed = namedIn(classification.ignoreSlice(), jail.name);
                const host_moved = host_changed and !sameAddresses(
                    IgnoreMethods.hostExclusion(proposed, jail.name, fresh_own),
                    IgnoreMethods.hostExclusion(proposed, jail.name, self.selfAddressList()),
                );
                if (!changed and !host_moved) continue;
                ignore_changes += @intFromBool(changed);
                if (ignoreCell(jail) == null) continue;
                if (changed) next_deadlines[i] = try self.previewIgnoreDeadlines(proposed, jail.name, now);
                next_lists[i] = if (next_deadlines[i]) |deadlines|
                    try self.effectiveIgnoreWithDeadlines(proposed, jail.name, fresh_own, deadlines.literals, now)
                else
                    try self.effectiveIgnore(proposed, jail.name, fresh_own, .read, now);
            }
            var decays: [max_jails]retry.EscalationDecay = undefined;
            for (classification.decaySlice(), 0..) |name, i| {
                const jail_cfg = findConfigJail(proposed, name) orelse return error.UnknownJail;
                decays[i] = try decayWindow(config.resolveJailFromConfig(jail_cfg, proposed.defaults).bantime_increment_decay);
            }
            const base = self.jails.len;
            var created: usize = 0;
            errdefer for (self.jail_storage[base..][0..created]) |*jail| {
                if (jail.custom_plan != null) self.custom_jails -= 1;
                self.releaseJail(jail);
            };
            for (classification.jails.addedSlice()) |name| {
                const jail_cfg = findConfigJail(proposed, name) orelse return error.UnknownJail;
                if (!jail_cfg.enabled) continue;
                if (base + created == max_jails) return error.NativeJailLimit;
                self.jail_storage[base + created] = try self.createJail(proposed, jail_cfg, resolvedSource(proposed, jail_cfg));
                self.jail_storage[base + created].reservation = reservations[created];
                reservations[created] = null;
                created += 1;
                const jail = &self.jail_storage[base + created - 1];
                next_deadlines[base + created - 1] = try self.previewIgnoreDeadlines(proposed, jail.name, now);
                if (ignoreCell(jail) != null) {
                    next_lists[base + created - 1] = try self.effectiveIgnoreWithDeadlines(proposed, jail.name, fresh_own, next_deadlines[base + created - 1].?.literals, now);
                }
            }
            const changes = count + refreshed + ignore_changes + classification.banipSlice().len + classification.decaySlice().len + classification.jails.added_count + removed.len +
                @intFromBool(classification.retention_changed) + @intFromBool(classification.standing_ceiling_changed) + @intFromBool(classification.log_level != null);
            if (changes == 0) {
                outcome.kind = .noop;
                outcome.generation = self.published_generation;
                if (host_changed) {
                    self.mutex.lockUncancelable(shared.runtime.io());
                    IgnoreMethods.installSelfAddresses(self, fresh_self.?);
                    fresh_self = null;
                    self.mutex.unlock(shared.runtime.io());
                    for (self.jails, 0..) |*jail, i| if (next_lists[i]) |list| {
                        next_lists[i] = null;
                        self.replaceIgnoreList(jail, list);
                    };
                    reloadGlobalIgnore(self, &outcome, now);
                    reportHostChange(self, &outcome);
                }
                return outcome;
            }
            var digest_count: usize = 0;
            for (self.jail_storage[0 .. base + created], 0..) |*jail, i| {
                if (i < base and (jail.retiring or namedIn(removed, jail.name))) continue;
                var next = jail.policy;
                var next_generation = try self.plannedGeneration(jail, .planned);
                for (transitions[0..count]) |change| if (std.mem.eql(u8, change.jail, jail.name)) {
                    next = change.next;
                    next_generation = change.next_generation;
                };
                const allowlist = if (custom_policies[i]) |prepared| prepared.policy.next.payload else if (jail.consumer) |consumer| consumer.ignores.live.payload else if (jail.custom_plan) |assets| assets.initial_ignore.payload else "";
                digests[digest_count] = .{ .jail = jail.name, .digest = try reload_mod.jailDigest(jail.name, next, next_generation), .allowlist_snapshot = allowlist };
                digest_count += 1;
            }
            var ignore_updates: [max_jails]durable.Store.ConfigIgnoreUpdate = undefined;
            var ignore_count: usize = 0;
            for (self.jail_storage[0 .. base + created], 0..) |*jail, i| if (next_deadlines[i]) |deadlines| {
                ignore_updates[ignore_count] = deadlines.update(jail.name);
                ignore_count += 1;
            };
            var retention_rows: [config.max_configured_jails]durable.Store.JailRetentionLimit = undefined;
            const retention = try Coordinator.retentionUpdate(proposed, &retention_rows);
            var retired_names: [max_jails][]const u8 = undefined;
            var retired_count: usize = 0;
            for (removed) |name| if (self.findJail(name)) |jail| {
                if (jail.retiring) continue;
                retired_names[retired_count] = jail.name;
                retired_count += 1;
            };
            try self.store.commitReloadGeneration(
                transitions[0..count],
                .{ .generation = generation, .config_digest = request.config_digest, .config_path = self.config_path, .committed_us = now, .published = true, .mutation_revision = 0 },
                digests[0..digest_count],
                ignore_updates[0..ignore_count],
                custom_updates[0..custom_count],
                retired_names[0..retired_count],
                retention,
                .{ .prepared_us = now, .context = self, .read = wallClockEffect },
            );
            const committed_revision = self.store.adminRevision();
            if (classification.retention_changed or removed.len != 0 or classification.jails.added_count != 0) self.maintenance_idle = null;
            if (count != 0 or created != 0) self.gate.requestRebuild() catch |err| std.log.warn("native reload: source rebuild not started: {s}; it starts with the next recovery", .{@errorName(err)});
            self.mutex.lockUncancelable(shared.runtime.io());
            for (&custom_policies) |*value| if (value.*) |*prepared| prepared.policy.publish();
            if (committed_revision) |revision| self.published_revision = revision else |_| {}
            for (transitions[0..count]) |change| if (self.findJail(change.jail)) |jail| {
                jail.policy = change.next;
                jail.rekeyed = !std.mem.eql(u8, &change.generation, &change.next_generation);
            };
            if (classification.log_level) |level| log_level.set(std.meta.stringToEnum(std.log.Level, @tagName(level)) orelse .info);
            const old_arena = self.replaceLiveConfigLocked(request.arena, proposed);
            // Why: The classification borrows names from the old configuration, so its arena is freed only when this function returns.
            defer if (old_arena) |arena| {
                arena.deinit();
                self.allocator.destroy(arena);
            };
            request.arena = null;
            self.jails = self.jail_storage[0 .. base + created];
            // Why: A newly configured name can already hold a carried ban in the published owner rows.
            for (self.jails[base..]) |*jail| jail.owner_range = daemon.OperatorOwner.jailRange(self.owner_active[0..self.owner_count], jail.name);
            for (removed) |name| if (self.findJail(name)) |jail| {
                jail.retiring = true;
            };
            self.refreshRetirementHook();
            if (fresh_self) |list| {
                IgnoreMethods.installSelfAddresses(self, list);
                fresh_self = null;
            } else IgnoreMethods.publishHostExclusions(self);
            self.published_health = self.gate.snapshot();
            self.published_generation = generation;
            self.published_config_digest = request.config_digest;
            self.mutex.unlock(shared.runtime.io());
            for (classification.decaySlice(), 0..) |name, i| if (self.findJail(name)) |jail| {
                jail.decay = decays[i];
                bindDecay(jail);
            };
            for (classification.banipSlice()) |name| if (self.findJail(name)) |jail| {
                jail.banlist_pending = true;
            };
            for (self.jails, 0..) |*jail, i| if (next_lists[i]) |list| {
                next_lists[i] = null;
                self.replaceIgnoreList(jail, list);
            };
            reloadGlobalIgnore(self, &outcome, now);
            if (host_changed) reportHostChange(self, &outcome);
            if (committed_revision) |_| {} else |err| {
                outcome.kind = .partial;
                if (outcome.reason_count < reload_mod.max_reasons) {
                    var reason: reload_mod.Reason = .{};
                    const written = std.fmt.bufPrint(
                        &reason.bytes,
                        "generation committed but the mutation revision was not read back: {s}; restart fail2zig before changing bans",
                        .{@errorName(err)},
                    ) catch reason.bytes[0..0];
                    reason.len = @intCast(written.len);
                    outcome.reasons[outcome.reason_count] = reason;
                    outcome.reason_count += 1;
                }
            }
            return outcome;
        }
        // Does:  Re-reads this host's addresses for an unchanged configuration and publishes them to every ignoreself jail on a change.
        // Holds: A failed read or rebuild leaves the last known host addresses excluded and says so in the outcome.
        fn refreshHostAddresses(self: *Coordinator, generation: [32]u8) ReloadOutcome {
            var outcome = ReloadOutcome{ .kind = .noop, .generation = generation };
            var fresh = readHostAddresses(self, &outcome) orelse return outcome;
            if (sameAddresses(fresh.addresses, self.selfAddressList())) {
                fresh.deinit(self.allocator);
                return outcome;
            }
            IgnoreMethods.publishSelfAddresses(self, fresh) catch |failure| {
                std.log.warn("native reload: this host's addresses changed but the ignore lists were not rebuilt: {s}; the last known host addresses stay excluded", .{@errorName(failure)});
                addReason(&outcome, "host addresses could not be refreshed: {s}; the last known host addresses stay excluded", .{@errorName(failure)});
                return outcome;
            };
            reloadGlobalIgnore(self, &outcome, self.clock.wallUs());
            reportHostChange(self, &outcome);
            return outcome;
        }
        // Does:  Reads this host's addresses; on failure logs the cause, adds it to the outcome and returns null, keeping the last list.
        fn readHostAddresses(self: *Coordinator, outcome: *ReloadOutcome) ?SelfAddresses {
            return shared.self_addresses.read(self.allocator) catch |failure| {
                std.log.warn("native reload: this host's addresses could not be read: {s}; the last known host addresses stay excluded", .{@errorName(failure)});
                addReason(outcome, "host addresses could not be refreshed: {s}; the last known host addresses stay excluded", .{@errorName(failure)});
                return null;
            };
        }
        // Does:  Logs and reports a host address change; the exclusion changed live, so the outcome is applied.
        fn reportHostChange(self: *Coordinator, outcome: *ReloadOutcome) void {
            outcome.kind = .applied;
            const own = self.selfAddressList();
            std.log.info("native reload: host addresses changed: count={d} addresses={f}", .{ own.len, IgnoreMethods.HostList{ .items = own } });
            addReason(outcome, "host addresses changed: {d} found; ignoreself jails exclude them", .{own.len});
        }
        fn sameAddresses(a: []const shared.IpAddress, b: []const shared.IpAddress) bool {
            if (a.len != b.len) return false;
            for (a, b) |left, right| if (!left.eql(right)) return false;
            return true;
        }
        // Does:  Rebuilds the global ignore list after a reload swapped jail lists; a failure makes the reload partial and names it.
        fn reloadGlobalIgnore(self: *Coordinator, outcome: *ReloadOutcome, now_us: i64) void {
            self.publishGlobalIgnore(now_us) catch |failure| {
                outcome.kind = .partial;
                addReason(outcome, "the global ignore list was not rebuilt: {s}; standing bans follow the previous list until the next reload", .{@errorName(failure)});
            };
        }
        fn addReason(outcome: *ReloadOutcome, comptime fmt: []const u8, args: anytype) void {
            if (outcome.reason_count == reload_mod.max_reasons) return;
            var reason: reload_mod.Reason = .{};
            const written = std.fmt.bufPrint(&reason.bytes, fmt, args) catch reason.bytes[0..0];
            reason.len = @intCast(written.len);
            outcome.reasons[outcome.reason_count] = reason;
            outcome.reason_count += 1;
        }
        pub fn hasAllowlistFiles(self: *Coordinator) bool {
            for (self.jails) |*jail| if (jail.custom_plan != null and self.ignoreFilePath(jail.name) != null) return true;
            return false;
        }
        pub fn inspectPublicationLocked(self: *Coordinator, context: anytype, comptime inspect: anytype) @typeInfo(@TypeOf(inspect)).@"fn".return_type.? {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return inspect(self, context);
        }
        const ReloadClassificationInput = struct { proposed: *const config.Config };
        const ReloadClassificationSnapshot = struct {
            generation: [32]u8,
            classification: reload_mod.Classification,
        };
        pub fn classifyReloadLocked(self: *Coordinator, input: ReloadClassificationInput) ReloadClassificationSnapshot {
            var counts: [max_jails]reload_mod.RuntimeCount = undefined;
            for (self.jails, 0..) |jail, i| counts[i] = .{ .jail = jail.name, .runtime_only = jail.ignore_runtime_only };
            return .{
                .generation = self.published_generation,
                .classification = reload_mod.classifyWithRuntime(self.live_cfg, input.proposed, retry.max_pool_subjects, counts[0..self.jails.len]),
            };
        }
        pub fn replaceLiveConfigLocked(self: *Coordinator, arena: ?*std.heap.ArenaAllocator, proposed: *const config.Config) ?*std.heap.ArenaAllocator {
            const old = self.live_arena;
            self.live_arena = arena;
            self.live_cfg = proposed;
            return old;
        }
        pub fn ignoreFilePath(self: *Coordinator, name: []const u8) ?[]const u8 {
            for (self.live_cfg.jails) |*jail| if (std.mem.eql(u8, jail.name, name)) return jail.ignore_file;
            return null;
        }
        pub fn auditReload(outcome: []const u8, peer_uid: u32, request_id: [32]u8) void {
            const id = std.fmt.bytesToHex(request_id, .lower);
            audit.write(.{ .command = "reload", .target = "-", .jail = null, .peer_uid = peer_uid, .outcome = outcome, .request = &id });
        }
        // Does:  Stages a socket reload and returns deferred, or answers now when it is refused before reaching the worker.
        pub fn reloadSubmit(self: *Coordinator, a: std.mem.Allocator, peer: ipc.Peer) !ipc.Reply {
            const request_id = peer.request_id orelse newRequestId();
            switch (self.stageReload(.{ .request_id = request_id, .ticket = peer.ticket, .peer_uid = peer.uid })) {
                .staged => return .deferred,
                .finished => |outcome| {
                    auditReload(@tagName(outcome.kind), peer.uid, request_id);
                    return .{ .now = try self.reloadReply(a, outcome, request_id) };
                },
            }
        }
        pub fn newRequestId() [32]u8 {
            var id: [32]u8 = undefined;
            shared.runtime.io().random(&id);
            return id;
        }
        // Does:  Renders the reload_v1 reply; a zero generation is shown as the generation the daemon runs, never as one not committed.
        pub fn reloadReply(self: *Coordinator, a: std.mem.Allocator, reported: ReloadOutcome, request_id: [32]u8) !shared.Response {
            var outcome = reported;
            if (std.mem.allEqual(u8, &outcome.generation, 0)) {
                self.mutex.lockUncancelable(shared.runtime.io());
                outcome.generation = self.published_generation;
                self.mutex.unlock(shared.runtime.io());
            }
            var out: std.ArrayListUnmanaged(u8) = .empty;
            defer out.deinit(a);
            {
                var aw: std.Io.Writer.Allocating = .fromArrayList(a, &out);
                defer out = aw.toArrayList();
                const w = &aw.writer;
                try w.print("{{\"schema_version\":1,\"outcome\":\"{s}\",\"request_id\":\"{s}\",\"generation\":\"{s}\",\"reasons\":[", .{
                    @tagName(outcome.kind),
                    &std.fmt.bytesToHex(request_id, .lower),
                    &std.fmt.bytesToHex(outcome.generation, .lower),
                });
                for (outcome.reasonSlice(), 0..) |reason, i| {
                    if (i > 0) try w.writeByte(',');
                    try std.json.Stringify.encodeJsonString(reason.slice(), .{}, w);
                }
                try w.writeAll("]}");
            }
            return switch (outcome.kind) {
                .applied, .noop => .{ .ok = .{ .payload = try out.toOwnedSlice(a) } },
                .rejected => .{ .err = .{ .code = 409, .message = try out.toOwnedSlice(a) } },
                .restart_required => .{ .err = .{ .code = 412, .message = try out.toOwnedSlice(a) } },
                .uncertain, .pending => .{ .err = .{ .code = 508, .message = try out.toOwnedSlice(a) } },
                .partial => .{ .err = .{ .code = 507, .message = try out.toOwnedSlice(a) } },
            };
        }
    };
}
