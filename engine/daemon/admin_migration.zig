// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Activates and rolls back migrated owners, standing ones included, and settles each run against kernel readback.
// Holds: An owner goes live only in an enforcing jail whose policy does not exclude it; applied means every live owner is in the kernel.

const std = @import("std");
const effect = @import("../effect/effect.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const durable = @import("../store/store.zig");
const shared = @import("shared");
const ban_scope = @import("../ban/scope.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const config = @import("../config/config.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const IgnoreMethods = @import("ignore.zig").Methods(Coordinator);
        const AdminOutcomeView = Coordinator.AdminOutcomeView;
        const AdminRequest = Coordinator.AdminRequest;
        const monotonic = Coordinator.monotonic;

        pub fn activateMigration(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now: i64) !AdminOutcomeView {
            const run_id = request.run_id orelse return error.AdminRunIdRequired;
            const manager = self.effects orelse return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("destination is log-only; migrated owners need an enforcing backend", .{}),
                null,
            );
            const migration_run = (try self.store.migrationRun(self.allocator, run_id)) orelse return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .absent, .kind = request.kind }).withReason("unknown migration run", .{}),
                null,
            );
            self.allocator.free(migration_run.recovery_point);
            if (migration_run.state == .complete) return self.adminDetail(request, base.withReason("migration run already complete", .{}), null);
            if (migration_run.state != .staged and migration_run.state != .activating) return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("migration run is {s}, not staged", .{@tagName(migration_run.state)}),
                null,
            );
            try self.closeInterruptedMigrationStep(run_id, now);
            inline for (.{ durable.Store.MigrationStep.validate_plan, .check_drift, .capture_recovery_point, .quiesce_source, .stage_destination }) |required| {
                if (!try self.store.migrationStepSucceeded(run_id, required)) return self.adminDetail(
                    request,
                    (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("validation_failed: step {s} has no recorded success", .{@tagName(required)}),
                    null,
                );
            }
            var jails: [@import("daemon.zig").max_jails][]const u8 = undefined;
            var count: usize = 0;
            for (self.jails) |*jail| {
                if (jail.retiring or !jail.admin_enabled or !self.jailEnforces(jail)) continue;
                jails[count] = jail.name;
                count += 1;
            }
            const seq = try self.store.beginMigrationStep(run_id, .activate_owners, "", now);
            const ceiling = standingCeiling(self);
            const activation = self.store.activateStagedOwners(run_id, jails[0..count], .{ .context = self, .reason = migrationExclusion }, .{ .available = manager.inspector.standing_available, .ceiling = ceiling }, now) catch |err| {
                if (err == error.MigrationJailUnknown) {
                    const refused = base.withOutcome(.rejected).withReason(
                        "destination jail is disabled, log-only or unconfigured. The run stays staged. Rerun when the destination jail is enforcing.",
                        .{},
                    );
                    try self.store.finishMigrationStep(run_id, seq, .incompatible, refused.reason.slice(), null, self.clock.wallUs());
                    return self.adminDetail(request, refused, null);
                }
                try self.store.finishMigrationStep(run_id, seq, .operational_failure, @errorName(err), null, self.clock.wallUs());
                return self.adminDetail(request, (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("activation failed: {s}", .{@errorName(err)}), null);
            };
            if (activation.refusal) |refusal| {
                const rejected = AdminOutcomeView{ .outcome = .rejected, .kind = request.kind };
                const refused = switch (refusal) {
                    .unavailable => |needed| rejected.withRefusal(.rejected, "standing_unavailable").withReason(
                        "standing unavailable: ipset is not installed; {d} imported permanent bans need standing; the run stays staged",
                        .{needed},
                    ),
                    .ceiling => |value| refused: {
                        request.ceiling = .{ .held = value.held, .ceiling = value.ceiling };
                        const room_left = value.ceiling -| (std.math.cast(u64, value.held) orelse 0);
                        break :refused rejected.withRefusal(.rejected, "ceiling").withReason(
                            "standing ceiling reached: {d} of {d} entries; raise standing_ceiling; {d} imported permanent bans need standing, {d} more than there is room for; the run stays staged",
                            .{ value.held, value.ceiling, value.needed, value.needed -| room_left },
                        );
                    },
                };
                try self.store.finishMigrationStep(run_id, seq, .incompatible, refused.reason.slice(), null, self.clock.wallUs());
                return self.adminDetail(request, refused, null);
            }
            request.mutation_committed = true;
            request.committed_count = activation.activated;
            if (activation.standing != 0) manager.standing_publish = 0;
            if (comptime build_options.diag) diag_mod.limit(.standing_entries, std.math.cast(u64, self.store.currentBanCounts().standing) orelse 0, ceiling);
            if (activation.excluded != 0) std.log.warn(
                "native migration: {d} imported bans were skipped because the destination excludes their address; `fail2zig migrate status` lists them",
                .{activation.excluded},
            );
            try self.store.finishMigrationStep(run_id, seq, .success, "", .activating, self.clock.wallUs());
            request.verify_seq = try self.store.beginMigrationStep(run_id, .verify_protection, "", self.clock.wallUs());
            request.scope_key = @as([32]u8, @splat(0));
            request.phase = .awaiting;
            request.deadline_ms = monotonic(self) + 5000;
            return base;
        }
        pub fn rollbackMigration(self: *Coordinator, request: *AdminRequest, base: AdminOutcomeView, now: i64) !AdminOutcomeView {
            const run_id = request.run_id orelse return error.AdminRunIdRequired;
            if (self.effects == null) return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("destination is log-only; nothing is realized to release", .{}),
                null,
            );
            const migration_run = (try self.store.migrationRun(self.allocator, run_id)) orelse return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .absent, .kind = request.kind }).withReason("unknown migration run", .{}),
                null,
            );
            self.allocator.free(migration_run.recovery_point);
            if (migration_run.state != .complete and migration_run.state != .activating and migration_run.state != .rolled_back) return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("migration run is {s}; only an activated run can be rolled back", .{@tagName(migration_run.state)}),
                null,
            );
            const open = try self.store.pendingMigrationStep(run_id);
            if (open == null or open.?.step != .rollback) return self.adminDetail(
                request,
                (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("no rollback in progress for this run; restore the source with `migrate rollback` first", .{}),
                null,
            );
            _ = self.store.retireMigrationPlacements(run_id, now) catch |err| {
                return self.adminDetail(request, (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason("release failed: {s}", .{@errorName(err)}), null);
            };
            if (self.effects) |manager| manager.standing_retire = 0;
            request.scope_key = @as([32]u8, @splat(0));
            request.phase = .awaiting;
            request.deadline_ms = monotonic(self) + 5000;
            return base;
        }
        // Does:  Decides whether this destination's policy for a jail excludes an imported scope: its host addresses or its ignore list.
        // Holds: A scope that overlaps an excluded address, or whose exclusion cannot be decided now, is excluded and never made live.
        pub fn migrationExclusion(context: *anyopaque, name: []const u8, scope: ban_scope.Scope) ?[]const u8 {
            const self: *Coordinator = @ptrCast(@alignCast(context));
            const jail = for (self.jails) |*candidate| {
                if (!candidate.retiring and std.mem.eql(u8, candidate.name, name)) break candidate;
            } else return null;
            const ban = scope.ignoreEntry();
            // Why: Until a retry follows a failed start read this host's addresses are unknown, so no ban can be shown clear of them.
            if (self.self_address_retry != null) if (Coordinator.findConfigJail(self.live_cfg, jail.name)) |jail_cfg| {
                if (config.resolveJailFromConfig(jail_cfg, self.live_cfg.defaults).ignoreself) return "ignoreself-unread";
            };
            for (IgnoreMethods.hostExclusion(self.live_cfg, jail.name, self.selfAddressList())) |own| if (ban.contains(own)) return "ignoreself";
            if (Coordinator.ignoreCell(jail)) |cell| {
                if (!scope.range()) {
                    if (cell.*.check(ban.network())) |item| return ignoreReason(item.source);
                } else for (cell.*.entries) |*item| {
                    if (!item.expired and Coordinator.banRelation(item.entry, ban) != null) return ignoreReason(item.source);
                }
            }
            const runtime = jail.consumer orelse return null;
            const live = runtime.ignores.live;
            if (!scope.range()) {
                const decision = live.check(ban.network(), runtime.dns_runtime.cacheForConsumers(), self.clock.wallUs()) catch return "ignore-check-failed";
                return switch (decision.kind) {
                    .ignored => if (decision.origin == .self) "ignoreself" else "ignoreip",
                    .pending, .unusable => "ignore-hostname-unresolved",
                    .not_ignored => null,
                };
            }
            for (live.entries) |entry| switch (entry) {
                .network => |network| {
                    const base: shared.IpAddress = switch (network) {
                        .v4 => |value| .{ .ipv4 = value.net },
                        .v6 => |value| .{ .ipv6 = value.net },
                    };
                    if (network.contains(ban.network()) or ban.contains(base)) return "ignoreip";
                },
                .self => |address| if (ban.contains(address)) return "ignoreself",
                // Why: A hostname's addresses are not known synchronously, so a network ban cannot be proven clear of them.
                .hostname => return "ignore-hostname-unresolved",
            };
            return null;
        }
        fn ignoreReason(source: ignore_set.Source) []const u8 {
            return switch (source) {
                .config, .both => "ignoreip",
                .runtime => "ignore-runtime",
                .self => "ignoreself",
            };
        }
        fn standingCeiling(self: *Coordinator) u64 {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return self.live_cfg.global.standing_ceiling;
        }
        pub fn closeInterruptedMigrationStep(self: *Coordinator, run_id: [32]u8, now: i64) !void {
            if (try self.store.pendingMigrationStep(run_id)) |open| {
                if (open.step == .rollback) return error.MigrationRollbackOpen;
                try self.store.finishMigrationStep(run_id, open.seq, .uncertain, "interrupted before its outcome was recorded", null, now);
            }
        }
        pub fn settleMigration(self: *Coordinator, request: *AdminRequest, manager: *effect_runtime.Manager) ?AdminOutcomeView {
            const run_id = request.run_id.?;
            var view = AdminOutcomeView{ .outcome = .partial, .kind = request.kind, .enforced = false };
            const now = self.clock.wallUs();
            const scopes = self.allocator.alloc(durable.ban_records.Scope, effect.max_effects) catch return view.withReason("out of memory during readback", .{});
            defer self.allocator.free(scopes);
            const report = self.store.migrationActivatedScopes(run_id, now, scopes) catch |err| return (view.withOutcome(.uncertain)).withReason("activated owners unreadable: {s}", .{@errorName(err)});
            var applied: u64 = report.published;
            for (scopes[0..report.found]) |scope| applied += @intFromBool(appliedScope(manager, scope, now) catch |err| return (view.withOutcome(.uncertain)).withReason("activated scope unreadable: {s}", .{@errorName(err)}));
            const found = report.found + report.standing;
            if (manager.status.uncertain) {
                view.destination = "uncertain";
                return (view.withOutcome(.uncertain)).withReason("effect outcome uncertain: {s}", .{if (manager.status.cause) |cause| @errorName(cause) else "unknown"});
            }
            if (request.kind == .migration_rollback) {
                const remaining = self.store.migrationOwnersRemaining(run_id) catch |err| return (view.withOutcome(.uncertain)).withReason("migration owners unreadable: {s}", .{@errorName(err)});
                const staged_count = self.store.migrationStagedScopes(run_id, scopes) catch |err| return (view.withOutcome(.uncertain)).withReason("staged scopes unreadable: {s}", .{@errorName(err)});
                var realized: usize = 0;
                for (scopes[0..staged_count]) |scope| realized += @intFromBool(appliedScope(manager, scope, now) catch |err| return (view.withOutcome(.uncertain)).withReason("staged scope unreadable: {s}", .{@errorName(err)}));
                const coherent = manager.status.ready and manager.cached_epoch != null and manager.cached_epoch.? == self.store.effect_publication_epoch;
                if (coherent and remaining == 0) {
                    view.outcome = .applied;
                    view.destination = if (realized == 0) "absent" else "present";
                    return view.withReason("migration owners released; {d} of {d} staged scopes remain protected by other owners", .{ realized, staged_count });
                }
                if (monotonic(self) < request.deadline_ms) return null;
                view.destination = "partial";
                return view.withReason("{d} migration owners remain; current protection not confirmed before the deadline", .{remaining});
            }
            if (found == report.expected and applied == found) {
                view.outcome = .applied;
                view.enforced = true;
                view.destination = "present";
                return view.withReason("{d} owners confirmed in the kernel", .{applied});
            }
            if (monotonic(self) < request.deadline_ms) return null;
            if (applied == 0) {
                view.destination = "absent";
                return (view.withOutcome(.uncertain)).withReason("none of {d} activated owners confirmed in the kernel within the deadline", .{report.expected});
            }
            view.destination = "partial";
            return view.withReason("{d} of {d} activated owners confirmed in the kernel within the deadline", .{ applied, report.expected });
        }
        fn appliedScope(manager: *effect_runtime.Manager, scope: durable.ban_records.Scope, now: i64) !bool {
            return manager.appliedKey(try (try effect_runtime.kernelScope(scope)).key(manager.installation), now);
        }
        pub fn finishMigrationVerify(self: *Coordinator, request: *AdminRequest, view: AdminOutcomeView) void {
            const run_id = request.run_id orelse return;
            if (request.kind == .migration_rollback) return;
            const outcome: durable.Store.MigrationOutcome = switch (view.outcome) {
                .applied => .success,
                .uncertain => .uncertain,
                else => .partial,
            };
            self.store.finishMigrationStep(run_id, request.verify_seq, outcome, view.reason.slice(), if (outcome == .success) .complete else null, self.clock.wallUs()) catch |err| {
                std.log.err("native migration: verify outcome {s} could not be recorded: {s}", .{ @tagName(outcome), @errorName(err) });
            };
        }
    };
}
