// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Settles retiring jail placements against their surviving claims and observes the installation before a jail closes.
// Holds: A withdrawal-only manager never dispatches a positive claim or selects unrelated work.

const std = @import("std");
const durable = @import("../store/store.zig");
const runtime = @import("effect_runtime.zig");
const Step = runtime.Step;
const transientReadback = runtime.transientReadback;
const audit_lead_ns = runtime.audit_lead_ns;
const firewall = @import("../firewall/inspection.zig");
const Single = durable.Store.standing_work.Single;

pub fn Methods(comptime Manager: type) type {
    return struct {
        fn observationTurn(self: *Manager) !?Step {
            self.status.ready = false;
            if (self.stopping) return .stop;
            if (self.withdrawn) return error.EffectReconciliationRequired;
            if (self.readback_wait != 0) {
                self.readback_wait -= 1;
                return .{ .wait = self.waitDue() };
            }
            if (!self.admitted) {
                self.admit() catch |failure| {
                    if (transientReadback(failure)) return self.deferReadback();
                    return failure;
                };
                return .progress;
            }
            if (try self.syncView()) return .progress;
            self.drainEvents();
            const sampled = try self.clock();
            if (self.inventory != null and self.verify_interval_ns != 0) if (self.last_readback_ns) |last| if (self.monotonic(self.monotonic_context)) |now| {
                const interval = if (self.events_subscribed) self.verify_interval_ns -| audit_lead_ns else self.verify_interval_ns;
                if (now -| last >= interval) return try self.readback(sampled);
            };
            if (!self.inventoryCurrent()) return try self.readback(sampled);
            return null;
        }
        pub fn settleRetirement(self: *Manager, items: []const Single, active: bool, authority: runtime.RetirementAuthority) !Step {
            if (try observationTurn(self)) |step| return step;
            const sampled = try self.clock();
            if (!active) {
                try @import("standing_batch.zig").Methods(Manager).retireJailStanding(self, items, sampled.prepared_us, authority);
                return .progress;
            }

            // Why: Several retiring placements can name one scope, and confirmation compacts the view in index order.
            var indices: [firewall.max_withdraw_messages]usize = undefined;
            for (items, 0..) |item, i| {
                indices[i] = std.sort.binarySearch(runtime.Row, self.rows[0..self.count], item.scope, Manager.rowOrder) orelse return error.InvalidEffect;
            }
            std.sort.pdq(usize, indices[0..items.len], {}, std.sort.asc(usize));
            var count: usize = 0;
            for (indices[0..items.len]) |index| {
                if (count != 0 and indices[count - 1] == index) continue;
                const row = self.rows[index];
                if (!runtime.owed(row)) return error.InvalidEffect;
                if (runtime.lapsed(row, sampled.prepared_us)) {
                    _ = try @import("effect_expiry.zig").Methods(Manager).expireRows(self, &.{index}, sampled, 1);
                    return .progress;
                }
                if (row.evidence.wanted == .present) {
                    if (row.matched) {
                        if (self.inventory.?.start_us < row.read_us) return self.readback(sampled);
                        try self.confirmRows(&.{index});
                        return .progress;
                    }
                    if (authority == .withdraw_only) return error.EffectReconciliationRequired;
                    if (firewall.batchable((try runtime.kernelScope(row.evidence.scope)).canonical))
                        return self.installRows(&.{index}, sampled);
                    return self.applyRow(index, sampled);
                }
                indices[count] = index;
                count += 1;
            }
            return self.releaseRows(indices[0..count], sampled);
        }

        pub fn observeRetirement(self: *Manager, intent: durable.Store.JailRetirementIntent) !union(enum) { step: Step, verified: durable.Store.JailRetirementFinishProof } {
            if (try observationTurn(self)) |step| return .{ .step = step };
            const epoch = self.store.effect_publication_epoch;
            if (epoch == std.math.maxInt(u64)) return error.EffectCapacity;
            try self.store.beginRead();
            errdefer self.store.rollback();
            const revision = try self.store.integer("SELECT revision FROM effect_clock WHERE singleton=1;");
            if (revision < 0) return error.InvalidEffect;
            try self.store.commitTransaction();
            const held = self.inventory.?;
            return .{ .verified = .{
                .intent = intent,
                .verification = .{ .observed = .{
                    .installation = self.installation.id,
                    .effect_revision = @intCast(revision),
                    .publication_epoch = epoch,
                    .fingerprint = held.snapshot.fingerprint,
                    .observed_us = held.end_us,
                } },
            } };
        }
    };
}
