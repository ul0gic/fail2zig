// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves a retiring jail holds no active ban before its retirement finishes, from a current view and kernel read.
// Holds: Retirement is verified only from a current inventory at the epoch the view reflects, never while the jail holds an active ban.

const std = @import("std");
const durable = @import("../store/store.zig");
const runtime = @import("effect_runtime.zig");
const Step = runtime.Step;
const transientReadback = runtime.transientReadback;
const audit_lead_ns = runtime.audit_lead_ns;
const JailRetirementWithdrawalCursor = runtime.JailRetirementWithdrawalCursor;
const JailRetirementWithdrawalResult = runtime.JailRetirementWithdrawalResult;

pub fn Methods(comptime Manager: type) type {
    return struct {
        fn observationTurn(self: *Manager) !?Step {
            self.status.ready = false;
            if (self.stopping) return .stop;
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
        pub fn withdrawJailRetirement(self: *Manager, intent: durable.Store.JailRetirementIntent, cursor: *JailRetirementWithdrawalCursor) JailRetirementWithdrawalResult {
            const before = cursor.*;
            return withdrawInner(self, intent, cursor) catch |failure| {
                cursor.* = before;
                if (failure == error.InstallationLost) return .{ .step = self.installationLost() };
                self.dropInventory();
                self.status.ready = false;
                self.status.uncertain = true;
                self.status.cause = failure;
                return .{ .step = .{ .fatal = failure } };
            };
        }
        fn withdrawInner(self: *Manager, intent: durable.Store.JailRetirementIntent, cursor: *JailRetirementWithdrawalCursor) !JailRetirementWithdrawalResult {
            const current = try self.store.jailRetirement(intent.jail.slice()) orelse return error.StaleEffect;
            if (current.keep_ignore_deadlines != intent.keep_ignore_deadlines) return error.StaleEffect;
            if (try observationTurn(self)) |outcome| return .{ .step = outcome };
            const epoch = self.store.effect_publication_epoch;
            if (epoch == std.math.maxInt(u64)) return error.EffectCapacity;
            cursor.* = .{ .inventory_epoch = self.inventory_discontinuity };
            // Why: A retired placement's kernel removal is owed work of its evidence row, so the proof needs only no active placement left.
            if (try self.store.jailRetirementHoldsActive(intent)) return error.StaleEffect;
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
