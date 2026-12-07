// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Closes due natural expiries one group per worker turn, and removes lapsed entries once each during a storage outage.
// Holds: A due placement closes only when another claim keeps its entry or a readback after the removal shows the entry gone.

const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const ban_records = @import("../store/store.zig").ban_records;
const limits = @import("../ban/limits.zig");
const effect = @import("../effect/effect.zig");
const firewall = @import("../firewall/inspection.zig");
const runtime = @import("effect_runtime.zig");
const transientCause = runtime.transientCause;
const propagateFirewall = runtime.propagateFirewall;

pub fn Methods(comptime Manager: type) type {
    return struct {
        // Does:  Closes at most one group of due expiries from a current view; true when more stay due for a later turn.
        pub fn expireGroup(self: *Manager) !bool {
            return expireGroupUnguarded(self) catch |failure| {
                self.dropInventory();
                self.status.ready = false;
                self.status.uncertain = true;
                self.status.cause = failure;
                // Why: The effect step reads the kernel set again and owns recovery from these, so expiry waits for a later turn.
                if (transientCause(failure) or failure == error.UnownedInstalledEffect) return false;
                return failure;
            };
        }

        fn expireGroupUnguarded(self: *Manager) !bool {
            if (self.withdrawn or self.stopping or !self.admitted or self.store.reopen_required) return false;
            if (self.cached_epoch == null or self.cached_epoch.? != self.store.effect_publication_epoch) return false;
            const sampled = try self.clock();
            const now_us = sampled.prepared_us;
            var group: [limits.expiry_group]usize = undefined;
            var count: usize = 0;
            var due: usize = 0;
            for (self.rows[0..self.count], 0..) |row, index| if (runtime.due(row, now_us)) {
                due += 1;
                if (count == group.len) continue;
                group[count] = index;
                count += 1;
            };
            if (count == 0) return false;
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.expiry) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            var tokens: [firewall.max_withdraw_messages]firewall.DispatchToken = undefined;
            var removing: usize = 0;
            var cost: usize = 0;
            var items: [limits.expiry_group]ban_records.Expiry = undefined;
            var closing: usize = 0;
            for (group[0..count]) |index| {
                const row = self.rows[index];
                if (!runtime.ended(row, now_us)) {
                    items[closing] = .{ .scope = row.evidence.scope, .gone_us = null };
                    closing += 1;
                    continue;
                }
                const part = try firewall.withdrawCost((try runtime.kernelScope(row.evidence.scope)).canonical);
                if (removing == tokens.len or cost + part > firewall.max_withdraw_messages) continue;
                tokens[removing] = try self.token(row, .ensure_absent);
                removing += 1;
                cost += part;
            }
            if (removing != 0) {
                const gone_us = try removeEnded(self, tokens[0..removing], sampled) orelse return true;
                const held = &self.inventory.?;
                for (group[0..count]) |index| {
                    const row = self.rows[index];
                    if (!runtime.ended(row, now_us) or try Manager.presentIn(held, row)) continue;
                    items[closing] = .{ .scope = row.evidence.scope, .gone_us = gone_us };
                    closing += 1;
                }
            }
            if (closing == 0) return true;
            const closed = try self.store.closeExpired(items[0..closing], (try self.clock()).prepared_us);
            self.counters.expiry_batches += 1;
            self.counters.expiries_prepared += closed;
            if (comptime build_options.diag) diag_mod.count(.expiries_settled, closed);
            return due > closing;
        }

        // Does:  Removes ended entries whatever the kernel already expired and keeps the readback that follows; null when it must wait.
        fn removeEnded(self: *Manager, tokens: []const firewall.DispatchToken, sampled: effect.Clock) !?i64 {
            if (self.inventory == null) {
                const start_ns = self.monotonic(self.monotonic_context);
                var snapshot = self.inspector.inspect() catch |failure| {
                    self.recordFirewallDirect(.readback, failure);
                    return propagateFirewall(?i64, failure);
                };
                {
                    errdefer snapshot.deinit();
                    try self.validateAndCaptureObservation(&snapshot, .readback, sampled.prepared_us, .readback);
                }
                self.keepInventory(snapshot, sampled.prepared_us, (try self.clock()).prepared_us, start_ns);
            }
            self.last_mutation_ns = self.monotonic(self.monotonic_context);
            self.last_mutation_wall_us = sampled.prepared_us;
            const result = self.inspector.withdrawBatch(tokens, .{ .wall_us = sampled.prepared_us }, &self.inventory.?.snapshot) catch |failure| {
                self.recordFirewallDirect(.effect_dispatch, failure);
                return propagateFirewall(?i64, failure);
            };
            switch (result) {
                .uncertain => |failure| {
                    self.recordFirewallFailure(failure);
                    return failure.cause;
                },
                .verified => |verified| {
                    var snapshot = verified.snapshot;
                    {
                        errdefer snapshot.deinit();
                        try self.validateAndCaptureObservation(&snapshot, .effect, verified.observed_wall_us, .effect_verify);
                    }
                    self.keepInventory(snapshot, verified.observed_start_wall_us, verified.observed_wall_us, self.monotonic(self.monotonic_context));
                    if (!try self.evaluateInventory()) return null;
                    return verified.observed_wall_us;
                },
            }
        }

        pub fn expireDuringOutage(self: *Manager) !void {
            return expireDuringOutageUnguarded(self) catch |failure| {
                self.status.uncertain = true;
                self.status.cause = failure;
                return failure;
            };
        }

        fn expireDuringOutageUnguarded(self: *Manager) !void {
            self.status.ready = false;
            const now_us = (try self.clock()).prepared_us;
            self.status.overdue = 0;
            for (self.rows[0..self.count]) |row| self.status.overdue += @intFromBool(runtime.lapsed(row, now_us));
            if (self.store.reopen_required or !self.admitted or self.cached_epoch == null or self.cached_epoch.? != self.store.effect_publication_epoch) return;
            for (self.rows[0..self.count], 0..) |row, index| {
                if (!runtime.ended(row, now_us) or self.outage_tried.isSet(index)) continue;
                self.outage_tried.set(index);
                self.status.uncertain = true;
                self.dropInventory();
                var result = self.inspector.applyExact(try self.token(row, .ensure_absent), .{ .wall_us = now_us }) catch |failure| {
                    self.recordFirewallDirect(.effect_dispatch, failure);
                    return propagateFirewall(void, failure);
                };
                defer result.deinit();
                switch (result) {
                    .uncertain => |failure| self.recordFirewallFailure(failure),
                    .verified => |*observed| self.captureObservation(&observed.snapshot, .outage, observed.observed_wall_us, .not_checked),
                }
                return;
            }
        }
    };
}
