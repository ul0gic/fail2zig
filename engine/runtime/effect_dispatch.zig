// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Sends owed rows to the kernel (host installs and releases in batches, one range at a time) and stores each kernel answer.
// Holds: A row is confirmed only after the kernel acknowledged or showed its wanted state, and only for the revision it was sent with.

const std = @import("std");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const effect = @import("../effect/effect.zig");
const firewall = @import("../firewall/inspection.zig");
const runtime = @import("effect_runtime.zig");
const Step = runtime.Step;
const transientReadback = runtime.transientReadback;

pub fn Methods(comptime Manager: type) type {
    return struct {
        const Mutation = struct { ns: ?u64, wall_us: ?i64 };

        // Holds: The mutation time is recorded before sending, so no inventory read that began earlier counts as current afterwards.
        fn markMutation(self: *Manager, wall_us: i64) Mutation {
            const prior = Mutation{ .ns = self.last_mutation_ns, .wall_us = self.last_mutation_wall_us };
            self.last_mutation_ns = self.monotonic(self.monotonic_context);
            self.last_mutation_wall_us = wall_us;
            return prior;
        }
        fn restoreMutation(self: *Manager, prior: Mutation) void {
            self.last_mutation_ns = prior.ns;
            self.last_mutation_wall_us = prior.wall_us;
        }
        // Does:  Turns a send that failed before or without a kernel answer into the step the runtime takes next.
        fn sendFailed(self: *Manager, failure: firewall.FailureContext, prior: Mutation, what: []const u8) !Step {
            if (failure.mutation == .not_started) {
                restoreMutation(self, prior);
                if (failure.cause == error.ExpiredIntent) return .progress;
            }
            self.recordFirewallFailure(failure);
            if (failure.cause == error.InstallationLost) return failure.cause;
            if (!transientReadback(failure.cause)) {
                std.log.warn("native: {s} uncertain at {s}: {s}", .{ what, @tagName(failure.stage), @errorName(failure.cause) });
                return error.EffectBackendUncertain;
            }
            return self.deferReadback();
        }
        fn notSent(self: *Manager, cause: firewall.Error, prior: Mutation, what: []const u8) !Step {
            return sendFailed(self, .{ .backend = self.inspector.installation.transport, .stage = .effect_dispatch, .cause = cause, .mutation = .not_started }, prior, what);
        }
        fn keepVerified(self: *Manager, snapshot: firewall.Snapshot, start_us: i64, end_us: i64) !bool {
            var held = snapshot;
            {
                errdefer held.deinit();
                try self.validateAndCaptureObservation(&held, .effect, end_us, .effect_verify);
            }
            self.keepInventory(held, start_us, end_us, self.monotonic(self.monotonic_context));
            return self.evaluateInventory();
        }

        pub fn installRows(self: *Manager, indices: []const usize, sampled: effect.Clock) !Step {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.dispatch) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            var tokens: [firewall.max_install_messages]firewall.DispatchToken = undefined;
            for (indices, 0..) |index, position| tokens[position] = try self.token(self.rows[index], runtime.wantedOperation(self.rows[index]));
            const prior = markMutation(self, sampled.prepared_us);
            const outcome = self.inspector.installBatch(tokens[0..indices.len], .{ .wall_us = sampled.prepared_us }, &self.inventory.?.snapshot) catch |failure|
                return notSent(self, failure, prior, "batch install");
            const attempted = indices[0..outcome.consumed];
            switch (outcome.result) {
                .uncertain => |failure| return sendFailed(self, failure, prior, "batch install"),
                .acknowledged => {
                    try applyAcknowledged(self, attempted);
                    self.counters.acknowledged_batches += 1;
                    if (comptime build_options.diag) diag_mod.count(.acknowledged_batches, 1);
                },
                .verified => |verified| if (!try keepVerified(self, verified.snapshot, verified.observed_start_wall_us, verified.observed_wall_us)) return self.deferReadback(),
            }
            self.counters.install_batches += 1;
            if (comptime build_options.diag) diag_mod.stopPoint(.ban_applied);
            try self.confirmRows(attempted);
            return .progress;
        }
        // Does:  Writes an acknowledged host batch into the held inventory, which the kernel answer proves without a readback.
        fn applyAcknowledged(self: *Manager, indices: []const usize) !void {
            const held = &self.inventory.?;
            var entries: [firewall.max_install_messages]firewall.HostBatchEntry = undefined;
            var added: [firewall.max_install_messages]bool = undefined;
            if (indices.len > entries.len) return error.InvalidEffect;
            for (indices, 0..) |index, position| {
                const row = self.rows[index];
                const host = firewall.legacyAddress((try runtime.kernelScope(row.evidence.scope)).canonical) catch return error.InvalidEffect;
                const remaining: ?u64 = switch (row.evidence.wanted) {
                    .present => |deadline| if (deadline) |until| (if (until > held.end_us) self.inspector.toKernelUs(@intCast(until - held.end_us)) / 1000 else 0) else null,
                    .absent => return error.InvalidEffect,
                };
                entries[position] = .{ .entry = .{ .address = host, .remaining_ms = remaining }, .original = position };
            }
            try held.snapshot.upsertHosts(entries[0..indices.len], added[0..indices.len]);
            for (added[0..indices.len]) |was_added| self.installed_live += @intFromBool(was_added);
            self.inspector.retained_bytes = held.snapshot.entries.len * @sizeOf(firewall.Entry);
        }

        pub fn applyRow(self: *Manager, index: usize, sampled: effect.Clock) !Step {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.dispatch) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const row = self.rows[index];
            const target = try self.token(row, runtime.wantedOperation(row));
            const clock_sample = firewall.ClockSample{ .wall_us = sampled.prepared_us };
            const from_held = self.inspector.installation.transport == .nftables and self.inventory != null;
            const prior = markMutation(self, sampled.prepared_us);
            if (from_held) switch (self.inspector.applyFromBaseline(target, clock_sample, &self.inventory.?.snapshot) catch |failure| return notSent(self, failure, prior, "range change")) {
                .uncertain => |failure| return sendFailed(self, failure, prior, "range change"),
                .unchanged => {
                    restoreMutation(self, prior);
                    // Why: A held inventory read before this revision cannot confirm it, so the kernel set is read again first.
                    if (self.inventory.?.start_us < row.read_us) {
                        self.dropInventory();
                        return .progress;
                    }
                    self.rows[index].matched = try self.compareRow(row);
                },
                .verified => |verified| if (!try keepVerified(self, verified.snapshot, verified.observed_start_wall_us, verified.observed_wall_us)) return self.deferReadback(),
            } else switch (self.inspector.applyExact(target, clock_sample) catch |failure| return notSent(self, failure, prior, "range change")) {
                .uncertain => |failure| return sendFailed(self, failure, prior, "range change"),
                .verified => |verified| if (!try keepVerified(self, verified.snapshot, verified.observed_start_wall_us, verified.observed_wall_us)) return self.deferReadback(),
            }
            if (!self.rows[index].matched) return .progress;
            if (comptime build_options.diag) if (row.evidence.wanted == .present) diag_mod.stopPoint(.ban_applied);
            try self.confirmRows(&.{index});
            return .progress;
        }

        pub fn releaseRows(self: *Manager, indices: []const usize, sampled: effect.Clock) !Step {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.dispatch) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            var tokens: [firewall.max_withdraw_messages]firewall.DispatchToken = undefined;
            for (indices, 0..) |index, position| tokens[position] = try self.token(self.rows[index], .ensure_absent);
            const prior = markMutation(self, sampled.prepared_us);
            const result = self.inspector.withdrawBatch(tokens[0..indices.len], .{ .wall_us = sampled.prepared_us }, &self.inventory.?.snapshot) catch |failure|
                return notSent(self, failure, prior, "batch release");
            switch (result) {
                .uncertain => |failure| return sendFailed(self, failure, prior, "batch release"),
                .verified => |verified| if (!try keepVerified(self, verified.snapshot, verified.observed_start_wall_us, verified.observed_wall_us)) return self.deferReadback(),
            }
            var gone: [firewall.max_withdraw_messages]usize = undefined;
            var count: usize = 0;
            for (indices) |index| if (self.rows[index].matched) {
                gone[count] = index;
                count += 1;
            };
            try self.confirmRows(gone[0..count]);
            return .progress;
        }

        // Does:  Stores the kernel answer for each row in one commit and applies to memory only what the store accepted.
        // Holds: A row whose stored revision moved on stays owed; a row whose absence is stored leaves the view.
        pub fn confirmRows(self: *Manager, indices: []const usize) !void {
            if (indices.len == 0) return;
            var settled: [firewall.max_install_messages]bool = undefined;
            if (indices.len > settled.len) return error.InvalidEffect;
            const now_us = (try self.clock()).prepared_us;
            const confirmed = self.store.ban_counts.confirmed;
            try self.store.beginWrite();
            {
                errdefer self.store.rollback();
                for (indices, 0..) |index, position| {
                    const row = self.rows[index];
                    settled[position] = try self.store.confirmActive(row.evidence.scope, row.evidence.wanted_rev, row.evidence.wanted, now_us);
                }
                if (comptime build_options.diag) if (self.store.ban_delta.confirmed != 0) diag_mod.stopPoint(.ban_confirming);
                try self.store.commitTransaction();
            }
            self.counters.bans_confirmed +|= self.store.ban_counts.confirmed -| confirmed;
            var released: usize = 0;
            for (indices, settled[0..indices.len]) |index, accepted| {
                if (!accepted) continue;
                const row = &self.rows[index];
                if (row.evidence.wanted == .absent) {
                    released += 1;
                    continue;
                }
                if (runtime.owed(row.*) or !row.matched) self.status.confirmed += 1;
                row.evidence.confirmed_rev = row.evidence.wanted_rev;
                row.matched = true;
            }
            self.view_revision +%= 1;
            if (released == 0) return;
            var kept: usize = 0;
            var next: usize = 0;
            for (0..self.count) |index| {
                if (next < indices.len and indices[next] == index) {
                    const accepted = settled[next];
                    next += 1;
                    if (accepted and self.rows[index].evidence.wanted == .absent) continue;
                }
                self.rows[kept] = self.rows[index];
                kept += 1;
            }
            self.count = kept;
        }
    };
}
