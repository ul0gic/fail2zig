// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Keeps the runtime's rows level with the store's active evidence: a paged reload, or a re-read of the scopes commits named.
// Holds: The view is current only once every scope a commit up to cached_epoch changed has been read after that commit.

const std = @import("std");
const durable = @import("../store/store.zig");
const ban_records = durable.ban_records;
const ban_scope = @import("../ban/scope.zig");
const runtime = @import("effect_runtime.zig");
const Row = runtime.Row;

// Does:  Returns the distinct scopes named by every commit since the last publication, or null when a full read is needed.
pub fn changedScopes(store: *const durable.Store, after: ?u64, current: u64, out: []ban_scope.Scope) ?[]const ban_scope.Scope {
    const cached = after orelse return null;
    if (current < cached or current - cached > durable.Store.attribution_ring) return null;
    var count: usize = 0;
    var epoch = cached;
    while (epoch < current) {
        epoch += 1;
        const change = store.attributedChange(epoch) orelse return null;
        if (change.count > out.len - count) return null;
        @memcpy(out[count..][0..change.count], change.slice());
        count += change.count;
    }
    std.sort.pdq(ban_scope.Scope, out[0..count], {}, scopeLess);
    var unique: usize = 0;
    for (out[0..count]) |scope| {
        if (unique != 0 and std.meta.eql(out[unique - 1], scope)) continue;
        out[unique] = scope;
        unique += 1;
    }
    return out[0..unique];
}

fn scopeLess(_: void, a: ban_scope.Scope, b: ban_scope.Scope) bool {
    return runtime.scopeOrder(a, b) == .lt;
}

pub fn Methods(comptime Manager: type) type {
    return struct {
        // Does:  Does one step of bringing the view level with the store; false when it was already current.
        pub fn syncView(self: *Manager) !bool {
            const current = self.store.effect_publication_epoch;
            if (self.reload != null) {
                try reloadPage(self);
                return true;
            }
            if (self.cached_epoch) |cached| if (cached == current) return false;
            self.outage_tried = .empty;
            if (try catchUp(self, current)) return true;
            if (self.cached_epoch != null) self.counters.rebuild_restarts += 1;
            // Why: Rows are missing until the reload ends, so a held inventory would show their kernel entries as unowned.
            self.dropInventory();
            self.count = 0;
            self.cached_epoch = null;
            self.reload = .{ .epoch = current };
            self.view_revision +%= 1;
            try reloadPage(self);
            return true;
        }

        fn reloadPage(self: *Manager) !void {
            const cursor = &self.reload.?;
            const now_us = (try self.clock()).prepared_us;
            try self.store.beginRead();
            const read = read: {
                errdefer self.store.rollback();
                const read = try self.store.activePage(cursor.after, self.scratch);
                try self.store.commitTransaction();
                break :read read;
            };
            if (self.count + read > self.rows.len) return error.EffectCapacity;
            for (self.scratch[0..read]) |evidence| {
                if (self.count != 0 and scopeOrder(self.rows[self.count - 1].evidence.scope, evidence.scope) != .lt) return error.InvalidEffect;
                self.rows[self.count] = try rowFrom(self, evidence, now_us);
                self.count += 1;
            }
            if (read != 0) cursor.after = self.scratch[read - 1].scope;
            if (read == self.scratch.len) return;
            self.cached_epoch = cursor.epoch;
            self.reload = null;
            self.counters.rebuilds_completed += 1;
        }

        // Does:  Re-reads the scopes the commits after cached_epoch named and merges them in; false when attribution cannot name them all.
        fn catchUp(self: *Manager, current: u64) !bool {
            var scopes: [runtime.sync_rows]ban_scope.Scope = undefined;
            const changed = changedScopes(self.store, self.cached_epoch, current, &scopes) orelse return false;
            const now_us = (try self.clock()).prepared_us;
            var found: usize = 0;
            try self.store.beginRead();
            {
                errdefer self.store.rollback();
                for (changed) |scope| if (try self.store.activeScope(scope)) |evidence| {
                    self.scratch[found] = evidence;
                    found += 1;
                };
                try self.store.commitTransaction();
            }
            var placed: [runtime.sync_rows]usize = undefined;
            try merge(self, changed, self.scratch[0..found], now_us, placed[0..found]);
            for (placed[0..found]) |index| self.rows[index].matched = (try self.compareRow(self.rows[index])).matches_desired;
            self.cached_epoch = current;
            self.counters.incremental_updates += 1;
            self.view_revision +%= 1;
            return true;
        }

        // Holds: Leaves the rows sorted: every changed scope's old row is removed, then each fresh row is merged into place.
        fn merge(self: *Manager, changed: []const ban_scope.Scope, fresh: []const ban_records.ActiveRow, now_us: i64, placed: []usize) !void {
            var kept: usize = 0;
            var next: usize = 0;
            for (self.rows[0..self.count]) |row| {
                while (next < changed.len and scopeOrder(changed[next], row.evidence.scope) == .lt) next += 1;
                if (next < changed.len and scopeOrder(changed[next], row.evidence.scope) == .eq) continue;
                self.rows[kept] = row;
                kept += 1;
            }
            if (kept + fresh.len > self.rows.len) return error.EffectCapacity;
            var old = kept;
            var incoming = fresh.len;
            var write = kept + fresh.len;
            while (incoming > 0) {
                write -= 1;
                if (old > 0 and scopeOrder(fresh[incoming - 1].scope, self.rows[old - 1].evidence.scope) == .lt) {
                    old -= 1;
                    self.rows[write] = self.rows[old];
                } else {
                    incoming -= 1;
                    self.rows[write] = try rowFrom(self, fresh[incoming], now_us);
                    placed[incoming] = write;
                }
            }
            self.count = kept + fresh.len;
        }

        fn rowFrom(self: *Manager, evidence: ban_records.ActiveRow, now_us: i64) !Row {
            return .{ .evidence = evidence, .key = try (try runtime.kernelScope(evidence.scope)).key(self.installation), .matched = false, .read_us = now_us };
        }

        const scopeOrder = runtime.scopeOrder;
    };
}
