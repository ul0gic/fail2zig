// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reclaims retry detail by released decision ID or by a bounded window over older rows.
// Holds: A detail survives while any owner, confirmed event or unsettled target still references its decision.

const std = @import("std");
const effects = @import("../effect/effect.zig");
const application_history = @import("../effect/application_history.zig");
const store = @import("store.zig");
const Error = store.Error;

const window = 32;
const byte_limit = 2 * 1024 * 1024;
const version_sql = "PRAGMA data_version;";

pub const Releases = struct {
    keys: [window]effects.Hash = undefined,
    pending: Mark = .{},

    pub const Mark = struct { count: u8 = 0, overflow: bool = false };

    pub fn mark(self: *const Releases) Mark {
        return self.pending;
    }

    pub fn restore(self: *Releases, saved: Mark) void {
        self.pending = saved;
    }

    fn add(self: *Releases, decision: effects.Hash) void {
        const n = self.pending.count;
        if (n > 0 and std.mem.eql(u8, &self.keys[n - 1], &decision)) return;
        if (n == window) {
            self.pending.overflow = true;
            return;
        }
        self.keys[n] = decision;
        self.pending.count += 1;
    }

    fn consume(self: *Releases, n: u8) void {
        const pending = self.pending.count;
        std.mem.copyForwards(effects.Hash, self.keys[0 .. pending - n], self.keys[n..pending]);
        self.pending = .{ .count = pending - n };
    }
};

pub const Budget = struct { examined: u8 = 0, bytes: usize = 0, deferred_replacement: bool = false, split: bool = false };
pub const Walk = struct {
    version: ?i64 = null,
    next: i64 = std.math.minInt(i64),
    fence: ?i64 = null,
    again: bool = true,
    keys_turn: bool = true,
    size: u8 = window,
    demanded: bool = false,

    fn pending(self: Walk) bool {
        return self.again or self.fence != null;
    }

    pub fn advancedWhileWaiting(self: Walk, before: ?i64) bool {
        return self.demanded and !self.again and self.fence != null and self.next > (before orelse return false);
    }
};

pub const Page = struct { removed: u8 = 0, pending: bool = false, reached_fence: bool = false };

const holders =
    "NOT EXISTS(SELECT 1 FROM effect_owners o WHERE o.jail=d.jail AND o.decision_id=d.effect_decision_id)" ++
    " AND NOT EXISTS(SELECT 1 FROM confirmed_effect_events e WHERE e.jail=d.jail AND e.decision_id=d.effect_decision_id)";
const target_hold = " AND NOT EXISTS(SELECT 1 FROM action_targets a WHERE a.action_id=d.effect_decision_id AND a.status IN(1,2,5))";
const size_sql = "length(CAST(d.jail AS BLOB))+length(CAST(d.source AS BLOB))+length(CAST(d.occurrence AS BLOB))+length(d.subject)" ++
    "+coalesce(length(d.effect_decision_id),0)+coalesce(length(CAST(d.evidence AS BLOB)),0)+24";

fn selection(comptime targets: bool, comptime keyed: bool) [:0]const u8 {
    const where = if (keyed) "d.effect_decision_id=?1;" else "d.rowid>=?1 AND d.rowid<=?2 ORDER BY d.rowid LIMIT ?3;";
    return "SELECT d.rowid,CASE WHEN d.effect_decision_id IS NULL OR (" ++ holders ++ (if (targets) target_hold else "") ++
        ") THEN " ++ size_sql ++ " END FROM retry_decision_details d WHERE " ++ where;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn noteRetryDetailRelease(self: *Store, decision: effects.Hash) void {
            if (self.schema_version >= 17) self.retry_detail_releases.add(decision);
        }

        fn removeTx(self: *Store, ids: []const i64) Error!void {
            if (ids.len == 0) return;
            var remove = try self.statement("DELETE FROM retry_decision_details WHERE rowid=?1;");
            defer remove.deinit();
            for (ids) |id| {
                try remove.int(1, id);
                try remove.done();
                if (self.api.changes(self.db) != 1) return error.InvalidApplicationHistoryRow;
                try remove.reset();
            }
            self.removedRows(.retry_decision_details, @intCast(ids.len));
            try self.fault(.after_retry_detail_prune);
        }

        fn admitBytes(budget: *Budget, row_bytes: i64) Error!bool {
            if (row_bytes <= 0) return error.InvalidApplicationHistoryRow;
            const bytes = std.math.cast(usize, row_bytes) orelse return error.StorageLimit;
            if (bytes > byte_limit) return error.StorageLimit;
            if (bytes > byte_limit - budget.bytes) return false;
            budget.bytes += bytes;
            return true;
        }

        fn releaseOneTx(self: *Store, decision: effects.Hash) Error!?bool {
            const budget = &self.retry_detail_budget;
            if (budget.examined == window) return null;
            budget.examined += 1;
            const id = found: {
                var row = try self.statement(if (self.schema_version >= 21) selection(true, true) else selection(false, true));
                defer row.deinit();
                try row.blob(1, &decision);
                if (!try row.row()) return false;
                const id = try row.signed(0);
                if (id <= 0) return error.InvalidApplicationHistoryRow;
                const bytes = try row.optionalSigned(1) orelse return false;
                if (!try admitBytes(budget, bytes)) return null;
                break :found id;
            };
            try removeTx(self, &.{id});
            return true;
        }

        pub fn reserveRetryDetailTx(self: *Store, replaced: ?effects.Hash) Error!void {
            var count = try self.tableRows(.retry_decision_details);
            if (replaced) |id| {
                // Why: At the cap a later detection may need the slot an earlier detection in this record released.
                if (count >= application_history.max_details - store.max_native_detections) {
                    if (try releaseOneTx(self, id)) |removed| {
                        if (removed) count -= 1;
                    } else {
                        self.noteRetryDetailRelease(id);
                        self.retry_detail_budget.deferred_replacement = true;
                    }
                } else self.noteRetryDetailRelease(id);
            }
            if (count < application_history.max_details) return;
            if (self.retry_detail_budget.deferred_replacement) {
                self.retry_detail_budget.split = true;
                return error.ReserveBackpressure;
            }
            const hints = self.retry_detail_releases.mark();
            const walk = &self.retry_detail_walk;
            if (walk.pending() or hints.count != 0 or hints.overflow or walk.version != try self.integer(version_sql)) {
                walk.demanded = true;
                return error.ReserveBackpressure;
            }
            return error.HistoryCapacity;
        }

        fn scanTx(self: *Store, next: *Walk) Error!u8 {
            if (next.fence == null) {
                var max = try self.statement("SELECT max(rowid) FROM retry_decision_details;");
                defer max.deinit();
                if (!try max.row()) return error.InvalidApplicationHistoryRow;
                next.fence = try max.optionalSigned(0);
                next.next = std.math.minInt(i64);
                next.again = false;
            }
            const fence = next.fence orelse return 0;
            var ids: [window]i64 = undefined;
            var removed: u8 = 0;
            var deferred = false;
            const budget = &self.retry_detail_budget;
            {
                var rows = try self.statement(if (self.schema_version >= 21) selection(true, false) else selection(false, false));
                defer rows.deinit();
                try rows.int(1, next.next);
                try rows.int(2, fence);
                try rows.int(3, next.size);
                while (try rows.row()) {
                    budget.examined += 1;
                    const id = try rows.signed(0);
                    if (id <= 0) return error.InvalidApplicationHistoryRow;
                    if (try rows.optionalSigned(1)) |bytes| {
                        if (!try admitBytes(budget, bytes)) {
                            deferred = true;
                            break;
                        }
                        ids[removed] = id;
                        removed += 1;
                    }
                    if (id == fence) {
                        next.fence = null;
                        break;
                    }
                    next.next = id + 1;
                }
            }
            if (!deferred and budget.examined < next.size) next.fence = null;
            try removeTx(self, ids[0..removed]);
            return removed;
        }

        fn commitPage(self: *Store, next: *Walk, consumed: *u8) Error!Page {
            const hints = self.retry_detail_releases.mark();
            const version = try self.integer(version_sql);
            if (next.version != version or hints.overflow) next.again = true;
            next.version = version;
            var page = Page{};
            if (hints.count == 0 or (next.pending() and !next.keys_turn)) {
                next.keys_turn = true;
                if (next.pending()) {
                    page.removed = try scanTx(self, next);
                    page.reached_fence = next.fence == null;
                }
            } else {
                next.keys_turn = false;
                for (self.retry_detail_releases.keys[0..@min(hints.count, next.size)]) |id| {
                    const deleted = try releaseOneTx(self, id) orelse break;
                    if (deleted) page.removed += 1;
                    consumed.* += 1;
                }
            }
            try self.commitTransaction();
            return page;
        }

        pub fn reclaimRetryDetails(self: *Store) Error!Page {
            if (self.schema_version < 17) return .{};
            var next = self.retry_detail_walk;
            const hints = self.retry_detail_releases.mark();
            if (!next.pending() and hints.count == 0 and !hints.overflow and next.version == try self.integer(version_sql)) {
                self.retry_detail_walk.demanded = false;
                return .{};
            }
            try self.beginClassWrite(.reclamation);
            errdefer self.rollback();
            var consumed: u8 = 0;
            var page = commitPage(self, &next, &consumed) catch |failure| {
                if (failure != error.Interrupted) return failure;
                const prior = self.rollback_error_code;
                self.rollback_error_code = null;
                self.rollback();
                const clean = self.rollback_error_code == null and self.canRetryInterrupted(failure);
                if (self.rollback_error_code == null) self.rollback_error_code = prior;
                if (!clean) return failure;
                if (next.size == 1) return error.MaintenanceWorkExhausted;
                self.retry_detail_walk.size = next.size / 2;
                return .{ .pending = true };
            };
            self.retry_detail_releases.consume(consumed);
            page.pending = next.pending() or self.retry_detail_releases.pending.count != 0;
            if (page.removed != 0 or !page.pending) next.demanded = false;
            self.retry_detail_walk = next;
            return page;
        }
    };
}
