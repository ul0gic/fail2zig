// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Counts the rows each write commit changed and samples live bans, receipts and heap against their caps every 10 s in diag builds.
// Holds: A sample runs only with no transaction open and on the current schema; a query that fails marks its limit unavailable.

const std = @import("std");
const shared = @import("shared");
const diag_mod = @import("../diag/diag.zig");
const ban_limits = @import("../ban/limits.zig");
const store = @import("store.zig");

const StatementPtr = @FieldType(store.Stmt, "ptr");
const sample_interval_ns = 10 * std.time.ns_per_s;

var last_sample: ?shared.clock.Instant = null;

fn due(last: *?shared.clock.Instant, interval_ns: u64) bool {
    const now = shared.clock.Instant.now() catch return false;
    if (last.*) |prior| if (now.since(prior) < interval_ns) return false;
    last.* = now;
    return true;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        fn diagQuiet(self: *Store) bool {
            return self.reopen_required or self.startup_admission or self.api.get_autocommit(self.db) == 0 or self.schema_version != store.latest_schema;
        }

        fn diagCount(self: *Store, sql: [:0]const u8, binds: []const i64) ?u64 {
            var ptr: ?StatementPtr = null;
            if (self.api.prepare(self.db, sql, -1, &ptr, null) != 0) return null;
            const statement = ptr orelse return null;
            defer _ = self.api.finalize(statement);
            for (binds, 1..) |value, index| if (self.api.bind_int64(statement, @intCast(index), value) != 0) return null;
            // Why: Each sample gets a full progress budget, and the caller's remaining budget is restored afterwards.
            const saved = self.work_remaining;
            self.work_remaining = @import("store.zig").Limits.work_callbacks;
            defer self.work_remaining = saved;
            if (self.api.step(statement) != 100 or self.api.column_type(statement, 0) == 5) return null;
            return std.math.cast(u64, self.api.column_int64(statement, 0));
        }

        pub fn diagMarkChanges(self: *Store) void {
            const total_changes = @extern(*const fn (*anyopaque) callconv(.c) i64, .{ .name = "sqlite3_total_changes64" });
            self.diag_changes = total_changes(self.db);
        }

        pub fn diagCommitted(self: *Store) void {
            const before = self.diag_changes;
            self.diagMarkChanges();
            const rows = std.math.cast(u64, self.diag_changes - before) orelse return;
            if (rows == 0) return;
            diag_mod.count(.write_commits, 1);
            diag_mod.count(.commit_rows, rows);
            diag_mod.gauge(.commit_rows_last, rows);
        }

        pub fn diagSweep(self: *Store) void {
            if (diagQuiet(self) or !due(&last_sample, sample_interval_ns)) return;
            const span = diag_mod.enter(.diagnostics);
            defer diag_mod.leave(span);
            if (std.math.cast(u64, self.ban_counts.active)) |active| {
                diag_mod.limit(.live_bans, active, ban_limits.active_cap);
            } else diag_mod.limitUnavailable(.live_bans);
            if (self.receipt_limit) |maximum| {
                if (diagCount(self, "SELECT count(*) FROM pending_receipts;", &.{})) |pending| {
                    diag_mod.limit(.pending_receipts, pending, maximum);
                } else diag_mod.limitUnavailable(.pending_receipts);
            }
            const memory_used = @extern(*const fn () callconv(.c) i64, .{ .name = "sqlite3_memory_used" });
            const hard_heap_limit = @extern(*const fn (i64) callconv(.c) i64, .{ .name = "sqlite3_hard_heap_limit64" });
            diag_mod.limit(.sqlite_heap, std.math.lossyCast(u64, memory_used()), std.math.lossyCast(u64, hard_heap_limit(-1)));
        }
    };
}
