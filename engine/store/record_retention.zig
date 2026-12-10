// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Removes ban records past history_retention, their hour rows and spent placers, and sheds the oldest records for room.
// Holds: Records leave only from the head of seq order with their matched text, at most retention_pass_rows in one transaction.

const std = @import("std");
const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const store = @import("store.zig");
const budget = @import("budget.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;

const us_per_s: i64 = 1_000_000;
const us_per_hour: i64 = 3_600 * us_per_s;

// Does:  How many records a pass removed and whether record, hour-row or matched-text cleanup needs a further pass.
pub const Pass = struct { removed: u32, more: bool };
// Does:  One page shed for room: the records removed and the end of the newest of them, which shed_through_us now holds.
pub const Shed = struct { removed: u32, through_us: i64 };
// Does:  The records at the head a pass takes: the last seq taken, how many, the newest end among them, and whether one more qualifies.
const Head = struct { through: i64 = 0, count: u32 = 0, newest_end_us: i64 = std.math.minInt(i64), more: bool = false };

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Runs one retention pass: head records ended before the retention with their matched text, old hours, spent placers.
        // Holds: One reclamation transaction; no record whose end is inside the retention and no placer an open placement names is removed.
        pub fn retainRecords(self: *Store, now_us: i64, retention_s: u64) Error!Pass {
            const retention_us = std.math.mul(i64, std.math.cast(i64, retention_s) orelse return error.InvalidEffect, us_per_s) catch return error.InvalidEffect;
            const cutoff_us = std.math.sub(i64, now_us, retention_us) catch return error.InvalidEffect;
            try self.beginClassWrite(.reclamation);
            errdefer self.rollback();
            const head = try readHead(self, cutoff_us);
            if (head.count != 0) try dropHead(self, head.through);
            const cutoff_hour = @divFloor(cutoff_us, us_per_hour);
            const hour_rows = hour_rows: {
                // Why: An hour holds a row per placer, so a lowered retention leaves more rows than one transaction's work limit removes.
                var row = try self.statement("DELETE FROM ban_hours WHERE (hour,placer) IN (SELECT hour,placer FROM ban_hours WHERE hour<?1 ORDER BY hour,placer LIMIT ?2);");
                defer row.deinit();
                try row.int(1, cutoff_hour);
                try row.int(2, limits.retention_pass_rows);
                try row.done();
                break :hour_rows self.api.changes(self.db);
            };
            {
                var row = try self.statement("DELETE FROM record_hours WHERE hour<?1;");
                defer row.deinit();
                try row.int(1, cutoff_hour);
                try row.done();
            }
            try self.exec("DELETE FROM placer WHERE retired_seq IS NOT NULL " ++
                "AND NOT EXISTS(SELECT 1 FROM record WHERE seq<=placer.retired_seq) " ++
                "AND NOT EXISTS(SELECT 1 FROM placement WHERE placement.placer=placer.id);");
            const more_matches = try @import("history_retention.zig").sweepMatches(self);
            try self.commitTransaction();
            if (comptime build_options.diag) {
                diag.count(.record_retention_passes, 1);
                diag.count(.record_retention_rows, head.count);
                if (head.count != 0) diag.event(.records_removed, .{ .subject = "retention", .value = head.count });
            }
            return .{ .removed = head.count, .more = head.more or more_matches or hour_rows == limits.retention_pass_rows };
        }

        // Does:  Sheds the oldest page of records whatever their age, while intake is closed and a record frame would still be refused.
        // Holds: shed_through_us only moves forward and commits with the records it accounts for; null when nothing is due or held.
        pub fn shedRecords(self: *Store) Error!?Shed {
            if (!self.intake_closed or !try self.intakeHeld(budget.record_pages)) return null;
            try self.beginClassWrite(.reclamation);
            errdefer self.rollback();
            const head = try readHead(self, null);
            if (head.count == 0) {
                self.rollback();
                return null;
            }
            try dropHead(self, head.through);
            var row = try self.statement("UPDATE retention_policy SET shed_through_us=max(coalesce(shed_through_us,?1),?1) WHERE id=1;");
            defer row.deinit();
            try row.int(1, head.newest_end_us);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidMaintenanceState;
            try self.commitTransaction();
            if (comptime build_options.diag) {
                diag.count(.record_shed_pages, 1);
                diag.count(.record_shed_rows, head.count);
                diag.event(.records_removed, .{ .subject = "shed", .value = head.count });
            }
            return .{ .removed = head.count, .through_us = head.newest_end_us };
        }

        // Does:  Returns the end of the newest record shed for room, or null when none ever was.
        pub fn shedThroughUs(self: *Store) Error!?i64 {
            var row = try self.statement("SELECT shed_through_us FROM retention_policy WHERE id=1;");
            defer row.deinit();
            if (!try row.row()) return error.InvalidMaintenanceState;
            const through = try row.optionalSigned(0);
            try row.done();
            return through;
        }

        // Does:  Reads the head of record in seq order: every row ended before the cutoff, or every row when there is none, up to a pass.
        fn readHead(self: *Store, cutoff_us: ?i64) Error!Head {
            var row = try self.statement("SELECT seq,placed_us,end_s FROM record ORDER BY seq LIMIT ?1;");
            defer row.deinit();
            try row.int(1, limits.retention_pass_rows + 1);
            var head: Head = .{};
            while (try row.row()) {
                const end_us = try endOf(try row.signed(1), try row.signed(2));
                if (cutoff_us) |cutoff| if (end_us >= cutoff) break;
                if (head.count == limits.retention_pass_rows) {
                    head.more = true;
                    break;
                }
                head.through = try row.signed(0);
                head.count += 1;
                head.newest_end_us = @max(head.newest_end_us, end_us);
            }
            try row.reset();
            return head;
        }

        // Holds: Every record at or below through is the head, so the matched text deleted is that of exactly the records deleted.
        fn dropHead(self: *Store, through: i64) Error!void {
            {
                var row = try self.statement("DELETE FROM cause_detail WHERE id IN (SELECT id FROM record WHERE seq<=?1);");
                defer row.deinit();
                try row.int(1, through);
                try row.done();
            }
            var row = try self.statement("DELETE FROM record WHERE seq<=?1;");
            defer row.deinit();
            try row.int(1, through);
            try row.done();
        }
    };
}

fn endOf(placed_us: i64, end_s: i64) Error!i64 {
    if (placed_us < 0 or end_s < 0) return error.InvalidEffect;
    return std.math.add(i64, placed_us, std.math.mul(i64, end_s, us_per_s) catch return error.InvalidEffect) catch error.InvalidEffect;
}
