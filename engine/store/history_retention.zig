// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Stores the matched-text retention policy: the global limit and each jail's override.
// Holds: A policy change replaces every jail override and advances the policy generation in the caller's write transaction.

const std = @import("std");
const detection = @import("../detect/detection_record.zig");
const store = @import("store.zig");
const Error = store.Error;

pub fn Methods(comptime Store: type) type {
    return struct {
        pub const JailRetentionLimit = struct { jail: []const u8, max_matches: ?u16 };
        pub const RetentionUpdate = struct { global_max_matches: u16, jails: []const JailRetentionLimit };
        pub const RetentionPolicy = struct { generation: i64, max_matches: i64, published: bool, sweep_cursor: i64, retry_cursor: ?i64 = null, subject_cursor: ?i64 = null };

        pub fn readRetentionPolicy(self: *Store) Error!RetentionPolicy {
            var row = try self.statement(if (self.schema_version >= 27)
                "SELECT generation,max_matches,state,sweep_cursor,retry_evidence_sweep_cursor,history_subject_sweep_cursor FROM retention_policy WHERE id=1;"
            else
                "SELECT generation,max_matches,state,sweep_cursor,NULL,NULL FROM retention_policy WHERE id=1;");
            defer row.deinit();
            if (!try row.row()) return error.InvalidApplicationHistoryRow;
            const state = try row.signed(2);
            const result = RetentionPolicy{
                .generation = try row.signed(0),
                .max_matches = try row.signed(1),
                .published = state == 2,
                .sweep_cursor = try row.signed(3),
                .retry_cursor = try row.optionalSigned(4),
                .subject_cursor = try row.optionalSigned(5),
            };
            if (result.generation <= 0 or result.max_matches < 0 or result.max_matches > 1024 or result.sweep_cursor < 0 or (state != 1 and state != 2) or (result.retry_cursor orelse 0) < 0 or (result.subject_cursor orelse 0) < 0) return error.InvalidApplicationHistoryRow;
            return result;
        }

        pub fn effectiveHistoryLimitTx(self: *Store, jail: []const u8) Error!u16 {
            const name = detection.Name.init(jail) catch return error.InvalidApplicationHistoryQuery;
            return historyLimitForJailTx(self, &name, try readRetentionPolicy(self));
        }

        pub fn historyLimitForJailTx(self: *Store, jail: *const detection.Name, policy: RetentionPolicy) Error!u16 {
            if (self.schema_version < 27) return @intCast(policy.max_matches);
            var row = try self.statement("SELECT max_matches FROM history_jail_limits WHERE jail=?1;");
            defer row.deinit();
            try row.text(1, jail.slice());
            const override = if (try row.row()) try row.optionalSigned(0) else null;
            if (override) |value| if (value < 0 or value > 1024) return error.InvalidApplicationHistoryRow;
            return @intCast(@min(policy.max_matches, override orelse policy.max_matches));
        }

        pub fn applyRetentionPolicyTx(self: *Store, update: RetentionUpdate) Error!bool {
            if (self.api.get_autocommit(self.db) != 0 or self.schema_version < 27) return error.MaintenanceStorageRequired;
            if (update.global_max_matches > 1024 or update.jails.len > 256) return error.InvalidApplicationHistoryQuery;
            for (update.jails, 0..) |item, i| {
                _ = detection.Name.init(item.jail) catch return error.InvalidApplicationHistoryQuery;
                if (item.max_matches) |value| if (value > 1024) return error.InvalidApplicationHistoryQuery;
                for (update.jails[0..i]) |previous| if (std.mem.eql(u8, item.jail, previous.jail)) return error.InvalidApplicationHistoryQuery;
            }
            var count: usize = 0;
            var equal = true;
            {
                var row = try self.statement("SELECT jail,max_matches FROM history_jail_limits ORDER BY jail LIMIT 257;");
                defer row.deinit();
                while (try row.row()) {
                    if (count == 256) return error.InvalidApplicationHistoryRow;
                    if (self.api.column_type(row.ptr, 0) != 3) return error.InvalidApplicationHistoryRow;
                    const name = detection.Name.init(try row.boundedBytes(0, 64)) catch return error.InvalidApplicationHistoryRow;
                    const value = try row.optionalSigned(1);
                    if (value) |limit| if (limit < 0 or limit > 1024) return error.InvalidApplicationHistoryRow;
                    var found = false;
                    for (update.jails) |item| if (std.mem.eql(u8, name.slice(), item.jail)) {
                        found = true;
                        if (value != if (item.max_matches) |limit| @as(?i64, limit) else null) equal = false;
                        break;
                    };
                    equal = equal and found;
                    count += 1;
                }
            }
            const current = try readRetentionPolicy(self);
            if (equal and count == update.jails.len and current.max_matches == update.global_max_matches) return false;
            try self.exec("DELETE FROM history_jail_limits;");
            for (update.jails) |item| {
                var row = try self.statement("INSERT INTO history_jail_limits(jail,max_matches) VALUES(?1,?2);");
                defer row.deinit();
                try row.text(1, item.jail);
                if (item.max_matches) |value| try row.int(2, value) else try self.check(self.api.bind_null(row.ptr, 2));
                try row.done();
            }
            try advanceRetentionGenerationTx(self, update.global_max_matches, current.generation);
            return true;
        }

        pub fn setRetentionPolicies(self: *Store, update: RetentionUpdate) Error!bool {
            try self.beginAdmissionWrite();
            errdefer self.rollback();
            const changed = try self.applyRetentionPolicyTx(update);
            try self.commitTransaction();
            return changed;
        }
        fn advanceRetentionGenerationTx(self: *Store, max_matches: i64, generation: i64) Error!void {
            var row = try self.statement(if (self.schema_version >= 27)
                "UPDATE retention_policy SET generation=generation+1,max_matches=?1,state=1,sweep_cursor=0,retry_evidence_sweep_cursor=0 WHERE id=1 AND generation=?2 AND generation<9223372036854775807;"
            else
                "UPDATE retention_policy SET generation=generation+1,max_matches=?1,state=1,sweep_cursor=0 WHERE id=1 AND generation=?2 AND generation<9223372036854775807;");
            defer row.deinit();
            try row.int(1, max_matches);
            try row.int(2, generation);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.StorageLimit;
        }
    };
}
