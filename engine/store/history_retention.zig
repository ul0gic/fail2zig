// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Stores the matched-text retention policy: the global limit and each jail's override.
// Holds: The caller's transaction replaces the jail overrides and starts cleanup at the first scope.

const std = @import("std");
const detection = @import("../detect/detection_record.zig");
const store = @import("store.zig");
const Error = store.Error;
const max_matches = 1024;

// Holds: All three decision paths and the upgrade enforce both quotas before their transaction can commit.
pub fn writeMatch(self: *store.Store, id: i64, scope: []const u8, placer: i64, text: []const u8) Error!void {
    if (text.len == 0 or text.len > @import("ban_records.zig").max_match_bytes) return error.InvalidEffect;
    const global, const jail, const pending = limits: {
        var row = try self.statement("SELECT r.max_matches,min(r.max_matches,coalesce(l.max_matches,r.max_matches)),coalesce(?2>r.sweep_after,0) " ++
            "FROM retention_policy r JOIN placer c ON c.id=?1 LEFT JOIN history_jail_limits l ON l.jail=c.name WHERE r.id=1;");
        defer row.deinit();
        try row.int(1, placer);
        try row.blob(2, scope);
        if (!try row.row()) return error.InvalidApplicationHistoryRow;
        break :limits .{ try row.signed(0), try row.signed(1), try row.signed(2) != 0 };
    };
    if (jail < 0 or global > max_matches) return error.InvalidApplicationHistoryRow;
    if (jail == 0) return;
    {
        var row = try self.statement("INSERT INTO cause_detail(id,scope,placer,match) VALUES(?1,?2,?3,?4);");
        defer row.deinit();
        try row.int(1, id);
        try row.blob(2, scope);
        try row.int(3, placer);
        try row.blob(4, text);
        try row.done();
    }
    // Why: While the sweep is pending, excess text from another jail must not displace a permitted older line.
    if (pending) {
        var row = try self.statement(
            \\DELETE FROM cause_detail WHERE id IN (
            \\  SELECT id FROM (
            \\    SELECT d.id,l.max_matches,row_number() OVER(PARTITION BY d.placer ORDER BY d.id DESC) AS n
            \\    FROM cause_detail d JOIN placer c ON c.id=d.placer JOIN history_jail_limits l ON l.jail=c.name
            \\    WHERE d.scope=?1 AND l.max_matches<?2
            \\  ) WHERE n>max_matches);
        );
        defer row.deinit();
        try row.blob(1, scope);
        try row.int(2, global);
        try row.done();
    } else if (jail < global) {
        var row = try self.statement("DELETE FROM cause_detail WHERE scope=?1 AND placer=?2 AND id<=(" ++
            "SELECT id FROM cause_detail WHERE scope=?1 AND placer=?2 ORDER BY id DESC LIMIT 1 OFFSET ?3);");
        defer row.deinit();
        try row.blob(1, scope);
        try row.int(2, placer);
        try row.int(3, jail);
        try row.done();
    }
    var row = try self.statement("DELETE FROM cause_detail WHERE scope=?1 AND id<=(" ++
        "SELECT id FROM cause_detail WHERE scope=?1 ORDER BY id DESC LIMIT 1 OFFSET ?2);");
    defer row.deinit();
    try row.blob(1, scope);
    try row.int(2, global);
    try row.done();
}

// Does:  Reapplies the current policy to complete scopes in index order. The cursor and deletions commit together.
pub fn sweepMatches(self: *store.Store) Error!bool {
    var first: [18]u8 = undefined;
    var last: [18]u8 = undefined;
    const low, const high = bounds: {
        // Why: A scope holds at most 1,024 texts. Completing the final scope visits at most 2,047 rows in one pass.
        var row = try self.statement(std.fmt.comptimePrint("SELECT min(scope),max(scope) FROM (" ++
            "SELECT scope FROM cause_detail WHERE scope>(SELECT sweep_after FROM retention_policy WHERE id=1) " ++
            "ORDER BY scope LIMIT {d}) HAVING (SELECT sweep_after IS NOT NULL FROM retention_policy WHERE id=1);", .{max_matches}));
        defer row.deinit();
        if (!try row.row()) return false;
        const a = try row.boundedBytes(0, first.len);
        const b = try row.boundedBytes(1, last.len);
        @memcpy(first[0..a.len], a);
        @memcpy(last[0..b.len], b);
        break :bounds .{ first[0..a.len], last[0..b.len] };
    };
    if (high.len != 0) try trimRange(self, low, high);
    var update = try self.statement("UPDATE retention_policy SET sweep_after=?1 WHERE id=1;");
    defer update.deinit();
    if (high.len != 0) try update.blob(1, high);
    try update.done();
    return high.len != 0;
}

// Does:  Keeps the newest permitted lines per jail, then the newest permitted lines per address among those.
fn trimRange(self: *store.Store, low: []const u8, high: []const u8) Error!void {
    var row = try self.statement(
        \\WITH by_jail AS MATERIALIZED (
        \\  SELECT d.scope,d.id,l.max_matches AS quota,row_number() OVER(PARTITION BY d.scope,d.placer ORDER BY d.id DESC) AS n
        \\  FROM cause_detail d JOIN placer c ON c.id=d.placer LEFT JOIN history_jail_limits l ON l.jail=c.name
        \\  WHERE d.scope BETWEEN ?1 AND ?2
        \\), kept AS (
        \\  SELECT id,row_number() OVER(PARTITION BY scope ORDER BY id DESC) AS n FROM by_jail WHERE quota IS NULL OR n<=quota
        \\)
        \\DELETE FROM cause_detail WHERE scope BETWEEN ?1 AND ?2 AND id NOT IN (
        \\  SELECT id FROM kept WHERE n<=(SELECT max_matches FROM retention_policy WHERE id=1));
    );
    defer row.deinit();
    try row.blob(1, low);
    try row.blob(2, high);
    try row.done();
}

pub fn Methods(comptime Store: type) type {
    return struct {
        pub const JailRetentionLimit = struct { jail: []const u8, max_matches: ?u16 };
        pub const RetentionUpdate = struct { global_max_matches: u16, jails: []const JailRetentionLimit };

        pub fn applyRetentionPolicyTx(self: *Store, update: RetentionUpdate) Error!bool {
            if (self.api.get_autocommit(self.db) != 0) return error.MaintenanceStorageRequired;
            if (update.global_max_matches > max_matches or update.jails.len > 256) return error.InvalidApplicationHistoryQuery;
            for (update.jails, 0..) |item, i| {
                _ = detection.Name.init(item.jail) catch return error.InvalidApplicationHistoryQuery;
                if (item.max_matches) |value| if (value > max_matches) return error.InvalidApplicationHistoryQuery;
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
                    if (value) |limit| if (limit < 0 or limit > max_matches) return error.InvalidApplicationHistoryRow;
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
            if (equal and count == update.jails.len and try self.integer("SELECT max_matches FROM retention_policy WHERE id=1;") == update.global_max_matches) return false;
            try self.exec("DELETE FROM history_jail_limits;");
            for (update.jails) |item| {
                var row = try self.statement("INSERT INTO history_jail_limits(jail,max_matches) VALUES(?1,?2);");
                defer row.deinit();
                try row.text(1, item.jail);
                if (item.max_matches) |value| try row.int(2, value) else try self.check(self.api.bind_null(row.ptr, 2));
                try row.done();
            }
            var policy = try self.statement("UPDATE retention_policy SET max_matches=?1,sweep_after=X'' WHERE id=1;");
            defer policy.deinit();
            try policy.int(1, update.global_max_matches);
            try policy.done();
            if (self.api.changes(self.db) != 1) return error.InvalidApplicationHistoryRow;
            return true;
        }

        pub fn setRetentionPolicies(self: *Store, update: RetentionUpdate) Error!bool {
            try self.beginAdmissionWrite();
            errdefer self.rollback();
            const changed = try self.applyRetentionPolicyTx(update);
            try self.commitTransaction();
            return changed;
        }
    };
}
