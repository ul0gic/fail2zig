// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Classifies schema-29 owners and counts the bans and tracking rows the upgrade can carry.
// Holds: Both counts come from the same bounded read transaction and use the caller's one classification instant.

const durable = @import("store.zig");
const records = @import("ban_records.zig");
const Entry = @import("shared").types.IgnoreEntry;
const limits = @import("../ban/limits.zig");
const retry = @import("../detect/retry.zig");
const scope_wire = @import("../firewall/scope.zig");
const std = @import("std");

pub const source_schema = 29;
pub const owner_removal_owed = "n.lease_kind=0 AND i.status IN(1,2)";
pub const Class = enum { standing, kept, cut };

pub const Counts = struct {
    standing: u64 = 0,
    kept: u64 = 0,
    cut: u64 = 0,
    owed: u64 = 0,
    tracked: u64 = 0,

    pub fn temporary(self: Counts) u64 {
        return self.kept + self.cut + self.owed;
    }
};

pub fn classify(permanent: bool, deadline_us: ?i64, instant_us: i64) Class {
    if (permanent) return .standing;
    if (deadline_us) |deadline| {
        if (deadline > cutDeadline(instant_us)) return .cut;
    }
    return .kept;
}

pub fn cutDeadline(instant_us: i64) i64 {
    return instant_us +| (@as(i64, limits.max_active_term_s) * std.time.us_per_s);
}

fn earlier(_: void, a: Entry, b: Entry) bool {
    return a.order(b) == .lt;
}

// Why: The old membership key is a digest, so the check keeps the live networks from its owner pass in address order.
fn disjoint(entries: []Entry) []const Entry {
    std.mem.sort(Entry, entries, {}, earlier);
    var kept: usize = 0;
    for (entries) |entry| {
        if (kept != 0 and entries[kept - 1].contains(entry.network())) continue;
        entries[kept] = entry;
        kept += 1;
    }
    return entries[0..kept];
}

pub fn countUpgradeClasses(self: *durable.Store, now_us: i64) durable.Error!Counts {
    try self.beginRead();
    errdefer self.rollback();
    if (try self.integer("PRAGMA user_version;") != source_schema) return error.UnsupportedSource;

    var counts: Counts = .{};
    var live = std.ArrayListUnmanaged(Entry).empty;
    defer live.deinit(self.allocator);
    {
        var owners = try self.statement(
            "SELECT o.lease_kind,o.deadline_us,n.canonical_scope,CASE WHEN " ++ owner_removal_owed ++
                " THEN 1 ELSE 0 END FROM effect_owners o LEFT JOIN native_effects n ON n.scope_key=o.scope_key " ++
                "LEFT JOIN effect_intents i ON i.intent_id=n.intent_id LIMIT ?1;",
        );
        defer owners.deinit();
        try owners.int(1, limits.upgrade_source_cap * 2 + 1);
        var examined: usize = 0;
        while (try owners.row()) {
            examined += 1;
            if (examined > limits.upgrade_source_cap * 2) return error.StorageLimit;
            const lease = try owners.signed(0);
            const deadline = try owners.optionalSigned(1);
            if (lease < 0 or lease > 2 or (lease == 1) != (deadline != null)) return error.InvalidEffect;
            if (lease == 0 and try owners.signed(3) == 0) continue;
            const scope = scope_wire.decode(try owners.bytes(2)) catch return error.InvalidEffect;
            if (lease == 0) {
                counts.owed += 1;
            } else switch (classify(lease == 2, deadline, now_us)) {
                .standing => counts.standing += 1,
                .kept => counts.kept += 1,
                .cut => counts.cut += 1,
            }
            if (counts.standing + counts.temporary() > limits.upgrade_source_cap) return error.StorageLimit;
            if (lease == 2 or (deadline orelse now_us) > now_us) try live.append(self.allocator, scope.ignoreEntry());
        }
    }
    {
        const networks = disjoint(live.items);
        var tracked = try self.statement(
            "SELECT s.lease_kind,s.last_processed_us,length(s.attempts),p.policy,s.family,s.subject FROM retry_states s " ++
                "LEFT JOIN retry_policies p ON p.jail=s.jail LIMIT ?1;",
        );
        defer tracked.deinit();
        try tracked.int(1, limits.upgrade_source_cap * 2 + 1);
        var examined: usize = 0;
        while (try tracked.row()) {
            examined += 1;
            if (examined > limits.upgrade_source_cap * 2) return error.StorageLimit;
            if (try tracked.signed(0) != 0 or try tracked.signed(2) == 0) continue;
            const policy = try retry.Policy.decodeWithSubjectLimit(try tracked.bytes(3), limits.upgrade_source_cap);
            if (retry.trackingLapsed(try tracked.signed(1), now_us, policy.window_us)) continue;
            const host = records.hostScope(try self.decodeRetrySubject(&tracked, 4, 5));
            const end = std.sort.upperBound(Entry, networks, host.ignoreEntry(), Entry.order);
            if (end != 0 and networks[end - 1].contains(host.address())) continue;
            counts.tracked += 1;
        }
    }
    try self.commitTransaction();
    return counts;
}
