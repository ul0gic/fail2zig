// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Computes the global ignore list from every enabled jail's effective list by the cover rule, and finds the entry covering a scope.
// Holds: A list holds only maximal entries in scope order, and each one is covered by an entry of every list it was computed from.

const std = @import("std");
const shared = @import("shared");
const ban_scope = @import("../ban/scope.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const custom_ignore = @import("../detect/ignore.zig");
const IgnoreEntry = shared.types.IgnoreEntry;

// Does:  One entry of the global list and the source of the jail entry it was taken from.
pub const Entry = struct { entry: IgnoreEntry, source: ignore_set.Source };

pub const JailList = union(enum) {
    builtin: []const ignore_set.Item,
    custom: struct { entries: []const custom_ignore.Entry, host: []const shared.IpAddress },
};

// Does:  The global list by address family, each part sorted and maximal.
pub const List = struct {
    v4: []Entry = &.{},
    v6: []Entry = &.{},

    pub fn deinit(self: *List, allocator: std.mem.Allocator) void {
        allocator.free(self.v4);
        allocator.free(self.v6);
        self.* = .{};
    }
    pub fn family(self: *const List, v6: bool) []const Entry {
        return if (v6) self.v6 else self.v4;
    }
};

fn coversEntry(outer: IgnoreEntry, inner: IgnoreEntry) bool {
    return outer.family == inner.family and outer.prefix <= inner.prefix and outer.contains(inner.network());
}

fn lessThan(_: void, a: Entry, b: Entry) bool {
    return a.entry.order(b.entry) == .lt;
}

fn notAfter(target: IgnoreEntry, item: Entry) bool {
    return item.entry.order(target) != .gt;
}

// Does:  Keeps, in place, the maximal entries of a sorted run: each one the entry kept before it does not cover.
// Holds: In scope order a containing entry sorts directly before what it contains, so one comparison with the last kept suffices.
fn reduce(sorted: []Entry) usize {
    var kept: usize = 0;
    for (sorted) |item| {
        if (kept != 0 and coversEntry(sorted[kept - 1].entry, item.entry)) continue;
        sorted[kept] = item;
        kept += 1;
    }
    return kept;
}

// Does:  Tells whether a reduced list covers the entry: its last entry not after the entry contains it.
fn covered(list: []const Entry, entry: IgnoreEntry) bool {
    const index = std.sort.partitionPoint(Entry, list, entry, notAfter);
    return index != 0 and coversEntry(list[index - 1].entry, entry);
}

// Does:  Computes the global list: entries of any list that every list covers, reduced to the maximal ones; empty for no lists.
pub fn compute(allocator: std.mem.Allocator, lists: []const JailList, now_us: i64) error{OutOfMemory}!List {
    var total: usize = 0;
    for (lists) |list| total += switch (list) {
        .builtin => |items| items.len,
        .custom => |snapshot| snapshot.entries.len + snapshot.host.len,
    };
    const reduced = try allocator.alloc(Entry, total);
    defer allocator.free(reduced);
    const bounds = try allocator.alloc([]const Entry, lists.len);
    defer allocator.free(bounds);
    var used: usize = 0;
    for (lists, bounds) |list, *bound| {
        const start = used;
        switch (list) {
            .builtin => |items| for (items) |item| {
                if (item.expired) continue;
                if (item.expires_us) |deadline| if (deadline <= now_us) continue;
                reduced[used] = .{ .entry = item.entry, .source = item.source };
                used += 1;
            },
            .custom => |snapshot| {
                for (snapshot.entries) |item| {
                    reduced[used] = switch (item) {
                        .network => |network| .{ .entry = ignore_set.networkEntry(network), .source = .config },
                        .self => |address| .{ .entry = ignore_set.EffectiveIgnore.hostEntry(address), .source = .self },
                        .hostname => continue,
                    };
                    used += 1;
                }
                for (snapshot.host) |address| {
                    reduced[used] = .{ .entry = ignore_set.EffectiveIgnore.hostEntry(address), .source = .self };
                    used += 1;
                }
            },
        }
        std.sort.pdq(Entry, reduced[start..used], {}, lessThan);
        used = start + reduce(reduced[start..used]);
        bound.* = reduced[start..used];
    }
    const merged = try allocator.dupe(Entry, reduced[0..used]);
    defer allocator.free(merged);
    std.sort.pdq(Entry, merged, {}, lessThan);
    var kept: usize = 0;
    next: for (merged, 0..) |item, index| {
        if (index != 0 and merged[index - 1].entry.order(item.entry) == .eq) continue;
        for (bounds) |bound| if (!covered(bound, item.entry)) continue :next;
        merged[kept] = item;
        kept += 1;
    }
    kept = reduce(merged[0..kept]);
    // Why: IgnoreEntry.order sorts by family first and IPv4's tag is the lower, so every IPv4 entry precedes every IPv6 one.
    var split: usize = 0;
    while (split < kept and merged[split].entry.family == .v4) split += 1;
    const v4 = try allocator.dupe(Entry, merged[0..split]);
    errdefer allocator.free(v4);
    return .{ .v4 = v4, .v6 = try allocator.dupe(Entry, merged[split..kept]) };
}

// Does:  Finds the entry of a reduced family list that holds every address of the scope; null when none does.
pub fn covering(list: []const Entry, scope: ban_scope.Scope) ?Entry {
    const v6 = scope.set == .ipv6_host or scope.set == .ipv6_range;
    const target = IgnoreEntry{ .family = if (v6) .v6 else .v4, .address = scope.addr, .prefix = scope.prefix };
    const index = std.sort.partitionPoint(Entry, list, target, notAfter);
    if (index == 0 or !coversEntry(list[index - 1].entry, target)) return null;
    return list[index - 1];
}

// Does:  Tells whether two family lists hold the same entries in the same order; sources are not compared.
pub fn sameEntries(a: []const Entry, b: []const Entry) bool {
    if (a.len != b.len) return false;
    for (a, b) |left, right| if (left.entry.order(right.entry) != .eq) return false;
    return true;
}
