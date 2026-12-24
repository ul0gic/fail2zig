// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Sorts active bans by address, prefix and jail for display.
// Holds: Bans are only reordered, and equal bans keep the daemon's order.

const std = @import("std");
const shared = @import("shared");
const Ban = @import("format/list.zig").Ban;

const Entry = struct { address: shared.IpAddress, ban: Ban };

pub fn sort(allocator: std.mem.Allocator, bans: []Ban) error{ OutOfMemory, InvalidListPayload }!void {
    const entries = try allocator.alloc(Entry, bans.len);
    defer allocator.free(entries);
    for (bans, entries) |ban, *entry| entry.* = .{ .address = try sortAddress(ban), .ban = ban };
    std.sort.block(Entry, entries, {}, lessThan);
    for (entries, bans) |entry, *ban| ban.* = entry.ban;
}

fn sortAddress(ban: Ban) error{InvalidListPayload}!shared.IpAddress {
    if (ban.jail) |jail| {
        _ = shared.JailId.fromSlice(jail) catch return error.InvalidListPayload;
    } else if (!std.mem.eql(u8, ban.origin orelse "", "import")) return error.InvalidListPayload;
    const parsed = shared.IpAddress.parse(ban.scope.address) catch return error.InvalidListPayload;
    // Why: IpAddress.parse folds IPv4-mapped IPv6 to IPv4; the sort key restores IPv6 so the row sorts with the family it was written in.
    const address: shared.IpAddress = if (parsed == .ipv4 and std.mem.indexOfScalar(u8, ban.scope.address, ':') != null)
        .{ .ipv6 = @as(u128, 0xffff_0000_0000) | parsed.ipv4 }
    else
        parsed;
    if (ban.scope.prefix > @as(u8, if (address == .ipv4) 32 else 128)) return error.InvalidListPayload;
    return address;
}

fn lessThan(_: void, left: Entry, right: Entry) bool {
    const address_order = switch (left.address) {
        .ipv4 => |a| switch (right.address) {
            .ipv4 => |b| std.math.order(a, b),
            .ipv6 => .lt,
        },
        .ipv6 => |a| switch (right.address) {
            .ipv4 => .gt,
            .ipv6 => |b| std.math.order(a, b),
        },
    };
    if (address_order != .eq) return address_order == .lt;
    if (left.ban.scope.prefix != right.ban.scope.prefix) return left.ban.scope.prefix < right.ban.scope.prefix;
    if (left.ban.network() != right.ban.network()) return right.ban.network();
    return std.mem.lessThan(u8, left.ban.jail orelse "", right.ban.jail orelse "");
}
