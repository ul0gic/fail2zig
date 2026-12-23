// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Lists the chains of each table layout this daemon installs, with the hook and the fixed rules of every chain.
// Holds: The reader, the writer and the structure view all take chain names, hooks and fixed rules from these rows.

const std = @import("std");
const nl = @import("netlink.zig");
const nft = @import("nftables.zig");
const standing = @import("standing.zig");

pub const Layout = enum(u8) { host, published };

// Why: Hook numbers are NF_INET_LOCAL_IN and NF_INET_FORWARD (include/uapi/linux/netfilter.h).
pub const Hook = struct { name: []const u8, number: u32, priority: i32 };
const local_in = Hook{ .name = "input", .number = 1, .priority = -1 };
const forward = Hook{ .name = "forward", .number = 2, .priority = -1 };

// Does:  A rule every table of a layout holds once: a drop by an active set, or a jump to another chain of the table.
pub const Rule = enum { drop_ipv4, drop_ipv6, standing, banned, redirected };

pub const Chain = struct {
    name: []const u8,
    // Does:  The kernel hook that runs the chain; null for a chain reached only by a jump.
    hook: ?Hook = null,
    rules: []const Rule,
    // Does:  Whether the chain also holds one drop rule for each timed range.
    ranges: bool = false,
};

const ban_rules = [_]Rule{ .drop_ipv4, .drop_ipv6, .standing };
const host_chains = [_]Chain{
    .{ .name = "input", .hook = local_in, .rules = &ban_rules, .ranges = true },
};
const published_chains = [_]Chain{
    .{ .name = "banned", .rules = &ban_rules, .ranges = true },
    .{ .name = "input", .hook = local_in, .rules = &.{.banned} },
    .{ .name = "published", .hook = forward, .rules = &.{.redirected} },
};

pub fn chains(layout: Layout) []const Chain {
    return switch (layout) {
        .host => &host_chains,
        .published => &published_chains,
    };
}

pub fn find(rows: []const Chain, name: []const u8) ?usize {
    for (rows, 0..) |row, index| if (std.mem.eql(u8, row.name, name)) return index;
    return null;
}

// Does:  Names the chain that holds the ban rules of a layout.
pub fn banChain(layout: Layout) []const u8 {
    return switch (layout) {
        inline else => |tag| comptime for (chains(tag)) |chain| {
            if (chain.ranges) break chain.name;
        } else @compileError("a layout needs a chain for its ban rules"),
    };
}

// Does:  Encodes a fixed rule of the named chain, for the writer to send and the reader to compare with.
pub fn buildRule(buf: []u8, table: []const u8, chain: []const u8, rule: Rule) nl.Error![]const u8 {
    return switch (rule) {
        .drop_ipv4 => nft.buildDropRulePayload(buf, nl.NFPROTO.INET, table, chain, "banned_ipv4", nl.NFPROTO.IPV4, nft.IPV4_SADDR_OFFSET, nft.IPV4_SADDR_LEN),
        .drop_ipv6 => nft.buildDropRulePayload(buf, nl.NFPROTO.INET, table, chain, "banned_ipv6", nl.NFPROTO.IPV6, nft.IPV6_SADDR_OFFSET, nft.IPV6_SADDR_LEN),
        .standing => nft.buildJumpRulePayload(buf, table, chain, standing.nft_chain),
        .banned => nft.buildJumpRulePayload(buf, table, chain, banChain(.published)),
        .redirected => nft.buildRedirectedJumpRulePayload(buf, table, chain, banChain(.published)),
    };
}
