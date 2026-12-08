// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Names the standing chain and its eleven sets on each backend, lists its ten rules in order and shapes one batch's change.
// Holds: sets and rules are the one order every writer creates and every reader accepts, with the marker set first and named by no rule.

const std = @import("std");
const StandingSet = @import("../ban/placement.zig").StandingSet;
const Scope = @import("../ban/scope.zig").Scope;
const Token = @import("../ban/marker.zig").Token;

pub const nft_chain = "standing";
// Why: ipset sets take the largest standing_ceiling, so raising it never recreates a set; maxelem reserves nothing (ipset(8)).
pub const ipset_maxelem = "16777216";

pub const Kind = enum { host, range, marker };

pub const Set = struct {
    tag: StandingSet,
    v6: bool,
    kind: Kind,
    nft: []const u8,
    suffix: []const u8,
};

// Why: The marker set is created first on the tool backends, so it takes the lowest set index a save of every set reads first.
pub const sets = [_]Set{
    .{ .tag = .marker, .v6 = true, .kind = .marker, .nft = "standing_marker", .suffix = "_m6" },
    .{ .tag = .hosts4, .v6 = false, .kind = .host, .nft = "standing_ipv4", .suffix = "_h4" },
    .{ .tag = .hosts6, .v6 = true, .kind = .host, .nft = "standing_ipv6", .suffix = "_h6" },
    .{ .tag = .ranges4, .v6 = false, .kind = .range, .nft = "standing_net4_a", .suffix = "_a4" },
    .{ .tag = .ranges4, .v6 = false, .kind = .range, .nft = "standing_net4_b", .suffix = "_b4" },
    .{ .tag = .ranges6, .v6 = true, .kind = .range, .nft = "standing_net6_a", .suffix = "_a6" },
    .{ .tag = .ranges6, .v6 = true, .kind = .range, .nft = "standing_net6_b", .suffix = "_b6" },
    .{ .tag = .ignore4, .v6 = false, .kind = .range, .nft = "ignore4_a", .suffix = "_x4" },
    .{ .tag = .ignore4, .v6 = false, .kind = .range, .nft = "ignore4_b", .suffix = "_y4" },
    .{ .tag = .ignore6, .v6 = true, .kind = .range, .nft = "ignore6_a", .suffix = "_x6" },
    .{ .tag = .ignore6, .v6 = true, .kind = .range, .nft = "ignore6_b", .suffix = "_y6" },
};

pub const marker_set: usize = 0;
pub const hosts4_set: usize = 1;
pub const hosts6_set: usize = 2;

comptime {
    std.debug.assert(sets[marker_set].kind == .marker and sets[hosts4_set].tag == .hosts4 and sets[hosts6_set].tag == .hosts6);
}

// Does:  The kernel set of a standing family: a host family's one set, or slot 0 or 1 of a range or ignore family.
pub fn setIndex(tag: StandingSet, slot: u1) usize {
    var seen: u2 = 0;
    for (sets, 0..) |set, index| {
        if (set.tag != tag) continue;
        if (set.kind == .host or seen == slot) return index;
        seen += 1;
    }
    return marker_set;
}

// Does:  What a read of the marker set found: no element, exactly one token, or more than one element.
pub const Marker = union(enum) { empty, one: Token, several };

pub const Verdict = enum { @"return", drop };
pub const Rule = struct { set: usize, verdict: Verdict };

pub const rules = [_]Rule{
    .{ .set = 7, .verdict = .@"return" },
    .{ .set = 8, .verdict = .@"return" },
    .{ .set = 9, .verdict = .@"return" },
    .{ .set = 10, .verdict = .@"return" },
    .{ .set = 1, .verdict = .drop },
    .{ .set = 2, .verdict = .drop },
    .{ .set = 3, .verdict = .drop },
    .{ .set = 4, .verdict = .drop },
    .{ .set = 5, .verdict = .drop },
    .{ .set = 6, .verdict = .drop },
};

// Does:  What one standing batch does to its set besides moving the marker token: nothing, add, tolerant delete, or flush.
pub const Op = enum { none, add, delete, flush };
// Does:  The content of one standing batch: one operation on one set; elements are hosts of a host set, or entries of a range set.
pub const Change = struct { set: usize, op: Op, elements: []const Scope = &.{} };

// Does:  Tells whether a scope belongs in a set: a host of the family in a host set, any entry of the family in a range set.
pub fn accepts(set: Set, scope: Scope) bool {
    const v6 = scope.set == .ipv6_host or scope.set == .ipv6_range;
    return switch (set.kind) {
        .host => v6 == set.v6 and (scope.set == .ipv4_host or scope.set == .ipv6_host),
        .range => v6 == set.v6,
        .marker => false,
    };
}

// Does:  What a readback found of the standing scaffold, including a complete nftables scaffold missing only its unreferenced marker.
pub const Structure = enum(u8) { absent = 0, partial = 1, complete = 2, marker_missing = 3 };

// Does:  Bit positions in a readback's mask of what it saw: each set, each rule, one chain per family, one jump per family.
pub const set_bits: u32 = (1 << sets.len) - 1;
pub const marker_bit: u32 = 1 << marker_set;
pub fn ruleBit(index: usize) u32 {
    return @as(u32, 1) << @intCast(sets.len + index);
}
pub fn chainBit(v6: bool) u32 {
    return @as(u32, 1) << @intCast(sets.len + rules.len + @as(usize, @intFromBool(v6)));
}
pub fn jumpBit(v6: bool) u32 {
    return @as(u32, 1) << @intCast(sets.len + rules.len + 2 + @as(usize, @intFromBool(v6)));
}
pub fn ruleBits(v6: ?bool) u32 {
    var mask: u32 = 0;
    for (rules, 0..) |rule, index| {
        if (v6 == null or sets[rule.set].v6 == v6.?) mask |= ruleBit(index);
    }
    return mask;
}

// Holds: A jump is made only after every object exists, so a jump with any object missing is never this daemon's and is refused.
pub fn classify(seen: u32, objects: u32, jumps: u32) error{ForeignState}!Structure {
    const jumped = seen & jumps;
    if (jumped == 0) return if (seen == 0) .absent else .partial;
    if (seen & ~jumps != objects) return error.ForeignState;
    return if (jumped == jumps) .complete else .partial;
}

// Does:  The ipset name of a standing set: the installation name and the set's two-character suffix, 31 bytes.
pub fn ipsetName(name: []const u8, set: Set, buf: *[31]u8) error{LimitExceeded}![]const u8 {
    return std.fmt.bufPrint(buf, "{s}{s}", .{ name, set.suffix }) catch error.LimitExceeded;
}

// Does:  The tool backends' standing chain: f2s_ and the 24 hex characters of the installation name.
pub fn toolChain(name: []const u8, buf: *[28]u8) []const u8 {
    @memcpy(buf[0..4], "f2s_");
    @memcpy(buf[4..], name[4..28]);
    return buf;
}

// Does:  Finds a standing set by its nftables name.
pub fn byNft(name: []const u8) ?usize {
    for (sets, 0..) |set, index| if (std.mem.eql(u8, set.nft, name)) return index;
    return null;
}

// Does:  Finds a standing set by its ipset name under this installation name.
pub fn byIpset(name: []const u8, set_name: []const u8) ?usize {
    if (set_name.len != name.len + 3 or !std.mem.startsWith(u8, set_name, name)) return null;
    for (sets, 0..) |set, index| if (std.mem.eql(u8, set.suffix, set_name[name.len..])) return index;
    return null;
}
