// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the scope a ban covers, a whole address or CIDR range, with its one 5- to 18-byte encoding.
// Holds: decode accepts only bytes that encode back to themselves: a range has zero host bits and a full-length prefix is a host.

const std = @import("std");
const shared = @import("shared");

pub const SetKind = enum(u8) { ipv4_host = 1, ipv6_host = 2, ipv4_range = 3, ipv6_range = 4 };

pub const Scope = struct {
    set: SetKind,
    addr: [16]u8,
    prefix: u8,

    pub fn fromEntry(entry: shared.types.IgnoreEntry) Scope {
        const v4 = entry.family == .v4;
        return .{ .set = setOf(v4, entry.prefix), .addr = entry.address, .prefix = entry.prefix };
    }

    pub fn encode(self: Scope, out: *[18]u8) []const u8 {
        const bytes = addressBytes(self.set);
        out[0] = @backingInt(self.set);
        @memcpy(out[1 .. 1 + bytes], self.addr[0..bytes]);
        if (!isRange(self.set)) return out[0 .. 1 + bytes];
        out[1 + bytes] = self.prefix;
        return out[0 .. 2 + bytes];
    }

    pub fn decode(bytes: []const u8) error{InvalidScope}!Scope {
        if (bytes.len == 0) return error.InvalidScope;
        const set = std.enums.fromInt(SetKind, bytes[0]) orelse return error.InvalidScope;
        const width = addressBytes(set);
        const full = fullPrefix(isV4(set));
        if (bytes.len != 1 + width + @intFromBool(isRange(set))) return error.InvalidScope;
        var result = Scope{ .set = set, .addr = @splat(0), .prefix = full };
        @memcpy(result.addr[0..width], bytes[1 .. 1 + width]);
        if (!isRange(set)) return result;
        result.prefix = bytes[1 + width];
        if (result.prefix >= full) return error.InvalidScope;
        if (!std.mem.eql(u8, &masked(result.addr, isV4(set), result.prefix), &result.addr)) return error.InvalidScope;
        return result;
    }

    pub fn containing(self: Scope, prefix: u8) Scope {
        std.debug.assert(prefix <= self.prefix);
        const v4 = isV4(self.set);
        return .{ .set = setOf(v4, prefix), .addr = masked(self.addr, v4, prefix), .prefix = prefix };
    }
};

fn setOf(v4: bool, prefix: u8) SetKind {
    const host = prefix == fullPrefix(v4);
    if (v4) return if (host) .ipv4_host else .ipv4_range;
    return if (host) .ipv6_host else .ipv6_range;
}

fn isV4(set: SetKind) bool {
    return set == .ipv4_host or set == .ipv4_range;
}

fn isRange(set: SetKind) bool {
    return set == .ipv4_range or set == .ipv6_range;
}

fn addressBytes(set: SetKind) usize {
    return if (isV4(set)) 4 else 16;
}

fn fullPrefix(v4: bool) u8 {
    return if (v4) 32 else 128;
}

fn masked(addr: [16]u8, v4: bool, prefix: u8) [16]u8 {
    var out: [16]u8 = @splat(0);
    if (v4) {
        const bits = std.mem.readInt(u32, addr[0..4], .big);
        const mask: u32 = if (prefix == 0) 0 else ~@as(u32, 0) << @intCast(32 - @as(u32, prefix));
        std.mem.writeInt(u32, out[0..4], bits & mask, .big);
    } else {
        const bits = std.mem.readInt(u128, &addr, .big);
        const mask: u128 = if (prefix == 0) 0 else ~@as(u128, 0) << @intCast(128 - @as(u32, prefix));
        std.mem.writeInt(u128, &out, bits & mask, .big);
    }
    return out;
}
