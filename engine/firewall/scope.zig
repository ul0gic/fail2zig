// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes and reads the 92-byte scope form carried by range rule metadata, range effect ids and staged import rows.
// Holds: decode refuses any byte that differs from a whole-address drop, so a rule narrowed by port, protocol or interface is refused.

const std = @import("std");
const ban_scope = @import("../ban/scope.zig");

// Why: A 32-byte header, then room for 15 port ranges of 4 bytes that a whole-scope ban leaves zero; installed rules embed all 92.
pub const encoded_bytes: usize = 92;
// Why: Installed rules and staged rows carry version 2 of this form, and decode refuses any other.
const encoded_version: u8 = 2;
const host_kind: u8 = 1;
const network_kind: u8 = 2;
// Why: Bytes 4 to 14: protocols all, no ports, then source, input, filter, local, any interface, managed, drop and firewall.
const fixed_fields = [11]u8{ 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1 };

pub fn encode(scope: ban_scope.Scope) [encoded_bytes]u8 {
    const width: usize = if (scope.ipv4()) 4 else 16;
    var bytes = @as([encoded_bytes]u8, @splat(0));
    bytes[0] = encoded_version;
    bytes[1] = if (scope.ipv4()) 4 else 6;
    bytes[2] = if (scope.range()) network_kind else host_kind;
    bytes[3] = scope.prefix;
    bytes[4..15].* = fixed_fields;
    @memcpy(bytes[16..][0..width], scope.addr[0..width]);
    return bytes;
}

pub fn legacyFullPrefix(scope: ban_scope.Scope) [encoded_bytes]u8 {
    var bytes = encode(scope);
    bytes[2] = network_kind;
    return bytes;
}

pub fn decode(bytes: []const u8) error{InvalidEncoding}!ban_scope.Scope {
    if (bytes.len != encoded_bytes) return error.InvalidEncoding;
    const v4 = switch (bytes[1]) {
        4 => true,
        6 => false,
        else => return error.InvalidEncoding,
    };
    const width: usize = if (v4) 4 else 16;
    const kind = bytes[2];
    if (kind != host_kind and kind != network_kind) return error.InvalidEncoding;
    // Why: A network at the full prefix covers one address, so it reads as that host and its rule stays owned and releasable.
    const range = kind == network_kind and bytes[3] != @as(u8, if (v4) 32 else 128);
    const set: ban_scope.SetKind = if (v4) (if (range) .ipv4_range else .ipv4_host) else if (range) .ipv6_range else .ipv6_host;
    var short: [18]u8 = undefined;
    short[0] = @backingInt(set);
    @memcpy(short[1..][0..width], bytes[16..][0..width]);
    short[1 + width] = bytes[3];
    const scope = ban_scope.Scope.decode(short[0 .. 1 + width + @intFromBool(range)]) catch return error.InvalidEncoding;
    var expected = encode(scope);
    expected[2] = kind;
    if (!std.mem.eql(u8, bytes, &expected)) return error.InvalidEncoding;
    return scope;
}
