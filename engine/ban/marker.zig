// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the marker token: an 8-byte non-zero random epoch, then an 8-byte big-endian generation counted from 0.
// Holds: A token is exactly one IPv6 address long, so the marker set and the stored IPv6 host scope carry it unchanged.

const std = @import("std");

pub const Token = [16]u8;

// Does:  The token of the next standing batch: the same epoch at the next generation.
pub fn successor(token: Token) error{Overflow}!Token {
    var next = token;
    const generation = try std.math.add(u64, std.mem.readInt(u64, token[8..16], .big), 1);
    std.mem.writeInt(u64, next[8..16], generation, .big);
    return next;
}
