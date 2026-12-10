// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Encodes and decodes the stored escalation policy.
// Holds: Decoded policies must have the expected version, valid numeric tags and bounded duration settings.

const std = @import("std");
const lease = @import("lease.zig");

pub const encoded_bytes: usize = 40;
pub const Formula = enum(u8) { linear = 1, exponential = 2 };
pub const Scope = enum(u8) { per_jail = 1, overall = 2 };
pub const Error = error{ InvalidEscalationPolicy, InvalidEscalationInput };

pub const Policy = struct {
    enabled: bool = false,
    formula: Formula = .linear,
    scope: Scope = .per_jail,
    multiplier: f64 = 1.0,
    factor: f64 = 1.0,
    max_duration_us: i64 = 7 * 86_400 * lease.micros_per_second,
    jitter_us: i64 = 0,

    pub fn validate(self: Policy) Error!void {
        if (!std.math.isFinite(self.multiplier) or self.multiplier <= 0 or !std.math.isFinite(self.factor) or self.factor < 0 or
            self.max_duration_us <= 0 or @mod(self.max_duration_us, lease.micros_per_second) != 0 or
            self.jitter_us < 0 or self.jitter_us > self.max_duration_us or @mod(self.jitter_us, lease.micros_per_second) != 0)
            return error.InvalidEscalationPolicy;
    }

    pub fn encode(self: Policy) Error![encoded_bytes]u8 {
        try self.validate();
        var bytes = @as([encoded_bytes]u8, @splat(0));
        @memcpy(bytes[0..4], "F2ES");
        bytes[4] = 1;
        bytes[5] = @intFromBool(self.enabled);
        bytes[6] = @backingInt(self.formula);
        bytes[7] = @backingInt(self.scope);
        std.mem.writeInt(u64, bytes[8..16], @bitCast(self.multiplier), .little);
        std.mem.writeInt(u64, bytes[16..24], @bitCast(self.factor), .little);
        std.mem.writeInt(i64, bytes[24..32], self.max_duration_us, .little);
        std.mem.writeInt(i64, bytes[32..40], self.jitter_us, .little);
        return bytes;
    }

    pub fn decode(bytes: []const u8) Error!Policy {
        if (bytes.len != encoded_bytes or !std.mem.eql(u8, bytes[0..4], "F2ES") or bytes[4] != 1 or bytes[5] > 1) return error.InvalidEscalationPolicy;
        const result = Policy{
            .enabled = bytes[5] == 1,
            .formula = std.enums.fromInt(Formula, bytes[6]) orelse return error.InvalidEscalationPolicy,
            .scope = std.enums.fromInt(Scope, bytes[7]) orelse return error.InvalidEscalationPolicy,
            .multiplier = @bitCast(std.mem.readInt(u64, bytes[8..16], .little)),
            .factor = @bitCast(std.mem.readInt(u64, bytes[16..24], .little)),
            .max_duration_us = std.mem.readInt(i64, bytes[24..32], .little),
            .jitter_us = std.mem.readInt(i64, bytes[32..40], .little),
        };
        try result.validate();
        return result;
    }
};

pub const EscalationDecay = struct { window_us: i64 = 0 };
