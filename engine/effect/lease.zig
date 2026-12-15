// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines ban durations and leases: a finite deadline in microseconds, a permanent lease, or none.
// Holds: A finite duration is positive, and a finite lease is live only before its deadline.

const std = @import("std");

pub const micros_per_second: i64 = 1_000_000;
pub const max_finite_seconds: u64 = @intCast(@divTrunc(std.math.maxInt(i64), micros_per_second));
pub const Error = error{
    InvalidDuration,
    ImportedDurationUnknown,
    LeaseExpired,
    TimeOverflow,
    ClockReversed,
};

pub const Duration = union(enum) {
    finite_us: i64,
    permanent,

    pub fn finiteSeconds(seconds: u64) Error!Duration {
        if (seconds == 0 or seconds > max_finite_seconds) return error.InvalidDuration;
        const narrowed = std.math.cast(i64, seconds) orelse return error.InvalidDuration;
        return .{ .finite_us = std.math.mul(i64, narrowed, micros_per_second) catch return error.TimeOverflow };
    }

    pub fn validate(self: Duration) Error!void {
        switch (self) {
            .finite_us => |value| if (value <= 0) return error.InvalidDuration,
            .permanent => {},
        }
    }
};

pub const ImportedDuration = union(enum) {
    finite: Duration,
    permanent,
    imported_unknown,

    pub fn fromSeconds(value: i64) Error!ImportedDuration {
        return switch (value) {
            -1 => .permanent,
            -2 => .imported_unknown,
            1...std.math.maxInt(i64) => .{ .finite = try Duration.finiteSeconds(@intCast(value)) },
            else => error.InvalidDuration,
        };
    }
};

pub const Lease = union(enum(u8)) {
    absent = 0,
    finite: i64 = 1,
    permanent = 2,

    pub fn live(self: Lease, now_us: i64) bool {
        return switch (self) {
            .absent => false,
            .finite => |until| now_us < until,
            .permanent => true,
        };
    }
};
