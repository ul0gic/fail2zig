// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads the wall and boot-time clocks, measures elapsed time and sleeps, in place of the std.time functions later Zig dropped.
// Holds: Results match Zig 0.14.1 std.time on Linux: BOOTTIME for Instant and Timer, REALTIME for timestamps, zero if unreadable.

const std = @import("std");
const sys = @import("sys.zig");
const linux = std.os.linux;
const posix = std.posix;

const ns_per_s = std.time.ns_per_s;
const ns_per_ms = std.time.ns_per_ms;
const ns_per_us = std.time.ns_per_us;
const ms_per_s = std.time.ms_per_s;

pub fn timestamp() i64 {
    return @divFloor(milliTimestamp(), ms_per_s);
}

pub fn milliTimestamp() i64 {
    return @as(i64, @intCast(@divFloor(nanoTimestamp(), ns_per_ms)));
}

pub fn microTimestamp() i64 {
    return @as(i64, @intCast(@divFloor(nanoTimestamp(), ns_per_us)));
}

pub fn nanoTimestamp() i128 {
    const ts = sys.clock_gettime(.REALTIME) catch |err| switch (err) {
        error.UnsupportedClock, error.Unexpected => return 0,
    };
    return (@as(i128, ts.sec) * ns_per_s) + ts.nsec;
}

pub const Instant = struct {
    timestamp: posix.timespec,

    pub fn now() error{Unsupported}!Instant {
        const ts = sys.clock_gettime(.BOOTTIME) catch return error.Unsupported;
        return .{ .timestamp = ts };
    }

    pub fn order(self: Instant, other: Instant) std.math.Order {
        var ord = std.math.order(self.timestamp.sec, other.timestamp.sec);
        if (ord == .eq) {
            ord = std.math.order(self.timestamp.nsec, other.timestamp.nsec);
        }
        return ord;
    }

    // Holds: The caller passes an earlier or equal instant; a later one overflows, as it did in std.time.
    pub fn since(self: Instant, earlier: Instant) u64 {
        const seconds = @as(u64, @intCast(self.timestamp.sec - earlier.timestamp.sec));
        const elapsed = (seconds * ns_per_s) + @as(u32, @intCast(self.timestamp.nsec));
        return elapsed - @as(u32, @intCast(earlier.timestamp.nsec));
    }
};

pub const Timer = struct {
    started: Instant,
    previous: Instant,

    pub const Error = error{TimerUnsupported};

    pub fn start() Error!Timer {
        const current = Instant.now() catch return error.TimerUnsupported;
        return Timer{ .started = current, .previous = current };
    }

    pub fn read(self: *Timer) u64 {
        const current = self.sample();
        return current.since(self.started);
    }

    pub fn reset(self: *Timer) void {
        const current = self.sample();
        self.started = current;
    }

    pub fn lap(self: *Timer) u64 {
        const current = self.sample();
        defer self.started = current;
        return current.since(self.started);
    }

    // Holds: Readings never go backwards: a sample earlier than the previous one returns the previous one.
    fn sample(self: *Timer) Instant {
        const current = Instant.now() catch unreachable;
        if (current.order(self.previous) == .gt) {
            self.previous = current;
        }
        return self.previous;
    }
};

// Does:  Sleeps for at least the given time, resuming after a signal for the remainder.
pub fn sleep(nanoseconds: u64) void {
    const s = nanoseconds / ns_per_s;
    const ns = nanoseconds % ns_per_s;
    var req: linux.timespec = .{
        .sec = std.math.cast(linux.time_t, s) orelse std.math.maxInt(linux.time_t),
        .nsec = std.math.cast(linux.time_t, ns) orelse std.math.maxInt(linux.time_t),
    };
    var rem: linux.timespec = undefined;
    while (true) {
        switch (sys.linuxErrno(linux.clock_nanosleep(.MONOTONIC, .{ .ABSTIME = false }, &req, &rem))) {
            .SUCCESS => return,
            .INTR => {
                req = rem;
                continue;
            },
            .FAULT, .INVAL, .OPNOTSUPP => unreachable,
            else => return,
        }
    }
}
