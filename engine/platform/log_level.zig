// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Keeps the process-wide runtime log level.
// Holds: The level starts at info, and a message is enabled only when its level is at least as severe as the level set.

const std = @import("std");

var runtime_level = std.atomic.Value(u8).init(@backingInt(std.log.Level.info));

pub fn set(level: std.log.Level) void {
    runtime_level.store(@backingInt(level), .monotonic);
}

pub fn enabled(level: std.log.Level) bool {
    return @backingInt(level) <= runtime_level.load(.monotonic);
}

pub fn current() std.log.Level {
    return @fromBackingInt(@intCast(runtime_level.load(.monotonic)));
}
