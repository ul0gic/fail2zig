// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Holds the one std.Io instance the process hands to the standard library's file, process, lock and time calls.
// Holds: The first set wins and later sets are ignored, so the instance never changes once any code has read it.

const std = @import("std");

var chosen: ?std.Io = null;

// Does:  Records the process's Io; main calls it first with the instance the start code built, a test binary once with std.testing.io.
pub fn set(value: std.Io) void {
    if (chosen == null) chosen = value;
}

// Why: Code that runs before or without a set, such as a build tool, still needs blocking file calls; this instance does only those.
pub fn io() std.Io {
    return chosen orelse std.Io.Threaded.global_single_threaded.io();
}
