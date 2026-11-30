// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Fails when an executable contains any of the diagnostic-build markers given as arguments.
// Holds: Exits 0 only after the whole file was read and none of the markers was found in it.

const std = @import("std");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) {
        std.debug.print("usage: check_no_diag <executable> <marker>...\n", .{});
        std.process.exit(2);
    }
    const path = args[1];
    const bytes = std.Io.Dir.cwd().readFileAlloc(init.io, path, init.gpa, .unlimited) catch |err| {
        std.debug.print("cannot read {s}: {s}\n", .{ path, @errorName(err) });
        std.process.exit(1);
    };
    defer init.gpa.free(bytes);
    for (args[2..]) |marker| if (std.mem.indexOf(u8, bytes, marker) != null) {
        std.debug.print("{s} is a diagnostic build: contains '{s}'\n", .{ path, marker });
        std.process.exit(1);
    };
}
