// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes a new file through an owner-only temporary file beside it and a rename that never replaces an existing file.
// Holds: The path is never replaced and appears only with the whole content in it; a failed attempt removes its temporary file.

const std = @import("std");
const shared = @import("shared");

pub const Step = enum { create, content, rename };

// Does:  Why a write failed: its step and error, the temporary file's path, and the error of removing that file when removal failed too.
pub const Failure = struct {
    step: Step,
    err: anyerror,
    temp_path: []const u8,
    cleanup: ?anyerror = null,
};

// Does:  Writes content.writeTo's output to path, or returns why it did not; the caller says what a failure means.
pub fn writeNew(arena: std.mem.Allocator, path: []const u8, content: anytype) !?Failure {
    const io = shared.runtime.io();
    const dir = std.Io.Dir.cwd();
    var nonce: [8]u8 = undefined;
    io.random(&nonce);
    const temp_path = try std.fmt.allocPrint(arena, "{s}.{s}.partial", .{ path, &std.fmt.bytesToHex(nonce, .lower) });
    // Why: The content carries host and daemon detail, so even the temporary file is created owner-only and exclusively.
    const file = dir.createFile(io, temp_path, .{ .exclusive = true, .permissions = .fromMode(0o600) }) catch |err|
        return .{ .step = .create, .err = err, .temp_path = temp_path };
    const written = writeContent(io, file, content);
    file.close(io);
    written catch |err| return .{ .step = .content, .err = err, .temp_path = temp_path, .cleanup = removeTemp(io, dir, temp_path) };
    // Why: renameat2(2) with RENAME_NOREPLACE moves the finished file into place in one step and fails with EEXIST instead of replacing.
    dir.renamePreserve(temp_path, dir, path, io) catch |err|
        return .{ .step = .rename, .err = err, .temp_path = temp_path, .cleanup = removeTemp(io, dir, temp_path) };
    return null;
}

pub fn writeContent(io: std.Io, file: std.Io.File, content: anytype) !void {
    var buffer: [4096]u8 = undefined;
    var file_writer = file.writerStreaming(io, &buffer);
    try content.writeTo(&file_writer.interface);
    try file_writer.interface.flush();
}

fn removeTemp(io: std.Io, dir: std.Io.Dir, temp_path: []const u8) ?anyerror {
    dir.deleteFile(io, temp_path) catch |err| return err;
    return null;
}
