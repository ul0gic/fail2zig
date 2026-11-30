// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs one external tool from an argv vector, with optional stdin, a timeout and caps on stdout and stderr.
// Holds: A child not yet reaped is killed and reaped on every return, and output past a cap fails the run instead of being cut short.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const backend = @import("backend.zig");

pub const Result = struct {
    code: u8,
    stdout: []u8,
    stderr: []u8,

    pub fn deinit(self: Result, allocator: std.mem.Allocator) void {
        allocator.free(self.stdout);
        allocator.free(self.stderr);
    }
};

pub fn run(allocator: std.mem.Allocator, argv: []const []const u8, timeout_ms: u64) backend.BackendError!Result {
    return runBounded(allocator, argv, timeout_ms, 1024 * 1024, 4096) catch |err| switch (err) {
        error.Timeout, error.OutputLimit, error.SpawnFailed => error.SystemError,
        else => |e| e,
    };
}

pub const BoundedError = backend.BackendError || error{ Timeout, OutputLimit, SpawnFailed };

pub const max_stdout_bytes: usize = 8 * 1024 * 1024;

pub fn runBounded(allocator: std.mem.Allocator, argv: []const []const u8, timeout_ms: u64, max_stdout: usize, max_stderr: usize) BoundedError!Result {
    return runChild(allocator, argv, null, timeout_ms, max_stdout, max_stderr);
}

pub fn runBoundedInput(allocator: std.mem.Allocator, argv: []const []const u8, input: []const u8, timeout_ms: u64, max_stdout: usize, max_stderr: usize) BoundedError!Result {
    return runChild(allocator, argv, input, timeout_ms, max_stdout, max_stderr);
}

fn runChild(allocator: std.mem.Allocator, argv: []const []const u8, input: ?[]const u8, timeout_ms: u64, max_stdout: usize, max_stderr: usize) BoundedError!Result {
    if (max_stdout > max_stdout_bytes or max_stderr > 4096) return error.OutputLimit;
    // Why: A failed exec inside std.process.spawn leaves the child unreaped and its pipes open, so the common causes are refused first.
    if (std.fs.path.isAbsolute(argv[0])) sys.access(argv[0], std.posix.X_OK) catch |err| return switch (err) {
        error.PermissionDenied => error.PermissionDenied,
        error.FileNotFound, error.FileBusy, error.SymLinkLoop, error.NameTooLong => error.SpawnFailed,
        else => error.SystemError,
    };
    const io = shared.runtime.io();
    var child = std.process.spawn(io, .{
        .argv = argv,
        .stdin = if (input == null) .close else .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    }) catch |err| return switch (err) {
        error.AccessDenied, error.PermissionDenied => error.PermissionDenied,
        error.OutOfMemory => error.OutOfMemory,
        error.FileNotFound, error.InvalidExe, error.IsDir, error.NotDir, error.FileBusy, error.SymLinkLoop, error.NameTooLong => error.SpawnFailed,
        else => error.SystemError,
    };
    const pid = child.id.?;
    var reaped = false;
    defer {
        if (!reaped) {
            std.posix.kill(pid, std.posix.SIG.KILL) catch {};
            _ = sys.waitpid(pid, 0);
        }
        if (child.stdin) |f| f.close(io);
        if (child.stdout) |f| f.close(io);
        if (child.stderr) |f| f.close(io);
    }
    const files = [_]std.Io.File{ child.stdout.?, child.stderr.? };
    var buffers = [_]std.array_list.Managed(u8){ std.array_list.Managed(u8).init(allocator), std.array_list.Managed(u8).init(allocator) };
    defer for (&buffers) |*b| b.deinit();
    for (files) |file| {
        const flags = sys.fcntl(file.handle, std.posix.F.GETFL, 0) catch return error.SystemError;
        _ = sys.fcntl(file.handle, std.posix.F.SETFL, flags | @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }))) catch return error.SystemError;
    }
    var pending: []const u8 = input orelse &.{};
    if (child.stdin) |stdin| {
        const flags = sys.fcntl(stdin.handle, std.posix.F.GETFL, 0) catch return error.SystemError;
        _ = sys.fcntl(stdin.handle, std.posix.F.SETFL, flags | @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }))) catch return error.SystemError;
    }
    var timer = shared.clock.Timer.start() catch return error.SystemError;
    var status: ?u32 = null;
    var eof = [_]bool{ false, false };
    while (true) {
        if (child.stdin) |stdin| {
            const written = sys.write(stdin.handle, pending) catch |err| switch (err) {
                error.WouldBlock => 0,
                // Why: A child that exits without reading its input closes the pipe; its exit status decides the run.
                error.BrokenPipe => pending.len,
                else => return error.SystemError,
            };
            pending = pending[written..];
            if (pending.len == 0) {
                stdin.close(io);
                child.stdin = null;
            }
        }
        for (files, 0..) |file, i| {
            if (eof[i]) continue;
            var chunk: [4096]u8 = undefined;
            const n = std.posix.read(file.handle, &chunk) catch |err| switch (err) {
                error.WouldBlock => continue,
                else => return error.SystemError,
            };
            if (n == 0) eof[i] = true;
            const limit: usize = if (i == 0) max_stdout else max_stderr;
            if (n > limit - buffers[i].items.len) return error.OutputLimit;
            const needed = buffers[i].items.len + n;
            if (needed > buffers[i].capacity) {
                const capacity = @min(limit, buffers[i].capacity + buffers[i].capacity / 2 + 4096);
                buffers[i].ensureTotalCapacityPrecise(@max(needed, capacity)) catch return error.OutOfMemory;
            }
            buffers[i].appendSliceAssumeCapacity(chunk[0..n]);
        }
        if (!reaped) {
            const result = sys.waitpid(pid, std.posix.W.NOHANG);
            if (result.pid != 0) {
                status = result.status;
                reaped = true;
            }
        }
        if (reaped and eof[0] and eof[1]) break;
        if (timer.read() / std.time.ns_per_ms >= timeout_ms) return error.Timeout;
        var pollers = [_]std.posix.pollfd{
            .{ .fd = if (eof[0]) -1 else files[0].handle, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = if (eof[1]) -1 else files[1].handle, .events = std.posix.POLL.IN, .revents = 0 },
            .{ .fd = if (child.stdin) |stdin| stdin.handle else -1, .events = std.posix.POLL.OUT, .revents = 0 },
        };
        _ = std.posix.poll(&pollers, 10) catch return error.SystemError;
    }
    const code = if (std.posix.W.IFEXITED(status.?)) std.posix.W.EXITSTATUS(status.?) else return error.SystemError;
    const stdout = buffers[0].toOwnedSlice() catch return error.OutOfMemory;
    errdefer allocator.free(stdout);
    const stderr = buffers[1].toOwnedSlice() catch return error.OutOfMemory;
    return .{ .code = code, .stdout = stdout, .stderr = stderr };
}
