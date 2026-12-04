// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Checks that the socket, state file, daemon log file and watched log paths do not alias, and opens and locks the state file.
// Holds: The state file is opened NOFOLLOW and must be a regular euid-owned file with no group or other bits, locked before it is read.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const builtin = @import("builtin");
const config = @import("config.zig");

fn canonical(a: std.mem.Allocator, path: []const u8) ![]u8 {
    const io = shared.runtime.io();
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const length = std.Io.Dir.cwd().realPathFile(io, path, &buffer) catch |err| switch (err) {
        error.FileNotFound => {
            var parent_buffer: [std.fs.max_path_bytes]u8 = undefined;
            const parent_length = try std.Io.Dir.cwd().realPathFile(io, std.fs.path.dirname(path) orelse ".", &parent_buffer);
            const parent = parent_buffer[0..parent_length];
            return try std.fs.path.join(a, &.{ parent, std.fs.path.basename(path) });
        },
        else => return err,
    };
    return a.dupe(u8, buffer[0..length]);
}
fn same(a: std.mem.Allocator, left: []const u8, right: []const u8) !bool {
    const first = try canonical(a, left);
    defer a.free(first);
    const second = try canonical(a, right);
    defer a.free(second);
    if (std.mem.eql(u8, first, second)) return true;
    const one = sys.fstatat(std.posix.AT.FDCWD, first, 0) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    const two = sys.fstatat(std.posix.AT.FDCWD, second, 0) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    return one.dev == two.dev and one.ino == two.ino;
}
// Does:  Names the configured pair that resolves to one file; suffix is the SQLite sidecar ending appended to second, or empty.
pub const Collision = struct {
    first: []const u8 = "",
    second: []const u8 = "",
    suffix: []const u8 = "",
};

// Does:  Reports whether left and second plus suffix resolve to one file; a missing parent directory counts as no collision.
fn collides(a: std.mem.Allocator, left: []const u8, second: []const u8, suffix: []const u8) !bool {
    const right = try std.mem.concat(a, u8, &.{ second, suffix });
    defer a.free(right);
    return same(a, left, right) catch |err| switch (err) {
        error.FileNotFound => false,
        else => return err,
    };
}

fn refuse(a: std.mem.Allocator, first: []const u8, second: []const u8, suffix: []const u8, out: *Collision) !void {
    if (!try collides(a, first, second, suffix)) return;
    out.* = .{ .first = first, .second = second, .suffix = suffix };
    return error.NativePathAlias;
}

// Does:  Refuses a configuration whose socket, state database, daemon log file or any watched log path resolve to the same file.
pub fn checkCollisions(a: std.mem.Allocator, cfg: *const config.Config, out: *Collision) !void {
    const socket = cfg.global.socket_path;
    const state = cfg.global.state_file;
    // Why: SQLite keeps -wal, -shm and -journal files beside the database, so nothing else may alias any of them either.
    const sidecars = [_][]const u8{ "-wal", "-shm", "-journal" };
    try refuse(a, socket, state, "", out);
    for (sidecars) |suffix| try refuse(a, socket, state, suffix, out);
    const log_file: ?[]const u8 = if (std.mem.eql(u8, cfg.global.log_target, "stderr")) null else cfg.global.log_target;
    if (log_file) |log| {
        try refuse(a, log, socket, "", out);
        try refuse(a, log, state, "", out);
        for (sidecars) |suffix| try refuse(a, log, state, suffix, out);
    }
    for (cfg.jails) |jail| for (jail.logpath) |path| {
        try refuse(a, path, socket, "", out);
        try refuse(a, path, state, "", out);
        if (log_file) |log| try refuse(a, path, log, "", out);
    };
}

pub fn validate(a: std.mem.Allocator, cfg: *const config.Config) !void {
    try config.validate(cfg);
    const socket = cfg.global.socket_path;
    const stat = sys.fstatat(std.posix.AT.FDCWD, socket, std.posix.AT.SYMLINK_NOFOLLOW) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (stat) |value| if (!std.posix.S.ISSOCK(value.mode) or value.uid != std.os.linux.geteuid()) return error.UnsafeNativeSocket;
    var parent = try std.Io.Dir.cwd().openDir(shared.runtime.io(), std.fs.path.dirname(socket) orelse ".", .{ .follow_symlinks = false });
    defer parent.close(shared.runtime.io());
    const parent_stat = try sys.fstat(parent.handle);
    if (parent_stat.uid != std.os.linux.geteuid() or parent_stat.mode & 0o022 != 0) return error.UnsafeNativeSocket;
    // Why: Start never creates the state file's directory, so a missing one is refused here, before the backend and listeners.
    _ = try sys.fstatat(std.posix.AT.FDCWD, std.fs.path.dirname(cfg.global.state_file) orelse ".", 0);
    var collision: Collision = .{};
    return checkCollisions(a, cfg, &collision);
}
const StateOpen = enum { existing, absent };

fn openState(path: []const u8, mode: StateOpen) !std.posix.fd_t {
    const terminated = try std.posix.toPosixPath(path);
    const open = if (builtin.link_libc and (builtin.abi.isGnu() or builtin.abi.isAndroid())) std.posix.system.open64 else std.posix.system.open;
    while (true) {
        const flags: std.posix.O = switch (mode) {
            .existing => .{ .ACCMODE = .RDWR, .CLOEXEC = true, .NOFOLLOW = true },
            .absent => .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true },
        };
        const result = open(&terminated, flags, @as(std.posix.mode_t, 0o600));
        switch (std.posix.errno(result)) {
            .SUCCESS => return @intCast(result),
            .INTR => continue,
            .ROFS => return error.ReadOnlyFileSystem,
            .IO => return error.InputOutput,
            .DQUOT => return error.DiskQuota,
            .ACCES, .PERM => return error.AccessDenied,
            .INVAL => return error.BadPathName,
            .FBIG, .OVERFLOW => return error.FileTooBig,
            .ISDIR => return error.IsDir,
            .LOOP => return error.SymLinkLoop,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NAMETOOLONG => return error.NameTooLong,
            .NODEV, .NXIO => return error.NoDevice,
            .NOENT => return error.FileNotFound,
            .NOMEM => return error.SystemResources,
            .NOSPC => return error.NoSpaceLeft,
            .NOTDIR => return error.NotDir,
            .EXIST => return error.PathAlreadyExists,
            .BUSY => return error.DeviceBusy,
            .TXTBSY => return error.FileBusy,
            .AGAIN => return error.WouldBlock,
            else => |err| return std.posix.unexpectedErrno(err),
        }
    }
}

fn validateStateParent(path: []const u8) !void {
    if (std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidNativePath;
    var parent = try std.Io.Dir.cwd().openDir(shared.runtime.io(), std.fs.path.dirname(path) orelse ".", .{ .follow_symlinks = false });
    defer parent.close(shared.runtime.io());
    const p = try sys.fstat(parent.handle);
    if (p.uid != std.os.linux.geteuid() or p.mode & 0o022 != 0) return error.UnsafePermissions;
}

fn validateAndLockState(file: std.Io.File) !std.Io.File {
    const io = shared.runtime.io();
    errdefer file.close(io);
    const stat = try sys.fstat(file.handle);
    if (!std.posix.S.ISREG(stat.mode) or stat.uid != std.os.linux.geteuid() or stat.mode & 0o077 != 0) return error.UnsafePermissions;
    if (!try file.tryLock(io, .exclusive)) return error.NativeAuthorityAlreadyRunning;
    var header: [16]u8 = undefined;
    const length = try file.readPositionalAll(io, &header, 0);
    if (std.mem.startsWith(u8, header[0..length], "F2ZS")) return error.NativeStateMigrationRequired;
    // Why: Every SQLite database file begins with the 16-byte string "SQLite format 3\0" (sqlite.org database file format).
    if (length != 0 and !std.mem.eql(u8, header[0..length], "SQLite format 3\x00")) return error.CorruptDatabase;
    return file;
}

pub fn stateMatchesAuthority(authority: std.Io.File, path: []const u8) bool {
    const held = sys.fstat(authority.handle) catch return false;
    const named = sys.fstatat(std.posix.AT.FDCWD, path, std.posix.AT.SYMLINK_NOFOLLOW) catch return false;
    return held.dev == named.dev and held.ino == named.ino;
}

pub fn lockStateIfPresent(path: []const u8) !?std.Io.File {
    try validateStateParent(path);
    const fd = openState(path, .existing) catch |err| switch (err) {
        error.FileNotFound => return null,
        else => return err,
    };
    return try validateAndLockState(.{ .handle = fd, .flags = .{ .nonblocking = false } });
}

pub fn lockAbsentState(path: []const u8) !std.Io.File {
    try validateStateParent(path);
    return validateAndLockState(.{ .handle = openState(path, .absent) catch |err| switch (err) {
        error.PathAlreadyExists => return error.NativeStateChanged,
        else => return err,
    }, .flags = .{ .nonblocking = false } });
}
