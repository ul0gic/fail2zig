// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Classifies IPC peers and command tags and checks that the socket path and its parent directory can be trusted.
// Holds: Only uid 0 or the daemon's own uid is admin; no group membership and nothing a peer sends grants mutation.

const std = @import("std");
const sys = @import("shared").sys;
const posix = std.posix;
const linux = std.os.linux;

// Why: Field order and widths match struct ucred, which SO_PEERCRED fills (unix(7)).
pub const PeerCred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

pub const PeerClass = enum { admin, monitor };

pub fn classifyPeer(cred: PeerCred, daemon_uid: u32) PeerClass {
    if (cred.uid == 0 or cred.uid == daemon_uid) return .admin;
    return .monitor;
}

pub const CommandClass = enum { read_only, mutation, unknown };

pub const request_id_len: usize = 32;

// Holds: Every shared.protocol.CommandId value is listed in exactly one class; an unlisted tag is refused as unknown.
pub fn classifyTag(tag: u8) CommandClass {
    return switch (tag) {
        0, 3, 4, 6, 7 => .read_only,
        1, 2, 5, 8, 9, 10, 11 => .mutation,
        else => .unknown,
    };
}

// Does:  Returns the 32-byte request id that follows the tag in admin_v1 and reload_v1 frames; null for every other command.
pub fn extractRequestId(body: []const u8) error{FrameTooShort}!?[request_id_len]u8 {
    if (body.len == 0) return error.FrameTooShort;
    switch (body[0]) {
        8, 9 => {
            if (body.len < 1 + request_id_len) return error.FrameTooShort;
            var id: [request_id_len]u8 = undefined;
            @memcpy(&id, body[1 .. 1 + request_id_len]);
            return id;
        },
        else => return null,
    }
}

pub const PeerPolicyInput = struct {
    class: PeerClass,
    command: CommandClass,
};

pub const PolicyDecision = enum { allow, forbid_mutation, bad_command };

pub fn decide(input: PeerPolicyInput) PolicyDecision {
    return switch (input.command) {
        .unknown => .bad_command,
        .read_only => .allow,
        .mutation => if (input.class == .admin) .allow else .forbid_mutation,
    };
}

pub const SocketPathError = error{
    PathTooLong,
    ParentStatFailed,
    ParentNotDirectory,
    ParentWrongOwner,
    ParentTooPermissive,
    SocketStatFailed,
    SocketIsSymlink,
    SocketNotSocket,
    SocketWrongOwner,
    SocketWrongMode,
};

// Why: Write access to the parent lets a user unlink and replace the socket, so group write and all access by others are refused.
pub const forbidden_parent_bits: u32 = 0o027;
pub const required_socket_mode: u32 = 0o660;

// Why: sockaddr_un.sun_path holds 108 bytes including the terminating NUL (unix(7)).
const max_path: usize = 108;

// Why: Like lstat(2), never mount an automount point at the last component; statx(2) does unless AT_NO_AUTOMOUNT is passed.
const lstat_flags: u32 = linux.AT.SYMLINK_NOFOLLOW | linux.AT.NO_AUTOMOUNT;

fn lstatPath(path: []const u8) error{ PathTooLong, StatFailed }!linux.Statx {
    if (path.len >= max_path) return error.PathTooLong;
    var z: [max_path]u8 = undefined;
    @memcpy(z[0..path.len], path);
    z[path.len] = 0;
    var st: linux.Statx = undefined;
    const rc = linux.statx(linux.AT.FDCWD, @ptrCast(&z[0]), lstat_flags, .{ .TYPE = true, .MODE = true, .UID = true }, &st);
    switch (sys.linuxErrno(rc)) {
        .SUCCESS => return st,
        else => return error.StatFailed,
    }
}

pub fn verifyParentDir(path: []const u8, daemon_uid: u32) SocketPathError!void {
    const parent = std.fs.path.dirname(path) orelse ".";
    const st = lstatPath(parent) catch |err| switch (err) {
        error.PathTooLong => return error.PathTooLong,
        error.StatFailed => return error.ParentStatFailed,
    };
    if (!posix.S.ISDIR(st.mode)) return error.ParentNotDirectory;
    if (st.uid != 0 and st.uid != daemon_uid) return error.ParentWrongOwner;
    if ((st.mode & forbidden_parent_bits) != 0) return error.ParentTooPermissive;
}

pub fn verifySocketFile(path: []const u8, daemon_uid: u32) SocketPathError!void {
    const st = lstatPath(path) catch |err| switch (err) {
        error.PathTooLong => return error.PathTooLong,
        error.StatFailed => return error.SocketStatFailed,
    };
    if (posix.S.ISLNK(st.mode)) return error.SocketIsSymlink;
    if (!posix.S.ISSOCK(st.mode)) return error.SocketNotSocket;
    if (st.uid != daemon_uid) return error.SocketWrongOwner;
    if ((st.mode & 0o777) != required_socket_mode) return error.SocketWrongMode;
}

pub fn verifySocketPath(path: []const u8, daemon_uid: u32) SocketPathError!void {
    try verifyParentDir(path, daemon_uid);
    try verifySocketFile(path, daemon_uid);
}

pub const BindPathState = enum { absent, stale_socket, live_socket };

pub const BindPathError = error{
    PathTooLong,
    StatFailed,
    IsSymlink,
    NotSocket,
    ProbeFailed,
};

// Does:  Classifies what sits at the bind path by connecting to it: refused means a stale file, connected means a live server.
pub fn inspectBindPath(path: []const u8) BindPathError!BindPathState {
    if (path.len >= max_path) return error.PathTooLong;
    var z: [max_path]u8 = undefined;
    @memcpy(z[0..path.len], path);
    z[path.len] = 0;
    var st: linux.Statx = undefined;
    switch (sys.linuxErrno(linux.statx(linux.AT.FDCWD, @ptrCast(&z[0]), lstat_flags, .{ .TYPE = true, .MODE = true }, &st))) {
        .SUCCESS => {},
        .NOENT => return .absent,
        else => return error.StatFailed,
    }
    if (posix.S.ISLNK(st.mode)) return error.IsSymlink;
    if (!posix.S.ISSOCK(st.mode)) return error.NotSocket;

    const stype: u32 = posix.SOCK.STREAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK;
    const fd = sys.socket(posix.AF.UNIX, stype, 0) catch return error.ProbeFailed;
    defer sys.close(fd);
    var addr: linux.sockaddr.un = .{ .path = @as([max_path]u8, @splat(0)) };
    @memcpy(addr.path[0..path.len], path);
    const addr_len: posix.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1);
    const rc = linux.connect(fd, @ptrCast(&addr), addr_len);
    return switch (sys.linuxErrno(rc)) {
        .SUCCESS, .AGAIN, .INPROGRESS => .live_socket,
        .CONNREFUSED => .stale_socket,
        .NOENT => .absent,
        else => error.ProbeFailed,
    };
}
