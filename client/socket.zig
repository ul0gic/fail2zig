// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Connects to the daemon's Unix socket after checking who can replace it and who listens, and trades one command for one response.
// Holds: Nothing is sent until the socket, its directory and the listener uid pass; connect to last response byte takes at most timeout_ms.

const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;
const shared = @import("shared");
const sys = shared.sys;

pub const default_socket_path: []const u8 = "/run/fail2zig/fail2zig.sock";
// Why: The largest frame is a length, a tag, a request id and a body length before a full request body (shared/protocol.zig).
const frame_max_bytes = 4 + 1 + shared.protocol.request_id_bytes + 4 + shared.protocol.max_request_body;

pub const ClientError = error{
    DaemonUnreachable,
    DaemonBusy,
    ReplyLost,
    PermissionDenied,
    Timeout,
    ProtocolError,
    SocketError,
    PathTooLong,
    OutOfMemory,
};

pub const SocketClient = struct {
    fd: posix.socket_t,
    timeout_ms: u64,
    deadline: Deadline,
    allocator: std.mem.Allocator,
    err_buf: [256]u8 = @as([256]u8, @splat(0)),
    err_len: usize = 0,

    pub fn errorMessage(self: *const SocketClient) []const u8 {
        return self.err_buf[0..self.err_len];
    }

    fn setErr(self: *SocketClient, comptime fmt: []const u8, args: anytype) void {
        const slice = std.fmt.bufPrint(&self.err_buf, fmt, args) catch {
            const trunc = "error message truncated";
            @memcpy(self.err_buf[0..trunc.len], trunc);
            self.err_len = trunc.len;
            return;
        };
        self.err_len = slice.len;
    }

    pub fn close(self: *SocketClient) void {
        sys.close(self.fd);
    }

    pub fn sendCommand(self: *SocketClient, cmd: shared.Command) ClientError!shared.Response {
        var tx_buf: [frame_max_bytes]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&tx_buf);
        shared.serializeCommand(cmd, &stream) catch {
            self.setErr("failed to serialize command (buffer too small?)", .{});
            return error.ProtocolError;
        };
        const written = stream.buffered();

        writeAll(self.fd, &self.deadline, written) catch |e| {
            // Why: The daemon answers a connection it has no slot for with the busy reply and closes it, which can fail this write first.
            if (e == error.BrokenPipe or e == error.ConnectionResetByPeer) {
                if (self.receive()) |resp| resp.deinit(self.allocator) else |failure| if (failure == error.DaemonBusy) return failure;
            }
            return self.mapSendErr(e);
        };
        // Why: Only a complete frame can run, and a busy reply means the daemon refused the connection before dispatch.
        return self.receive() catch |failure| {
            if (failure != error.DaemonBusy and (cmd == .admin_v1 or cmd == .reload_v1)) return error.ReplyLost;
            return failure;
        };
    }

    fn receive(self: *SocketClient) ClientError!shared.Response {
        var rx_buf: [4096]u8 = undefined;
        var sock_reader: SocketReader = .{ .fd = self.fd, .deadline = &self.deadline, .interface = .{ .vtable = &.{ .stream = SocketReader.stream }, .buffer = &rx_buf, .seek = 0, .end = 0 } };
        const resp = shared.deserializeResponse(&sock_reader.interface, self.allocator) catch |e| {
            if (e == error.ReadFailed) if (sock_reader.err) |cause| switch (cause) {
                error.WouldBlock => return self.mapDeserializeErr(error.WouldBlock),
                error.ConnectionResetByPeer => return self.mapDeserializeErr(error.EndOfStream),
                else => {},
            };
            return self.mapDeserializeErr(e);
        };
        if (resp == .err and resp.err.code == shared.protocol.busy_code) {
            resp.deinit(self.allocator);
            self.setErr("Daemon busy: all control connections in use; retry.", .{});
            return error.DaemonBusy;
        }
        return resp;
    }

    fn mapSendErr(self: *SocketClient, e: anyerror) ClientError {
        if (e == error.WouldBlock) {
            self.setErr(
                "Daemon did not respond within {d}ms. Check daemon health.",
                .{self.timeout_ms},
            );
            return error.Timeout;
        }
        if (e == error.AccessDenied) {
            self.setErr(
                "Permission denied. fail2zig requires group 'fail2zig' membership.",
                .{},
            );
            return error.PermissionDenied;
        }
        if (e == error.BrokenPipe or e == error.ConnectionResetByPeer) {
            self.setErr("Daemon closed the connection before the command completed.", .{});
            return error.SocketError;
        }
        self.setErr("Socket write failed: {s}", .{@errorName(e)});
        return error.SocketError;
    }

    fn mapDeserializeErr(self: *SocketClient, e: anyerror) ClientError {
        if (e == error.WouldBlock) {
            self.setErr(
                "Daemon did not respond within {d}ms. Check daemon health.",
                .{self.timeout_ms},
            );
            return error.Timeout;
        }
        if (e == error.EndOfStream) {
            self.setErr("Daemon closed the connection without sending a response.", .{});
            return error.ProtocolError;
        }
        if (e == error.OutOfMemory) return error.OutOfMemory;
        self.setErr("Malformed response from daemon ({s}).", .{@errorName(e)});
        return error.ProtocolError;
    }
};

pub fn connect(
    allocator: std.mem.Allocator,
    path: []const u8,
    timeout_ms: u64,
    diag: *DiagBuf,
) ClientError!SocketClient {
    var deadline: Deadline = .{
        .timer = shared.clock.Timer.start() catch |e| {
            diag.set("cannot read the boot-time clock: {s}", .{@errorName(e)});
            return error.SocketError;
        },
        .budget_ns = timeout_ms *| std.time.ns_per_ms,
    };
    if (path.len == 0) {
        diag.set("socket path is empty", .{});
        return error.PathTooLong;
    }
    var addr: posix.sockaddr.un = undefined;
    if (path.len >= addr.path.len) {
        diag.set(
            "socket path too long ({d} bytes; max {d})",
            .{ path.len, addr.path.len - 1 },
        );
        return error.PathTooLong;
    }
    addr.family = posix.AF.UNIX;
    @memset(&addr.path, 0);
    @memcpy(addr.path[0..path.len], path);

    const owner_uid = try verifyListenerPath(path, diag);

    const fd = sys.socket(
        posix.AF.UNIX,
        posix.SOCK.STREAM | posix.SOCK.CLOEXEC,
        0,
    ) catch |e| {
        diag.set("failed to create socket: {s}", .{@errorName(e)});
        return error.SocketError;
    };
    errdefer sys.close(fd);

    // Why: A Unix stream connect waits on a full listen backlog for up to SO_SNDTIMEO (net/unix/af_unix.c), so it is set first.
    deadline.arm(fd, posix.SO.SNDTIMEO) catch |e| switch (e) {
        error.WouldBlock => {
            diag.set("Daemon did not respond within {d}ms. Check daemon health.", .{timeout_ms});
            return error.Timeout;
        },
        else => {
            diag.set("failed to set send timeout: {s}", .{@errorName(e)});
            return error.SocketError;
        },
    };

    const addr_len: posix.socklen_t = @intCast(@sizeOf(posix.sockaddr.un));
    sys.connect(fd, @ptrCast(&addr), addr_len) catch |e| {
        switch (e) {
            error.FileNotFound, error.ConnectionRefused => {
                diag.set(
                    "Cannot connect to fail2zig daemon at {s}. Is the service running?",
                    .{path},
                );
                return error.DaemonUnreachable;
            },
            error.PermissionDenied => {
                diag.set(
                    "Permission denied. fail2zig requires group 'fail2zig' membership.",
                    .{},
                );
                return error.PermissionDenied;
            },
            error.WouldBlock, error.ConnectionTimedOut => {
                diag.set(
                    "Daemon did not respond within {d}ms. Check daemon health.",
                    .{timeout_ms},
                );
                return error.Timeout;
            },
            else => {
                diag.set("connect failed: {s}", .{@errorName(e)});
                return error.SocketError;
            },
        }
    };

    try verifyListener(fd, path, owner_uid, diag);

    var client = SocketClient{
        .fd = fd,
        .timeout_ms = timeout_ms,
        .deadline = deadline,
        .allocator = allocator,
    };
    @memcpy(client.err_buf[0..diag.len], diag.buf[0..diag.len]);
    client.err_len = diag.len;
    return client;
}

// Does:  Refuses a path that is not a socket or whose directory lets another user replace it; returns the socket's owner uid.
fn verifyListenerPath(path: []const u8, diag: *DiagBuf) ClientError!u32 {
    const sock = sys.fstatat(posix.AT.FDCWD, path, posix.AT.SYMLINK_NOFOLLOW) catch |e| return statRefusal(path, "its status", e, diag);
    if (posix.S.ISLNK(sock.mode)) {
        diag.set("refusing socket {s}: it is a symbolic link", .{path});
        return error.SocketError;
    }
    if (!posix.S.ISSOCK(sock.mode)) {
        diag.set("refusing socket {s}: it is not a socket", .{path});
        return error.SocketError;
    }

    const parent_path = std.fs.path.dirname(path) orelse ".";
    const parent = sys.fstatat(posix.AT.FDCWD, parent_path, posix.AT.SYMLINK_NOFOLLOW) catch |e| return statRefusal(path, "its directory's status", e, diag);
    if (!posix.S.ISDIR(parent.mode)) {
        diag.set("refusing socket {s}: its directory is not a directory", .{path});
        return error.SocketError;
    }
    if (parent.uid != 0 and parent.uid != sock.uid) {
        diag.set("refusing socket {s}: its directory is owned by uid {d}, not root or the socket's owner", .{ path, parent.uid });
        return error.SocketError;
    }
    // Why: Write permission on a directory lets a user unlink and recreate its entries (unlink(2), bind(2)), so a socket can be swapped.
    if ((parent.mode & (posix.S.IWGRP | posix.S.IWOTH)) != 0) {
        diag.set("refusing socket {s}: its directory is writable by other users", .{path});
        return error.SocketError;
    }
    return sock.uid;
}

fn statRefusal(path: []const u8, what: []const u8, e: sys.FStatAtError, diag: *DiagBuf) ClientError {
    switch (e) {
        error.FileNotFound => {
            diag.set("Cannot connect to fail2zig daemon at {s}. Is the service running?", .{path});
            return error.DaemonUnreachable;
        },
        error.AccessDenied => {
            diag.set("Permission denied. fail2zig requires group 'fail2zig' membership.", .{});
            return error.PermissionDenied;
        },
        error.NameTooLong => {
            diag.set("socket path too long ({d} bytes)", .{path.len});
            return error.PathTooLong;
        },
        error.SymLinkLoop, error.InvalidUtf8, error.SystemResources, error.Unexpected => {
            diag.set("refusing socket {s}: cannot read {s} ({s})", .{ path, what, @errorName(e) });
            return error.SocketError;
        },
    }
}

// Why: Field order and widths match struct ucred, which SO_PEERCRED fills (unix(7)).
const PeerCred = extern struct {
    pid: i32,
    uid: u32,
    gid: u32,
};

// Does:  Refuses a connected listener whose credentials are not those of the socket's owner or root.
// Holds: Runs before any request byte is sent on fd.
fn verifyListener(fd: posix.socket_t, path: []const u8, owner_uid: u32, diag: *DiagBuf) ClientError!void {
    var cred: PeerCred = undefined;
    var len: posix.socklen_t = @sizeOf(PeerCred);
    // Why: SO_PEERCRED reports the credentials the listener held when it called listen(2), which a later path swap cannot change (unix(7)).
    const rc = linux.getsockopt(fd, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &len);
    switch (sys.linuxErrno(rc)) {
        .SUCCESS => {},
        else => |code| {
            diag.set("refusing socket {s}: cannot read its listener's credentials (errno {d})", .{ path, @backingInt(code) });
            return error.SocketError;
        },
    }
    if (cred.uid != owner_uid and cred.uid != 0) {
        diag.set("refusing socket {s}: its listener runs as uid {d}, not the socket's owner (uid {d}) or root", .{ path, cred.uid, owner_uid });
        return error.SocketError;
    }
}

pub const DiagBuf = struct {
    buf: [256]u8 = @as([256]u8, @splat(0)),
    len: usize = 0,

    pub fn message(self: *const DiagBuf) []const u8 {
        return self.buf[0..self.len];
    }

    pub fn set(self: *DiagBuf, comptime fmt: []const u8, args: anytype) void {
        const slice = std.fmt.bufPrint(&self.buf, fmt, args) catch {
            const trunc = "error message truncated";
            @memcpy(self.buf[0..trunc.len], trunc);
            self.len = trunc.len;
            return;
        };
        self.len = slice.len;
    }
};

// Does:  Holds one elapsed budget for a connection, from the start of connect to the last byte of the response.
const Deadline = struct {
    timer: shared.clock.Timer,
    budget_ns: u64,

    // Does:  Sets the socket's send or receive timeout to the budget left, or fails with WouldBlock once none is left.
    fn arm(self: *Deadline, fd: posix.socket_t, optname: u32) (error{WouldBlock} || posix.SetSockOptError)!void {
        // Why: A zero SO_SNDTIMEO or SO_RCVTIMEO never times out (socket(7)), so --timeout 0 keeps waiting without a budget.
        if (self.budget_ns == 0) return;
        const left = self.budget_ns -| self.timer.read();
        if (left == 0) return error.WouldBlock;
        try setTimeout(fd, optname, nsToTimeval(left));
    }
};

fn nsToTimeval(ns: u64) posix.timeval {
    // Why: A remainder under one microsecond rounds up, because a zero timeval would never time out (socket(7)).
    const us = ns / std.time.ns_per_us + @intFromBool(ns % std.time.ns_per_us != 0);
    const secs: @FieldType(posix.timeval, "sec") = @intCast(us / std.time.us_per_s);
    const usecs: @FieldType(posix.timeval, "usec") = @intCast(us % std.time.us_per_s);
    return .{ .sec = secs, .usec = usecs };
}

fn setTimeout(fd: posix.socket_t, optname: u32, tv: posix.timeval) !void {
    try posix.setsockopt(fd, posix.SOL.SOCKET, optname, std.mem.asBytes(&tv));
}

const SocketReadError = error{
    WouldBlock,
    Timeout,
    ConnectionResetByPeer,
    SystemResources,
    Unexpected,
    AccessDenied,
};

const SocketReader = struct {
    fd: posix.socket_t,
    deadline: *Deadline,
    err: ?(SocketReadError || posix.SetSockOptError) = null,
    interface: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *SocketReader = @alignCast(@fieldParentPtr("interface", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        self.deadline.arm(self.fd, posix.SO.RCVTIMEO) catch |e| {
            self.err = e;
            return error.ReadFailed;
        };
        const n = socketRead(self.fd, dest) catch |e| {
            self.err = e;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }
};

fn socketRead(fd: posix.socket_t, buf: []u8) SocketReadError!usize {
    return sys.recv(fd, buf, 0) catch |e| switch (e) {
        error.WouldBlock => error.WouldBlock,
        error.ConnectionResetByPeer => error.ConnectionResetByPeer,
        error.ConnectionRefused => error.ConnectionResetByPeer,
        error.SystemResources => error.SystemResources,
        error.SocketNotConnected => error.ConnectionResetByPeer,
        else => error.Unexpected,
    };
}

fn writeAll(fd: posix.socket_t, deadline: *Deadline, data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        try deadline.arm(fd, posix.SO.SNDTIMEO);
        const n = try sys.send(fd, data[offset..], 0);
        if (n == 0) return error.BrokenPipe;
        offset += n;
    }
}
