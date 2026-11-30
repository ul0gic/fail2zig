// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Connects to the daemon's Unix socket and exchanges one framed command for one response.
// Holds: Timeouts are set before connect, so connect, each send and each receive wait at most timeout_ms; zero means no limit (socket(7)).

const std = @import("std");
const posix = std.posix;
const shared = @import("shared");
const sys = shared.sys;

pub const default_socket_path: []const u8 = "/run/fail2zig/fail2zig.sock";

pub const ClientError = error{
    DaemonUnreachable,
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

    pub fn deinit(self: *SocketClient) void {
        self.close();
    }

    pub fn sendCommand(self: *SocketClient, cmd: shared.Command) ClientError!shared.Response {
        var tx_buf: [4096]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&tx_buf);
        shared.serializeCommand(cmd, &stream) catch {
            self.setErr("failed to serialize command (buffer too small?)", .{});
            return error.ProtocolError;
        };
        const written = stream.buffered();

        writeAll(self.fd, written) catch |e| return self.mapSendErr(e);

        var rx_buf: [4096]u8 = undefined;
        var sock_reader: SocketReader = .{ .fd = self.fd, .interface = .{ .vtable = &.{ .stream = SocketReader.stream }, .buffer = &rx_buf, .seek = 0, .end = 0 } };
        const resp = shared.deserializeResponse(&sock_reader.interface, self.allocator) catch |e| {
            if (e == error.ReadFailed and sock_reader.err != null and sock_reader.err.? == error.WouldBlock) return self.mapDeserializeErr(error.WouldBlock);
            return self.mapDeserializeErr(e);
        };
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
    const tv = timeoutToTimeval(timeout_ms);
    setTimeout(fd, posix.SO.SNDTIMEO, tv) catch |e| {
        diag.set("failed to set send timeout: {s}", .{@errorName(e)});
        return error.SocketError;
    };
    setTimeout(fd, posix.SO.RCVTIMEO, tv) catch |e| {
        diag.set("failed to set recv timeout: {s}", .{@errorName(e)});
        return error.SocketError;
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

    var client = SocketClient{
        .fd = fd,
        .timeout_ms = timeout_ms,
        .allocator = allocator,
    };
    @memcpy(client.err_buf[0..diag.len], diag.buf[0..diag.len]);
    client.err_len = diag.len;
    return client;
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

fn timeoutToTimeval(ms: u64) posix.timeval {
    const secs: @FieldType(posix.timeval, "sec") = @intCast(ms / 1000);
    const usecs: @FieldType(posix.timeval, "usec") = @intCast((ms % 1000) * 1000);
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
    err: ?SocketReadError = null,
    interface: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *SocketReader = @alignCast(@fieldParentPtr("interface", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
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

fn writeAll(fd: posix.socket_t, data: []const u8) !void {
    var offset: usize = 0;
    while (offset < data.len) {
        const n = try sys.send(fd, data[offset..], 0);
        if (n == 0) return error.BrokenPipe;
        offset += n;
    }
}
