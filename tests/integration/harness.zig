// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Starts the built fail2zig daemon on a generated config and queries it over its control socket for the integration tests.
// Holds: Each harness owns a private temporary directory for config, state, socket and log, and deinit kills the daemon and removes it.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const io = std.testing.io;

const shared = @import("shared");
const sys = shared.sys;

const protocol = shared.protocol;

pub const default_daemon_path = "zig-out/bin/fail2zig";

pub fn privateStateTmpDir() !std.testing.TmpDir {
    var tmp = std.testing.tmpDir(.{ .iterate = true });
    errdefer tmp.cleanup();
    try tmp.dir.setPermissions(io, .fromMode(0o700));
    return tmp;
}

pub const HarnessError = error{
    DaemonBinaryMissing,
    ClientBinaryMissing,
    DaemonFailedToStart,
    DaemonUnavailable,
    SocketNeverAppeared,
    TimedOut,
    UnexpectedResponse,
    ConfigWriteFailed,
    OutOfMemory,
    NotRoot,
};

pub const JailSpec = struct {
    name: []const u8 = "sshd",
    filter: []const u8 = "sshd",
    maxretry: u32 = 3,
    findtime: u64 = 600,
    bantime: u64 = 60,
};

pub const Options = struct {
    daemon_path: []const u8 = default_daemon_path,
    jail: JailSpec = .{},
    startup_timeout_ms: u64 = 15_000,
    metrics_port: u16 = 0,
    spawn_daemon: bool = true,
    require_root: bool = false,
};

pub const Harness = struct {
    allocator: std.mem.Allocator,
    options: Options,

    tmp: std.testing.TmpDir,
    tmp_abs: []const u8,
    log_path: []const u8,
    config_path: []const u8,
    state_path: []const u8,
    socket_path: []const u8,
    pid_path: []const u8,

    child: ?std.process.Child = null,
    metrics_port: u16,

    pub fn init(allocator: std.mem.Allocator, initial_options: Options) !Harness {
        var options = initial_options;
        if (std.mem.eql(u8, options.daemon_path, default_daemon_path)) {
            if (sys.getenv("F2Z_TEST_DAEMON")) |candidate| {
                if (!std.fs.path.isAbsolute(candidate)) return error.DaemonBinaryMissing;
                try std.Io.Dir.cwd().access(io, candidate, .{});
                options.daemon_path = candidate;
            }
        }
        if (builtin.os.tag != .linux) return error.SkipZigTest;

        var tmp = try privateStateTmpDir();
        errdefer tmp.cleanup();

        var abs_buf: [std.fs.max_path_bytes]u8 = undefined;
        const abs_slice = abs_buf[0..try tmp.dir.realPath(io, &abs_buf)];
        const tmp_abs = try allocator.dupe(u8, abs_slice);
        errdefer allocator.free(tmp_abs);

        const log_path = try std.fmt.allocPrint(allocator, "{s}/auth.log", .{tmp_abs});
        errdefer allocator.free(log_path);
        const config_path = try std.fmt.allocPrint(allocator, "{s}/config.toml", .{tmp_abs});
        errdefer allocator.free(config_path);
        const state_path = try std.fmt.allocPrint(allocator, "{s}/state.bin", .{tmp_abs});
        errdefer allocator.free(state_path);
        const socket_path = try std.fmt.allocPrint(allocator, "{s}/sock/fail2zig.sock", .{tmp_abs});
        errdefer allocator.free(socket_path);
        const pid_path = try std.fmt.allocPrint(allocator, "{s}/fail2zig.pid", .{tmp_abs});
        errdefer allocator.free(pid_path);

        {
            var f = try std.Io.Dir.cwd().createFile(io, log_path, .{ .truncate = true });
            f.close(io);
        }

        var port = options.metrics_port;
        // Why: The metrics port is hashed from the private directory path, so separate harnesses get different ports without coordination.
        if (port == 0) {
            const h = std.hash.Wyhash.hash(0, tmp_abs);
            port = @as(u16, @intCast(49152 + (h % 16384)));
        }

        const h: Harness = .{
            .allocator = allocator,
            .options = options,
            .tmp = tmp,
            .tmp_abs = tmp_abs,
            .log_path = log_path,
            .config_path = config_path,
            .state_path = state_path,
            .socket_path = socket_path,
            .pid_path = pid_path,
            .child = null,
            .metrics_port = port,
        };

        return h;
    }

    pub fn deinit(self: *Harness) void {
        if (self.child) |*c| {
            c.kill(io);
            self.child = null;
        }

        self.allocator.free(self.log_path);
        self.allocator.free(self.config_path);
        self.allocator.free(self.state_path);
        self.allocator.free(self.socket_path);
        self.allocator.free(self.pid_path);
        self.allocator.free(self.tmp_abs);
        self.tmp.cleanup();
        self.* = undefined;
    }

    pub fn writeConfig(self: *Harness) HarnessError!void {
        var f = std.Io.Dir.cwd().createFile(io, self.config_path, .{ .truncate = true, .permissions = .fromMode(0o640) }) catch {
            return error.ConfigWriteFailed;
        };
        defer f.close(io);
        // Why: open(2) applies the umask to the create mode, so chmod sets 0640 exactly.
        f.setPermissions(io, .fromMode(0o640)) catch return error.ConfigWriteFailed;
        var fw = f.writerStreaming(io, &.{});
        const w = &fw.interface;

        w.print(
            \\[global]
            \\log_level = "info"
            \\pid_file = "{s}"
            \\socket_path = "{s}"
            \\state_file = "{s}"
            \\memory_ceiling_mb = 64
            \\metrics_bind = "127.0.0.1"
            \\metrics_port = {d}
            \\
            \\[defaults]
            \\bantime = {d}
            \\findtime = {d}
            \\maxretry = {d}
            \\
            \\[jails.{s}]
            \\enabled = true
            \\filter = "{s}"
            \\logpath = ["{s}"]
            \\maxretry = {d}
            \\findtime = {d}
            \\bantime = {d}
            \\
        ,
            .{
                self.pid_path,
                self.socket_path,
                self.state_path,
                self.metrics_port,
                self.options.jail.bantime,
                self.options.jail.findtime,
                self.options.jail.maxretry,
                self.options.jail.name,
                self.options.jail.filter,
                self.log_path,
                self.options.jail.maxretry,
                self.options.jail.findtime,
                self.options.jail.bantime,
            },
        ) catch return error.ConfigWriteFailed;
    }

    pub fn startDaemon(self: *Harness) HarnessError!void {
        std.Io.Dir.cwd().access(io, self.options.daemon_path, .{}) catch {
            return error.DaemonBinaryMissing;
        };

        var argv = [_][]const u8{
            self.options.daemon_path,
            "--foreground",
            "--config",
            self.config_path,
        };

        const child = std.process.spawn(io, .{
            .argv = &argv,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .inherit,
        }) catch {
            return error.DaemonFailedToStart;
        };
        self.child = child;

        self.waitForSocket(self.options.startup_timeout_ms) catch |err| switch (err) {
            error.SocketNeverAppeared => {
                if (self.child) |*c| {
                    c.kill(io);
                    self.child = null;
                }
                return error.DaemonUnavailable;
            },
            else => return err,
        };
    }

    pub fn stopDaemon(self: *Harness) !std.process.Child.Term {
        const c = if (self.child) |*cc| cc else return .{ .exited = 0 };
        posix.kill(c.id.?, posix.SIG.TERM) catch {};
        const term = try c.wait(io);
        self.child = null;
        return term;
    }

    pub fn writeLine(self: *Harness, line: []const u8) !void {
        var f = try std.Io.Dir.cwd().openFile(io, self.log_path, .{ .mode = .write_only });
        defer f.close(io);
        var fw = f.writer(io, &.{});
        try fw.seekTo(try f.length(io));
        try fw.interface.writeAll(line);
        if (line.len == 0 or line[line.len - 1] != '\n') {
            try fw.interface.writeAll("\n");
        }
    }

    pub fn waitForBan(self: *Harness, ip: shared.IpAddress, timeout_ms: u64) HarnessError!void {
        var waited: u64 = 0;
        const step_ms: u64 = 25;
        while (waited < timeout_ms) : (waited += step_ms) {
            const active = self.queryActiveBans() catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    shared.clock.sleep(step_ms * std.time.ns_per_ms);
                    continue;
                },
            };
            if (active > 0) {
                const found = self.queryListContains(ip) catch false;
                if (found) return;
            }
            shared.clock.sleep(step_ms * std.time.ns_per_ms);
        }
        return error.TimedOut;
    }

    pub fn waitForSocket(self: *Harness, timeout_ms: u64) HarnessError!void {
        var waited: u64 = 0;
        const step_ms: u64 = 10;
        while (waited < timeout_ms) : (waited += step_ms) {
            if (std.Io.Dir.cwd().access(io, self.socket_path, .{})) |_| {
                if (dialOnce(self.socket_path)) |fd| {
                    sys.close(fd);
                    return;
                } else |_| {}
            } else |_| {}
            shared.clock.sleep(step_ms * std.time.ns_per_ms);
        }
        return error.SocketNeverAppeared;
    }

    pub fn sendCommand(self: *Harness, cmd: shared.Command) HarnessError![]const u8 {
        const sock = dialOnce(self.socket_path) catch |err| switch (err) {
            error.FileNotFound => return error.SocketNeverAppeared,
            else => return error.UnexpectedResponse,
        };
        defer sys.close(sock);

        var wire: [4096]u8 = undefined;
        var ws = std.Io.Writer.fixed(&wire);
        protocol.serializeCommand(cmd, &ws) catch return error.UnexpectedResponse;
        const framed = ws.buffered();
        var written: usize = 0;
        while (written < framed.len) {
            const n = sys.write(sock, framed[written..]) catch return error.UnexpectedResponse;
            if (n == 0) return error.UnexpectedResponse;
            written += n;
        }

        var rbuf: [1 << 16]u8 = undefined;
        var total: usize = 0;
        var attempts: u32 = 0;
        while (attempts < 200) : (attempts += 1) {
            const n = posix.read(sock, rbuf[total..]) catch |err| switch (err) {
                error.WouldBlock => {
                    shared.clock.sleep(5 * std.time.ns_per_ms);
                    continue;
                },
                else => return error.UnexpectedResponse,
            };
            if (n == 0) break;
            total += n;
            if (total >= 4) {
                const payload_size = std.mem.readInt(u32, rbuf[0..4], .little);
                if (total >= 4 + payload_size) break;
            }
        }
        if (total < 5) return error.UnexpectedResponse;

        var rs = std.Io.Reader.fixed(rbuf[0..total]);
        const resp = protocol.deserializeResponse(&rs, self.allocator) catch {
            return error.UnexpectedResponse;
        };
        return switch (resp) {
            .ok => |o| o.payload,
            .err => |e| {
                self.allocator.free(e.message);
                return error.UnexpectedResponse;
            },
        };
    }

    pub fn queryStatus(self: *Harness) HarnessError![]const u8 {
        return self.sendCommand(.{ .status = {} });
    }

    pub fn queryList(self: *Harness) HarnessError![]const u8 {
        return self.sendCommand(.{ .list = .{ .jail = null } });
    }

    fn queryActiveBans(self: *Harness) HarnessError!u32 {
        const payload = try self.queryStatus();
        defer self.allocator.free(payload);
        return parseJsonUintField(payload, "active_bans") orelse 0;
    }

    pub fn queryListContains(self: *Harness, ip: shared.IpAddress) HarnessError!bool {
        const payload = try self.queryList();
        defer self.allocator.free(payload);
        var ipbuf: [64]u8 = undefined;
        const ip_str = std.fmt.bufPrint(&ipbuf, "{f}", .{ip}) catch return error.UnexpectedResponse;
        return std.mem.indexOf(u8, payload, ip_str) != null;
    }
};

fn dialOnce(path: []const u8) !posix.fd_t {
    const fd = try sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0);
    errdefer sys.close(fd);
    var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = undefined };
    if (path.len >= addr.path.len) return error.NameTooLong;
    @memcpy(addr.path[0..path.len], path);
    addr.path[path.len] = 0;
    const addr_len: posix.socklen_t = @intCast(@sizeOf(@TypeOf(addr.family)) + path.len + 1);
    try sys.connect(fd, @ptrCast(&addr), addr_len);
    return fd;
}

pub fn parseJsonUintField(json: []const u8, field: []const u8) ?u32 {
    var key_buf: [64]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "\"{s}\":", .{field}) catch return null;
    const start_idx = std.mem.indexOf(u8, json, key) orelse return null;
    var i: usize = start_idx + key.len;
    var result: u32 = 0;
    var seen_digit = false;
    while (i < json.len) : (i += 1) {
        const c = json[i];
        if (c >= '0' and c <= '9') {
            seen_digit = true;
            result = result * 10 + @as(u32, c - '0');
        } else break;
    }
    return if (seen_digit) result else null;
}
