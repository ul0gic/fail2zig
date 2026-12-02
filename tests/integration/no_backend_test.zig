// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves how the daemon behaves with no usable firewall backend: fail-closed exit, DEGRADED log-only, forced backends, no listener.
// Holds: No case changes the host firewall: each runs unprivileged, with an empty or stub PATH, or inside `unshare -Urn`.

const std = @import("std");
const harness = @import("harness.zig");
const io = std.testing.io;
const shared = @import("shared");
const sys = @import("shared").sys;
const builtin = @import("builtin");
const engine = @import("engine");
const posix = std.posix;
const linux = std.os.linux;

const testing = std.testing;

const daemon_path = "zig-out/bin/fail2zig";
const client_path = daemon_path;
const max_output_bytes: usize = 1 << 20;
const watchdog_timeout_ms: u64 = 10_000;
const startup_timeout_ms: u64 = 15_000;
const log_wait_ms: u64 = 5_000;
const settle_ms: u64 = 300;

const attacker_lines = [_][]const u8{
    "Failed password for root from 192.0.2.42 port 1 ssh2",
    "Failed password for root from 192.0.2.42 port 2 ssh2",
    "Failed password for root from 192.0.2.42 port 3 ssh2",
};

const Run = struct {
    term: std.process.Child.Term,
    stdout: []u8,
    stderr: []u8,

    fn deinit(self: *Run, a: std.mem.Allocator) void {
        a.free(self.stdout);
        a.free(self.stderr);
    }

    fn exitCode(self: *const Run) ?u8 {
        return switch (self.term) {
            .exited => |code| code,
            else => null,
        };
    }
};

fn watchdog(pid: posix.pid_t, done: *std.atomic.Value(bool)) void {
    var waited: u64 = 0;
    while (waited < watchdog_timeout_ms) : (waited += 50) {
        if (done.load(.acquire)) return;
        shared.clock.sleep(50 * std.time.ns_per_ms);
    }
    posix.kill(pid, posix.SIG.KILL) catch {};
}

fn runToExit(a: std.mem.Allocator, argv: []const []const u8, env: ?*const std.process.Environ.Map) !Run {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
        .environ_map = env,
    });

    var done = std.atomic.Value(bool).init(false);
    const guard = try std.Thread.spawn(.{}, watchdog, .{ child.id.?, &done });

    var multi_reader_buffer: std.Io.File.MultiReader.Buffer(2) = undefined;
    var multi_reader: std.Io.File.MultiReader = undefined;
    multi_reader.init(a, io, multi_reader_buffer.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer multi_reader.deinit();
    while (multi_reader.fill(64, .none)) |_| {
        if (multi_reader.reader(0).buffered().len > max_output_bytes) return error.StdoutStreamTooLong;
        if (multi_reader.reader(1).buffered().len > max_output_bytes) return error.StderrStreamTooLong;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => |e| return e,
    }
    try multi_reader.checkAnyError();
    const term = try child.wait(io);

    done.store(true, .release);
    guard.join();

    const out = try multi_reader.toOwnedSlice(0);
    errdefer a.free(out);
    return .{
        .term = term,
        .stdout = out,
        .stderr = try multi_reader.toOwnedSlice(1),
    };
}

// Does:  Finds an error return trace by its header text or by a stack frame of the form 0x<hex> in <symbol>.
fn hasErrorReturnTrace(text: []const u8) bool {
    if (std.mem.indexOf(u8, text, "error return trace") != null) return true;
    var i: usize = 0;
    while (std.mem.indexOfPos(u8, text, i, "0x")) |pos| {
        var j = pos + 2;
        while (j < text.len and std.ascii.isHex(text[j])) : (j += 1) {}
        if (j > pos + 2 and std.mem.startsWith(u8, text[j..], " in ")) return true;
        i = pos + 2;
    }
    return false;
}

fn expectContains(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, haystack, needle) == null) {
        std.debug.print("expected to find \"{s}\" in:\n{s}\n", .{ needle, haystack });
        return error.TestExpectedContains;
    }
}

fn expectNotContains(haystack: []const u8, needle: []const u8) !void {
    if (std.mem.indexOf(u8, haystack, needle) != null) {
        std.debug.print("expected NOT to find \"{s}\" in:\n{s}\n", .{ needle, haystack });
        return error.TestUnexpectedContains;
    }
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return std.ascii.findIgnoreCase(haystack, needle) != null;
}

fn lineContaining(text: []const u8, needle: []const u8) ?[]const u8 {
    const pos = std.mem.indexOf(u8, text, needle) orelse return null;
    const start = if (std.mem.lastIndexOfScalar(u8, text[0..pos], '\n')) |i| i + 1 else 0;
    const end = std.mem.indexOfScalarPos(u8, text, pos, '\n') orelse text.len;
    return text[start..end];
}

fn expectLabeledValue(text: []const u8, label: []const u8, expected: []const u8) !void {
    const line = lineContaining(text, label) orelse {
        std.debug.print("expected a {s} line in:\n{s}\n", .{ label, text });
        return error.TestExpectedContains;
    };
    const marker = std.mem.indexOf(u8, line, label).? + label.len;
    const value = std.mem.trim(u8, line[marker..], " \t|");
    if (!std.mem.eql(u8, value, expected)) {
        std.debug.print("expected {s} value \"{s}\", found \"{s}\" in:\n{s}\n", .{ label, expected, value, text });
        return error.TestExpectedContains;
    }
}

fn expectSummaryLine(text: []const u8, outcome: []const u8) !void {
    const line = lineContaining(text, "no usable backend") orelse {
        std.debug.print("expected a \"no usable backend\" line in:\n{s}\n", .{text});
        return error.TestExpectedContains;
    };
    try expectContains(line, outcome);
    const open = std.mem.indexOfScalar(u8, line, '(') orelse return error.TestCauseMissing;
    const close = std.mem.indexOfScalarPos(u8, line, open, ')') orelse return error.TestCauseMissing;
    if (close <= open + 1) {
        std.debug.print("summary line has an empty cause: {s}\n", .{line});
        return error.TestCauseMissing;
    }
}

fn jsonStringField(json: []const u8, field: []const u8) ?[]const u8 {
    var key_buf: [64]u8 = undefined;
    const key = std.fmt.bufPrint(&key_buf, "\"{s}\":\"", .{field}) catch return null;
    const start = (std.mem.indexOf(u8, json, key) orelse return null) + key.len;
    const end = std.mem.indexOfScalarPos(u8, json, start, '"') orelse return null;
    return json[start..end];
}

const StderrSink = struct {
    mutex: std.Io.Mutex = .init,
    buf: std.ArrayListUnmanaged(u8) = .empty,
    a: std.mem.Allocator,

    fn pump(self: *StderrSink, file: std.Io.File) void {
        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = file.readStreaming(io, &.{&chunk}) catch return;
            if (n == 0) return;
            self.mutex.lockUncancelable(io);
            defer self.mutex.unlock(io);
            if (self.buf.items.len + n <= max_output_bytes) {
                self.buf.appendSlice(self.a, chunk[0..n]) catch return;
            }
        }
    }

    fn contains(self: *StderrSink, needle: []const u8) bool {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return std.mem.indexOf(u8, self.buf.items, needle) != null;
    }

    fn snapshot(self: *StderrSink, a: std.mem.Allocator) ![]u8 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return a.dupe(u8, self.buf.items);
    }

    fn deinit(self: *StderrSink) void {
        self.buf.deinit(self.a);
    }
};

const LiveDaemon = struct {
    child: std.process.Child,
    sink: StderrSink,
    pump_thread: ?std.Thread = null,
    stopped: bool = false,

    fn start(a: std.mem.Allocator, config_path: []const u8, env: ?*const std.process.Environ.Map) !*LiveDaemon {
        const self = try a.create(LiveDaemon);
        errdefer a.destroy(self);
        const argv = [_][]const u8{ daemon_path, "--foreground", "--config", config_path };
        self.* = .{
            .child = try std.process.spawn(io, .{
                .argv = &argv,
                .stdin = .ignore,
                .stdout = .ignore,
                .stderr = .pipe,
                .environ_map = env,
            }),
            .sink = .{ .a = a },
        };
        errdefer {
            self.child.kill(io);
        }
        self.pump_thread = try std.Thread.spawn(.{}, StderrSink.pump, .{ &self.sink, self.child.stderr.? });
        return self;
    }

    fn isAlive(self: *LiveDaemon) bool {
        if (self.stopped) return false;
        var status: i32 = 0;
        const rc = linux.waitpid(self.child.id.?, &status, linux.W.NOHANG);
        return rc == 0;
    }

    fn waitForStderr(self: *LiveDaemon, needle: []const u8, timeout_ms: u64) bool {
        var waited: u64 = 0;
        while (waited < timeout_ms) : (waited += 25) {
            if (self.sink.contains(needle)) return true;
            if (!self.isAlive()) return self.sink.contains(needle);
            shared.clock.sleep(25 * std.time.ns_per_ms);
        }
        return self.sink.contains(needle);
    }

    fn waitForSocket(self: *LiveDaemon, socket_path: []const u8, timeout_ms: u64) !void {
        var waited: u64 = 0;
        while (waited < timeout_ms) : (waited += 10) {
            if (!self.isAlive()) {
                const diagnostic = try self.sink.snapshot(self.sink.a);
                defer self.sink.a.free(diagnostic);
                std.debug.print("daemon exited before socket publication:\n{s}\n", .{diagnostic});
                return error.DaemonExited;
            }
            if (dialOnce(socket_path)) |fd| {
                sys.close(fd);
                return;
            } else |_| {}
            shared.clock.sleep(10 * std.time.ns_per_ms);
        }
        return error.SocketNeverAppeared;
    }

    fn stop(self: *LiveDaemon) !std.process.Child.Term {
        if (self.stopped) return .{ .exited = 0 };
        self.stopped = true;
        posix.kill(self.child.id.?, posix.SIG.TERM) catch {};
        var done = std.atomic.Value(bool).init(false);
        const guard = try std.Thread.spawn(.{}, watchdog, .{ self.child.id.?, &done });
        const term = try self.child.wait(io);
        done.store(true, .release);
        guard.join();
        if (self.pump_thread) |t| t.join();
        self.pump_thread = null;
        return term;
    }

    fn destroy(self: *LiveDaemon, a: std.mem.Allocator) void {
        if (!self.stopped) {
            self.child.kill(io);
            self.stopped = true;
            if (self.pump_thread) |t| t.join();
        }
        self.sink.deinit();
        a.destroy(self);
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

const Scenario = struct {
    a: std.mem.Allocator,
    tmp: std.testing.TmpDir,
    root: []const u8,
    config_path: []const u8,
    log_path: []const u8,
    socket_path: []const u8,
    metrics_port: u16,

    fn init(a: std.mem.Allocator) !Scenario {
        if (builtin.os.tag != .linux) return error.SkipZigTest;
        // Why: These cases need an unprivileged process, so uid 0 skips them.
        if (linux.geteuid() == 0) return error.SkipZigTest;
        return initAnyUid(a);
    }

    fn initAnyUid(a: std.mem.Allocator) !Scenario {
        if (builtin.os.tag != .linux) return error.SkipZigTest;
        std.Io.Dir.cwd().access(io, daemon_path, .{}) catch return error.SkipZigTest;

        var tmp = try harness.privateStateTmpDir();
        errdefer tmp.cleanup();

        var abs_buf: [std.fs.max_path_bytes]u8 = undefined;
        const abs = abs_buf[0..try tmp.dir.realPath(io, &abs_buf)];
        const root = try a.dupe(u8, abs);
        errdefer a.free(root);
        const config_path = try std.fmt.allocPrint(a, "{s}/config.toml", .{root});
        errdefer a.free(config_path);
        const log_path = try std.fmt.allocPrint(a, "{s}/auth.log", .{root});
        errdefer a.free(log_path);
        const socket_path = try std.fmt.allocPrint(a, "{s}/sock/fail2zig.sock", .{root});
        errdefer a.free(socket_path);
        // Why: sockaddr_un.sun_path holds 108 bytes including the terminating NUL (unix(7)), so a longer socket path cannot bind.
        if (socket_path.len >= 108) return error.SkipZigTest;

        var f = try std.Io.Dir.cwd().createFile(io, log_path, .{});
        f.close(io);

        const h = std.hash.Wyhash.hash(0, root);
        const port: u16 = @intCast(49152 + (h % 16384));

        return .{
            .a = a,
            .tmp = tmp,
            .root = root,
            .config_path = config_path,
            .log_path = log_path,
            .socket_path = socket_path,
            .metrics_port = port,
        };
    }

    fn deinit(self: *Scenario) void {
        self.a.free(self.socket_path);
        self.a.free(self.log_path);
        self.a.free(self.config_path);
        self.a.free(self.root);
        self.tmp.cleanup();
        self.* = undefined;
    }

    fn writeConfig(self: *Scenario, global_extra: []const u8, enforce: bool) !void {
        const text = try std.fmt.allocPrint(self.a,
            \\[global]
            \\native_ingestion = true
            \\socket_path = "{s}"
            \\state_file = "{s}/state.bin"
            \\firewall_namespace = "/proc/{d}/ns/net"
            \\metrics_bind = "127.0.0.1"
            \\metrics_port = {d}
            \\memory_ceiling_mb = 64
            \\{s}
            \\
            \\[defaults]
            \\maxretry = 3
            \\findtime = 600
            \\bantime = 600
            \\enforce = {}
            \\
            \\[jails.sshd]
            \\enabled = true
            \\filter = "sshd"
            \\source = "file"
            \\timestamp = "undated"
            \\logpath = ["{s}"]
            \\
        , .{ self.socket_path, self.root, linux.getpid(), self.metrics_port, global_extra, enforce, self.log_path });
        defer self.a.free(text);

        var f = try std.Io.Dir.cwd().createFile(io, self.config_path, .{ .truncate = true, .permissions = .fromMode(0o640) });
        defer f.close(io);
        try f.writeStreamingAll(io, text);
        try f.setPermissions(io, .fromMode(0o640));
    }

    fn statePath(self: *Scenario) ![]u8 {
        return std.fmt.allocPrint(self.a, "{s}/state.bin", .{self.root});
    }

    fn runDaemonToExit(self: *Scenario, env: ?*const std.process.Environ.Map) !Run {
        const argv = [_][]const u8{ daemon_path, "--foreground", "--config", self.config_path };
        return runToExit(self.a, &argv, env);
    }

    fn emptyPathEnv(self: *Scenario) !std.process.Environ.Map {
        var env = try std.testing.environ.createMap(self.a);
        errdefer env.deinit();
        try env.put("PATH", "");
        return env;
    }

    fn presentCommandEnv(self: *Scenario) !std.process.Environ.Map {
        const bin = try std.fmt.allocPrint(self.a, "{s}/probe-bin", .{self.root});
        defer self.a.free(bin);
        try std.Io.Dir.cwd().createDir(io, bin, .fromMode(0o755));
        for ([_][]const u8{ "iptables", "ip6tables" }) |name| {
            const path = try std.fs.path.join(self.a, &.{ bin, name });
            defer self.a.free(path);
            var file = try std.Io.Dir.cwd().createFile(io, path, .{ .permissions = .fromMode(0o700) });
            defer file.close(io);
            try file.writeStreamingAll(io, "#!/bin/sh\nexit 0\n");
        }
        var env = try std.testing.environ.createMap(self.a);
        errdefer env.deinit();
        try env.put("PATH", bin);
        return env;
    }

    fn expectMetricsPortRefused(self: *Scenario) !void {
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", self.metrics_port);
        if (addr.connect(io, .{ .mode = .stream })) |stream| {
            stream.close(io);
            std.debug.print("something accepted on 127.0.0.1:{d}; expected connection refused\n", .{self.metrics_port});
            return error.TestHttpListening;
        } else |err| switch (err) {
            error.ConnectionRefused => {},
            else => return err,
        }
    }

    fn appendLogLine(self: *Scenario, line: []const u8) !void {
        var f = try std.Io.Dir.cwd().openFile(io, self.log_path, .{ .mode = .write_only });
        defer f.close(io);
        var f_writer = f.writer(io, &.{});
        try f_writer.seekTo(try f.length(io));
        try f_writer.interface.writeAll(line);
        try f_writer.interface.writeAll("\n");
    }

    fn clientStatus(self: *Scenario, d: *LiveDaemon) ![]u8 {
        std.Io.Dir.cwd().access(io, client_path, .{}) catch return error.TestClientBinaryMissing;
        const argv = [_][]const u8{ client_path, "--socket", self.socket_path, "status" };
        var r = try runToExit(self.a, &argv, null);
        defer r.deinit(self.a);
        if (r.exitCode() != 0) {
            const rejected = d.waitForStderr("ipc: rejecting peer", 1_000);
            std.debug.print("client status failed (exit {?d}, peer rejected={}):\n{s}{s}\n", .{ r.exitCode(), rejected, r.stdout, r.stderr });
            return if (rejected) error.TestPeerRejected else error.TestClientStatusFailed;
        }
        return self.a.dupe(u8, r.stdout);
    }

    fn httpStatus(self: *Scenario) ![]u8 {
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", self.metrics_port);
        var waited: u64 = 0;
        const stream = while (true) {
            if (addr.connect(io, .{ .mode = .stream })) |st| break st else |err| switch (err) {
                error.ConnectionRefused => {
                    if (waited >= startup_timeout_ms) return error.TestHttpNeverListened;
                    shared.clock.sleep(10 * std.time.ns_per_ms);
                    waited += 10;
                },
                else => return err,
            }
        };
        defer stream.close(io);
        var stream_writer = stream.writer(io, &.{});
        try stream_writer.interface.writeAll("GET /api/status HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        var raw: std.ArrayListUnmanaged(u8) = .empty;
        defer raw.deinit(self.a);
        var chunk: [4096]u8 = undefined;
        var chunk_buffers = [_][]u8{&chunk};
        while (true) {
            const n = try stream.read(io, &chunk_buffers);
            if (n == 0) break;
            try raw.appendSlice(self.a, chunk[0..n]);
            if (raw.items.len > max_output_bytes) return error.TestResponseTooLarge;
            if (std.mem.indexOf(u8, raw.items, "\r\n\r\n")) |hdr_end| {
                if (std.mem.indexOfScalarPos(u8, raw.items, hdr_end, '}') != null) break;
            }
        }
        const hdr_end = std.mem.indexOf(u8, raw.items, "\r\n\r\n") orelse return error.TestMalformedHttp;
        try expectContains(raw.items[0..hdr_end], "200");
        return self.a.dupe(u8, raw.items[hdr_end + 4 ..]);
    }
};

test "integration: no backend (a) enforcing jail + default on_no_backend exits 1 naming the cause, no trace" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("", true);

    var r = try s.runDaemonToExit(null);
    defer r.deinit(a);

    try testing.expectEqual(@as(?u8, 1), r.exitCode());
    try expectSummaryLine(r.stderr, "refusing to run unprotected");
    if (hasErrorReturnTrace(r.stderr)) {
        std.debug.print("error return trace leaked on a fail-closed exit:\n{s}\n", .{r.stderr});
        return error.TestErrorReturnTraceLeaked;
    }
}

test "integration: no backend (a') on_no_backend = \"fail-closed\" is the same as the default" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("on_no_backend = \"fail-closed\"", true);

    var r = try s.runDaemonToExit(null);
    defer r.deinit(a);

    try testing.expectEqual(@as(?u8, 1), r.exitCode());
    try expectSummaryLine(r.stderr, "refusing to run unprotected");
    try testing.expect(!hasErrorReturnTrace(r.stderr));
}

test "integration: no backend (b) on_no_backend = \"log-only\" stays up DEGRADED with the cause; a would-ban logs and never enforces" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("on_no_backend = \"log-only\"", true);

    const d = try LiveDaemon.start(a, s.config_path, null);
    defer d.destroy(a);

    d.waitForSocket(s.socket_path, startup_timeout_ms) catch |err| {
        const text = try d.sink.snapshot(a);
        defer a.free(text);
        std.debug.print("daemon did not come up ({s}); stderr:\n{s}\n", .{ @errorName(err), text });
        return error.TestDaemonDidNotStart;
    };
    try testing.expect(d.waitForStderr("no usable backend", log_wait_ms));
    try testing.expect(d.waitForStderr("native ingestion: healthy", log_wait_ms));
    {
        const early = try d.sink.snapshot(a);
        defer a.free(early);
        try expectSummaryLine(early, "running DEGRADED as log-only per on_no_backend");
    }

    const status = try s.httpStatus();
    defer a.free(status);
    try expectContains(status, "\"protection\":\"degraded\"");
    try expectContains(status, "\"backend\":\"none\"");
    const cause = jsonStringField(status, "protection_cause") orelse {
        std.debug.print("status lacks protection_cause:\n{s}\n", .{status});
        return error.TestCauseMissing;
    };
    try testing.expect(cause.len > 0);

    const table = try s.clientStatus(d);
    defer a.free(table);
    try expectLabeledValue(table, "Protection:", "DEGRADED (PermissionDenied)");
    try expectLabeledValue(table, "Backend:", "none");

    shared.clock.sleep(settle_ms * std.time.ns_per_ms);
    for (attacker_lines) |ln| try s.appendLogLine(ln);

    try testing.expect(d.waitForStderr("would-ban: jail='sshd' ip=192.0.2.42", log_wait_ms));
    try testing.expect(d.isAlive());

    const term = try d.stop();
    const text = try d.sink.snapshot(a);
    defer a.free(text);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try expectContains(text, "backend=none");
    try expectNotContains(text, "info: ban: jail=");
    try expectNotContains(text, "backend: ban failed");
    try expectNotContains(text, "refusing to run unprotected");
    try testing.expect(!hasErrorReturnTrace(text));
}

test "integration: no backend (c) all-log-only config runs non-root with Protection: log-only and no detect error" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("", false);

    const d = try LiveDaemon.start(a, s.config_path, null);
    defer d.destroy(a);

    d.waitForSocket(s.socket_path, startup_timeout_ms) catch |err| {
        const text = try d.sink.snapshot(a);
        defer a.free(text);
        std.debug.print("daemon did not come up ({s}); stderr:\n{s}\n", .{ @errorName(err), text });
        return error.TestDaemonDidNotStart;
    };

    try testing.expect(d.waitForStderr("firewall: every enabled jail is log-only; backend detection skipped", log_wait_ms));
    try testing.expect(d.waitForStderr("native: ready; all readiness components verified", log_wait_ms));

    const status = try s.httpStatus();
    defer a.free(status);
    try expectContains(status, "\"protection\":\"log-only\"");
    try expectContains(status, "\"backend\":\"none\"");
    try expectNotContains(status, "protection_cause");

    const table = try s.clientStatus(d);
    defer a.free(table);
    try expectLabeledValue(table, "Protection:", "log-only");
    try expectLabeledValue(table, "Backend:", "none");
    try expectNotContains(table, "DEGRADED");

    shared.clock.sleep(settle_ms * std.time.ns_per_ms);
    for (attacker_lines) |ln| try s.appendLogLine(ln);
    try testing.expect(d.waitForStderr("would-ban: jail='sshd' ip=192.0.2.42", log_wait_ms));
    try testing.expect(d.isAlive());

    const term = try d.stop();
    const text = try d.sink.snapshot(a);
    defer a.free(text);

    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try expectNotContains(text, "no usable backend");
    try expectNotContains(text, "nftables selected");
    try expectNotContains(text, "refusing to run unprotected");
    try expectNotContains(text, "error:");
    try expectNotContainsIgnoreCase(text, "degraded");
    try testing.expect(!hasErrorReturnTrace(text));
}

fn expectNotContainsIgnoreCase(haystack: []const u8, needle: []const u8) !void {
    if (containsIgnoreCase(haystack, needle)) {
        std.debug.print("expected NOT to find \"{s}\" (case-insensitive) in:\n{s}\n", .{ needle, haystack });
        return error.TestUnexpectedContains;
    }
}

test "integration: no backend helper: trace detector matches Zig frame lines and nothing else" {
    try testing.expect(hasErrorReturnTrace("error: PermissionDenied\n/x/main.zig:3:23: 0x10ddf13 in main (fail2zig)\n"));
    try testing.expect(!hasErrorReturnTrace("error: firewall: no usable backend (PermissionDenied) — refusing to run unprotected\n"));
}

const forced_iptables_cause = "iptables not usable (iptables binary not found on PATH)";
const forced_ipset_cause = "ipset not usable (ipset or iptables binary not found on PATH)";

test "integration: forced backend (d) firewall = \"iptables\" off PATH + default policy exits 1 naming the forced cause, binds nothing" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();

    try s.writeConfig("firewall = \"iptables\"", true);
    var env = try s.emptyPathEnv();
    defer env.deinit();

    var r = try s.runDaemonToExit(&env);
    defer r.deinit(a);

    try testing.expectEqual(@as(?u8, 1), r.exitCode());
    try expectContains(r.stderr, "firewall backend: iptables forced by config but not usable — " ++ forced_iptables_cause);
    try expectContains(r.stderr, "firewall: no usable backend (forced by config) (" ++ forced_iptables_cause ++ "); refusing to run unprotected");
    try expectNotContains(r.stderr, "selected");
    try expectNotContains(r.stderr, "scaffold installed");
    try expectNotContains(r.stderr, "running; backend=");
    try s.expectMetricsPortRefused();
    try testing.expect(!hasErrorReturnTrace(r.stderr));
}

test "integration: present but unusable command backend refuses before state or socket creation" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("firewall = \"iptables\"", true);
    var env = try s.presentCommandEnv();
    defer env.deinit();
    var r = try s.runDaemonToExit(&env);
    defer r.deinit(a);

    try testing.expectEqual(@as(?u8, 1), r.exitCode());
    try expectContains(r.stderr, "firewall backend: iptables selected (forced by config)");
    try expectSummaryLine(r.stderr, "refusing to run unprotected");
    const state_path = try s.statePath();
    defer a.free(state_path);
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, state_path, .{}));
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, s.socket_path, .{}));
    try s.expectMetricsPortRefused();
    try testing.expect(!hasErrorReturnTrace(r.stderr));
}

test "integration: forced backend (d') firewall = \"nftables\" unprivileged + default policy exits 1 with the netlink cause, no fallback" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    try s.writeConfig("firewall = \"nftables\"", true);

    var r = try s.runDaemonToExit(null);
    defer r.deinit(a);

    try testing.expectEqual(@as(?u8, 1), r.exitCode());
    try expectContains(r.stderr, "firewall backend: nftables forced by config but not usable — netlink denied");
    try expectContains(r.stderr, "firewall: no usable backend (forced by config) (netlink denied");
    try expectContains(r.stderr, "); refusing to run unprotected");
    try expectNotContains(r.stderr, "selected");
    const state_path = try s.statePath();
    defer a.free(state_path);
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, state_path, .{}));
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, s.socket_path, .{}));
    try s.expectMetricsPortRefused();
    try testing.expect(!hasErrorReturnTrace(r.stderr));
}

test "integration: log-only backend fallback preserves retry generation across same-state restart" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();

    try s.writeConfig("firewall = \"ipset\"\non_no_backend = \"log-only\"", true);
    var env = try s.emptyPathEnv();
    defer env.deinit();

    {
        const first = try LiveDaemon.start(a, s.config_path, &env);
        defer first.destroy(a);
        try first.waitForSocket(s.socket_path, startup_timeout_ms);
        try testing.expect(first.waitForStderr("native: ready", log_wait_ms));
        shared.clock.sleep(settle_ms * std.time.ns_per_ms);
        for (attacker_lines) |line| try s.appendLogLine(line);
        try testing.expect(first.waitForStderr("would-ban: jail='sshd' ip=192.0.2.42", log_wait_ms));
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try first.stop());
    }

    const second = try LiveDaemon.start(a, s.config_path, &env);
    defer second.destroy(a);
    try second.waitForSocket(s.socket_path, startup_timeout_ms);
    try testing.expect(second.waitForStderr("native ingestion: healthy", log_wait_ms));
    const text = try second.sink.snapshot(a);
    defer a.free(text);
    try expectNotContains(text, "RetryGenerationMismatch");
    try expectNotContains(text, "SourceGenerationMismatch");
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try second.stop());
}

test "integration: auto selection remains bound to persisted installation transport" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();

    var env = try s.emptyPathEnv();
    defer env.deinit();
    try s.writeConfig("firewall = \"iptables\"\non_no_backend = \"log-only\"\nmetrics_enabled = false", true);
    {
        const seed = try LiveDaemon.start(a, s.config_path, &env);
        defer seed.destroy(a);
        try seed.waitForSocket(s.socket_path, startup_timeout_ms);
        try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try seed.stop());
    }

    const state_path = try s.statePath();
    defer a.free(state_path);
    const id = @as([16]u8, @splat(0x37));
    const selector = try std.fmt.allocPrint(a, "/proc/{d}/ns/net", .{linux.getpid()});
    defer a.free(selector);
    const installation = try engine.native_effect_mod.Installation.init(id, .iptables, selector);
    {
        var store = try engine.native_store_mod.Store.open(a, state_path);
        defer store.close();
        try store.admitInstallation(installation, .{ .selector = selector, .disposition = .verified_absent });
    }

    try s.writeConfig("on_no_backend = \"log-only\"", true);
    const daemon = try LiveDaemon.start(a, s.config_path, &env);
    defer daemon.destroy(a);
    try daemon.waitForSocket(s.socket_path, startup_timeout_ms);
    try testing.expect(daemon.waitForStderr("iptables not usable", log_wait_ms));
    const status = try s.httpStatus();
    defer a.free(status);
    try expectContains(status, "\"protection_cause\":\"IptablesUnavailable\"");
    try expectNotContains(status, "PermissionDenied");
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, try daemon.stop());
}

test "integration: forced backend (e) firewall = \"ipset\" off PATH + on_no_backend = \"log-only\" runs DEGRADED (IpsetUnavailable) on IPC and /api/status" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();

    try s.writeConfig("firewall = \"ipset\"\non_no_backend = \"log-only\"", true);
    var env = try s.emptyPathEnv();
    defer env.deinit();

    const d = try LiveDaemon.start(a, s.config_path, &env);
    defer d.destroy(a);

    d.waitForSocket(s.socket_path, startup_timeout_ms) catch |err| {
        const text = try d.sink.snapshot(a);
        defer a.free(text);
        std.debug.print("daemon did not come up ({s}); stderr:\n{s}\n", .{ @errorName(err), text });
        return error.TestDaemonDidNotStart;
    };
    try testing.expect(d.waitForStderr("running DEGRADED as log-only", log_wait_ms));
    try testing.expect(d.waitForStderr("native ingestion: healthy", log_wait_ms));
    {
        const early = try d.sink.snapshot(a);
        defer a.free(early);
        try expectContains(early, "firewall backend: ipset forced by config but not usable — " ++ forced_ipset_cause);
        try expectContains(early, "firewall: no usable backend (forced by config) (" ++ forced_ipset_cause ++ "); running DEGRADED as log-only per on_no_backend");
        try expectNotContains(early, "selected");
    }

    const status = try s.httpStatus();
    defer a.free(status);
    try expectContains(status, "\"protection\":\"degraded\"");
    try expectContains(status, "\"backend\":\"none\"");
    const cause = jsonStringField(status, "protection_cause") orelse {
        std.debug.print("status lacks protection_cause:\n{s}\n", .{status});
        return error.TestCauseMissing;
    };
    try testing.expectEqualStrings("IpsetUnavailable", cause);

    const table = try s.clientStatus(d);
    defer a.free(table);
    try expectLabeledValue(table, "Protection:", "DEGRADED (IpsetUnavailable)");
    try expectLabeledValue(table, "Backend:", "none");

    shared.clock.sleep(settle_ms * std.time.ns_per_ms);
    for (attacker_lines) |ln| try s.appendLogLine(ln);
    try testing.expect(d.waitForStderr("would-ban: jail='sshd' ip=192.0.2.42", log_wait_ms));
    try testing.expect(d.isAlive());

    const term = try d.stop();
    const text = try d.sink.snapshot(a);
    defer a.free(text);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try expectContains(text, "backend=none");
    try expectNotContains(text, "info: ban: jail=");
    try expectNotContains(text, "refusing to run unprotected");
    try testing.expect(!hasErrorReturnTrace(text));
}

// Why: The script rewrites firewall_namespace to its own /proc/$$/ns/net so the daemon targets the namespace unshare created.
const userns_status_script =
    \\sed -i "s#^firewall_namespace = .*#firewall_namespace = \"/proc/$$/ns/net\"#" "$4"
    \\"$1" --foreground --config "$4" & p=$!
    \\i=0
    \\while :; do
    \\  if out=$("$2" --socket "$3" --output json status 2>&1); then
    \\    case "$out" in *'"protection":"active"'*) rc=0; break;; esac
    \\    rc=1
    \\  else rc=$?; fi
    \\  i=$((i + 1))
    \\  if [ "$i" -ge 100 ]; then break; fi
    \\  sleep 0.05
    \\done
    \\printf '%s\n' "$out"
    \\echo "client-rc=$rc"
    \\kill -TERM "$p" 2>/dev/null
    \\wait "$p"
    \\echo "daemon-rc=$?"
;

fn unprivilegedNetnsAvailable(a: std.mem.Allocator) bool {
    const argv = [_][]const u8{ "unshare", "-Urn", "true" };
    var r = runToExit(a, &argv, null) catch return false;
    defer r.deinit(a);
    return r.exitCode() == 0;
}

test "integration: forced backend (f) firewall = \"nftables\" in an owned netns is selected (forced by config) and enforces" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();
    std.Io.Dir.cwd().access(io, client_path, .{}) catch return error.SkipZigTest;
    if (!unprivilegedNetnsAvailable(a)) return error.SkipZigTest;

    try s.writeConfig("firewall = \"nftables\"", true);

    const argv = [_][]const u8{ "unshare", "-Urn", "sh", "-c", userns_status_script, "sh", daemon_path, client_path, s.socket_path, s.config_path };
    var r = try runToExit(a, &argv, null);
    defer r.deinit(a);

    // Why: A kernel without nf_tables, or one that denies netlink to an unprivileged namespace, skips the case and prints the cause.
    if (lineContaining(r.stderr, "no usable backend (forced by config)")) |line| {
        if (std.mem.indexOf(u8, line, "nf_tables not in kernel") != null or std.mem.indexOf(u8, line, "netlink denied") != null) {
            std.debug.print("skipping: nf_tables not reachable from an unprivileged user namespace here: {s}\n", .{line});
            return error.SkipZigTest;
        }
    }

    try testing.expectEqual(@as(?u8, 0), r.exitCode());
    try expectContains(r.stderr, "firewall backend: nftables selected (forced by config)");
    try expectContains(r.stderr, "nftables: scaffold installed");
    try expectContains(r.stderr, "running; backend=nftables;");
    try expectNotContains(r.stderr, "no usable backend");
    try expectNotContains(r.stderr, "forced by config but not usable");
    try expectContains(r.stdout, "\"protection\":\"active\"");
    try expectContains(r.stdout, "\"backend\":\"nftables\"");
    try expectContains(r.stdout, "client-rc=0");
    try expectContains(r.stdout, "daemon-rc=0");
    try testing.expect(!hasErrorReturnTrace(r.stderr));
}

test "integration: metrics_enabled = false (g) binds no HTTP listener, logs http: disabled by config, banner http=off, IPC status still answers" {
    const a = testing.allocator;
    var s = try Scenario.initAnyUid(a);
    defer s.deinit();

    try s.writeConfig("metrics_enabled = false", false);

    const d = try LiveDaemon.start(a, s.config_path, null);
    defer d.destroy(a);

    d.waitForSocket(s.socket_path, startup_timeout_ms) catch |err| {
        const text = try d.sink.snapshot(a);
        defer a.free(text);
        std.debug.print("daemon did not come up ({s}); stderr:\n{s}\n", .{ @errorName(err), text });
        return error.TestDaemonDidNotStart;
    };
    try testing.expect(d.waitForStderr("running; backend=none;", log_wait_ms));
    try testing.expect(d.waitForStderr("native: ready; all readiness components verified", log_wait_ms));
    {
        const early = try d.sink.snapshot(a);
        defer a.free(early);
        try expectContains(early, "http: disabled by config");
        try expectContains(early, "; http=off");
        try expectNotContains(early, "http: init");
    }

    try s.expectMetricsPortRefused();
    try testing.expect(d.isAlive());

    const table = try s.clientStatus(d);
    defer a.free(table);
    try expectLabeledValue(table, "Protection:", "log-only");
    try expectLabeledValue(table, "Backend:", "none");

    try s.expectMetricsPortRefused();

    const term = try d.stop();
    const text = try d.sink.snapshot(a);
    defer a.free(text);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
    try expectNotContains(text, "error:");
    try testing.expect(!hasErrorReturnTrace(text));
}
