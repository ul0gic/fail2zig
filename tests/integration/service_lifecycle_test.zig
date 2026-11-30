// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves the daemon's sd_notify sequence, signal handling, log reopen and startup refusals by running the built executable.
// Holds: Lifecycle claims come from datagrams on a private NOTIFY_SOCKET, and a notification that must not be sent fails expectSilence.

const std = @import("std");
const io = std.testing.io;
const shared_module = @import("shared");
const sys = @import("shared").sys;
const posix = std.posix;
const linux = std.os.linux;
const harness = @import("harness.zig");

const t = std.testing;
const exe = "zig-out/bin/fail2zig";
const startup_timeout_ns: u64 = 10 * std.time.ns_per_s;

const Paths = struct {
    state_dir: []u8,
    state_file: []u8,
    log_target: []u8,
    notify: []u8,

    fn init(a: std.mem.Allocator, h: *const harness.Harness) !Paths {
        const state_dir = try std.fmt.allocPrint(a, "{s}/state", .{h.tmp_abs});
        errdefer a.free(state_dir);
        const state_file = try std.fmt.allocPrint(a, "{s}/state.bin", .{state_dir});
        errdefer a.free(state_file);
        const log_target = try std.fmt.allocPrint(a, "{s}/daemon.log", .{h.tmp_abs});
        errdefer a.free(log_target);
        const notify = try std.fmt.allocPrint(a, "{s}/notify", .{h.tmp_abs});
        errdefer a.free(notify);
        // Why: sockaddr_un.sun_path holds 108 bytes including the terminating NUL (unix(7)), so a longer notify path cannot bind.
        if (notify.len >= 108) return error.SkipZigTest;
        _ = try std.Io.Dir.cwd().createDirPathStatus(io, state_dir, .fromMode(0o755));
        return .{ .state_dir = state_dir, .state_file = state_file, .log_target = log_target, .notify = notify };
    }

    fn deinit(self: *Paths, a: std.mem.Allocator) void {
        sys.fchmodat(posix.AT.FDCWD, self.state_dir, 0o750, 0) catch {};
        a.free(self.state_dir);
        a.free(self.state_file);
        a.free(self.log_target);
        a.free(self.notify);
    }
};

const ConfigOptions = struct {
    maxretry: u32 = 3,
    bantime: u32 = 60,
    log_target: ?[]const u8 = null,
    state_file: ?[]const u8 = null,
    extra: []const u8 = "",
    journal: bool = false,
    second_log: ?[]const u8 = null,
    second_extra: []const u8 = "",
};

fn writeConfig(h: *harness.Harness, p: *const Paths, opts: ConfigOptions) !void {
    var file = try std.Io.Dir.cwd().createFile(io, h.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    const w = &file_writer.interface;
    try w.print(
        \\[global]
        \\native_ingestion = true
        \\log_level = "info"
        \\log_target = "{s}"
        \\state_file = "{s}"
        \\socket_path = "{s}"
        \\metrics_enabled = false
        \\{s}
        \\[defaults]
        \\banaction = "log-only"
        \\maxretry = {d}
        \\findtime = 600
        \\bantime = {d}
        \\
    , .{ opts.log_target orelse "stderr", opts.state_file orelse p.state_file, h.socket_path, opts.extra, opts.maxretry, opts.bantime });
    if (opts.journal) {
        try w.writeAll(
            \\[jails.sshd]
            \\filter = "sshd"
            \\source = "journald"
            \\journal_executables = ["/usr/bin/true"]
            \\
        );
    } else {
        try w.print(
            \\[jails.sshd]
            \\filter = "sshd"
            \\source = "file"
            \\timestamp = "undated"
            \\logpath = ["{s}"]
            \\
        , .{h.log_path});
    }
    if (opts.second_log) |second| {
        try w.print(
            \\[jails.sshd2]
            \\filter = "sshd"
            \\source = "file"
            \\timestamp = "undated"
            \\logpath = ["{s}"]
            \\{s}
            \\
        , .{ second, opts.second_extra });
    }
}

const NotifyReceiver = struct {
    fd: posix.fd_t,

    fn bind(path: []const u8) !NotifyReceiver {
        const fd = try sys.socket(posix.AF.UNIX, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK, 0);
        errdefer sys.close(fd);
        var addr: linux.sockaddr.un = .{ .path = @as([108]u8, @splat(0)) };
        @memcpy(addr.path[0..path.len], path);
        try sys.bind(fd, @ptrCast(&addr), @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + 1));
        return .{ .fd = fd };
    }

    fn deinit(self: NotifyReceiver) void {
        sys.close(self.fd);
    }

    fn next(self: NotifyReceiver, buf: []u8, timeout_ns: u64) !?[]const u8 {
        var timer = try shared_module.clock.Timer.start();
        while (true) {
            const n = sys.recvfrom(self.fd, buf, 0, null, null) catch |err| switch (err) {
                error.WouldBlock => {
                    if (timer.read() >= timeout_ns) return null;
                    shared_module.clock.sleep(10 * std.time.ns_per_ms);
                    continue;
                },
                else => return err,
            };
            const message = buf[0..n];
            // Why: EXTEND_TIMEOUT_USEC and STATUS messages are skipped so they cannot break the expected READY, RELOADING, STOPPING order.
            if (std.mem.startsWith(u8, message, "EXTEND_TIMEOUT_USEC=") or std.mem.startsWith(u8, message, "STATUS=")) continue;
            return message;
        }
    }

    fn expectNext(self: NotifyReceiver, buf: []u8, expected: []const u8, timeout_ns: u64) !void {
        const got = (try self.next(buf, timeout_ns)) orelse return error.NotifyTimeout;
        try t.expectEqualStrings(expected, got);
    }

    fn expectPrefixNext(self: NotifyReceiver, buf: []u8, prefix: []const u8, timeout_ns: u64) !void {
        const got = (try self.next(buf, timeout_ns)) orelse return error.NotifyTimeout;
        try t.expect(std.mem.startsWith(u8, got, prefix));
    }

    fn expectSilence(self: NotifyReceiver, buf: []u8, window_ns: u64) !void {
        if (try self.next(buf, window_ns)) |got| {
            std.debug.print("unexpected notification: {s}\n", .{got});
            return error.UnexpectedNotification;
        }
    }
};

const Daemon = struct {
    child: std.process.Child,
    env: std.process.Environ.Map,

    fn spawn(a: std.mem.Allocator, h: *const harness.Harness, notify_path: []const u8, capture_stderr: bool) !Daemon {
        var env = try std.testing.environ.createMap(a);
        errdefer env.deinit();
        try env.put("NOTIFY_SOCKET", notify_path);
        const child = try std.process.spawn(io, .{
            .argv = &.{ exe, "--foreground", "--config", h.config_path },
            .environ_map = &env,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = if (capture_stderr) .pipe else .inherit,
        });
        return .{ .child = child, .env = env };
    }

    fn signal(self: *Daemon, sig: posix.SIG) !void {
        try posix.kill(self.child.id.?, sig);
    }

    fn wait(self: *Daemon) !std.process.Child.Term {
        return self.child.wait(io);
    }

    fn waitBounded(self: *Daemon, timeout_ns: u64) !std.process.Child.Term {
        var timer = try shared_module.clock.Timer.start();
        while (timer.read() < timeout_ns) {
            var status: u32 = 0;
            const pid = linux.wait4(self.child.id.?, @ptrCast(&status), linux.W.NOHANG, null);
            if (@as(isize, @bitCast(pid)) == self.child.id.?) {
                self.child.id = 0;
                if (linux.W.IFEXITED(status)) return .{ .exited = linux.W.EXITSTATUS(status) };
                if (linux.W.IFSIGNALED(status)) return .{ .signal = linux.W.TERMSIG(status) };
                return .{ .unknown = status };
            }
            shared_module.clock.sleep(20 * std.time.ns_per_ms);
        }
        return error.DaemonHung;
    }

    fn readStderr(self: *Daemon, a: std.mem.Allocator) ![]u8 {
        const f = self.child.stderr orelse return a.dupe(u8, "");
        var f_reader = f.readerStreaming(io, &.{});
        return f_reader.interface.allocRemaining(a, .limited(1 << 20));
    }

    fn deinit(self: *Daemon) void {
        if (self.child.id != 0) {
            posix.kill(self.child.id.?, posix.SIG.KILL) catch {};
            _ = self.child.wait(io) catch {};
        } else if (self.child.stderr) |f| f.close(io);
        self.env.deinit();
    }
};

fn storageHealthy(h: *harness.Harness) bool {
    const s = h.queryStatus() catch return false;
    defer t.allocator.free(s);
    return std.mem.indexOf(u8, s, "\"storage\":\"healthy\"") != null;
}

fn waitStorageHealthy(h: *harness.Harness, timeout_ns: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ns) {
        if (storageHealthy(h)) return;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

// Holds: READY=1 fails the case with ReadyBeforeAdmission unless storage was seen healthy first or is healthy when READY arrives.
fn waitReadyAfterAdmission(h: *harness.Harness, rx: NotifyReceiver) !void {
    var buf: [256]u8 = undefined;
    var timer = try shared_module.clock.Timer.start();
    var healthy_seen = false;
    while (timer.read() < startup_timeout_ns) {
        if (!healthy_seen and storageHealthy(h)) healthy_seen = true;
        if (try rx.next(&buf, 0)) |msg| {
            try t.expectEqualStrings("READY=1\n", msg);
            if (!healthy_seen and !storageHealthy(h)) return error.ReadyBeforeAdmission;
            return;
        }
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn generation(a: std.mem.Allocator, h: *harness.Harness) ![]u8 {
    const s = try h.queryStatus();
    defer a.free(s);
    const needle = "\"generation\":\"";
    const start = (std.mem.indexOf(u8, s, needle) orelse return error.MissingField) + needle.len;
    const end = std.mem.indexOfScalarPos(u8, s, start, '"') orelse return error.MissingField;
    return a.dupe(u8, s[start..end]);
}

fn waitFileContains(path: []const u8, needle: []const u8, timeout_ns: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ns) {
        const bytes = std.Io.Dir.cwd().readFileAlloc(io, path, t.allocator, .limited(1 << 20)) catch |err| switch (err) {
            error.FileNotFound => {
                shared_module.clock.sleep(50 * std.time.ns_per_ms);
                continue;
            },
            else => return err,
        };
        defer t.allocator.free(bytes);
        if (std.mem.indexOf(u8, bytes, needle) != null) return;
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

const Fixture = struct {
    h: harness.Harness,
    p: Paths,
    rx: NotifyReceiver,

    fn init(a: std.mem.Allocator) !Fixture {
        std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
        var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
        errdefer h.deinit();
        var p = try Paths.init(a, &h);
        errdefer p.deinit(a);
        const rx = try NotifyReceiver.bind(p.notify);
        return .{ .h = h, .p = p, .rx = rx };
    }

    fn deinit(self: *Fixture, a: std.mem.Allocator) void {
        self.rx.deinit();
        self.p.deinit(a);
        self.h.deinit();
    }
};

fn expectNoSocket(h: *const harness.Harness) !void {
    try t.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, h.socket_path, .{}));
}

test "lifecycle: READY only after admission, RELOADING/READY around SIGHUP, STOPPING and exit 0 on SIGTERM" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{});

    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    var buf: [256]u8 = undefined;

    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);
    try fx.rx.expectSilence(&buf, 300 * std.time.ns_per_ms);
    const g0 = try generation(a, &fx.h);
    defer a.free(g0);

    try writeConfig(&fx.h, &fx.p, .{ .bantime = 120 });
    try d.signal(posix.SIG.HUP);
    try fx.rx.expectPrefixNext(&buf, "RELOADING=1\nMONOTONIC_USEC=", 5 * std.time.ns_per_s);
    try fx.rx.expectNext(&buf, "READY=1\n", 5 * std.time.ns_per_s);
    const g1 = try generation(a, &fx.h);
    defer a.free(g1);
    try t.expect(!std.mem.eql(u8, g0, g1));

    try writeConfig(&fx.h, &fx.p, .{ .bantime = 120, .extra = "bogus_key = 1" });
    try d.signal(posix.SIG.HUP);
    try fx.rx.expectSilence(&buf, 1 * std.time.ns_per_s);
    const g2 = try generation(a, &fx.h);
    defer a.free(g2);
    try t.expectEqualStrings(g1, g2);
    try waitStorageHealthy(&fx.h, 10 * std.time.ns_per_s);

    try d.signal(posix.SIG.TERM);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
    try expectNoSocket(&fx.h);
}

test "lifecycle: malformed file records permit READY and retained-state restart" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{ .log_target = fx.p.log_target, .maxretry = 1 });
    const valid = "Failed password for root from 203.0.113.7 port 22 ssh2\n";
    const input = "Failed password for r\xffoot from 203.0.113.7 port 22 ssh2\nnonmatching \xff request\n" ++ valid ++ valid;
    var buf: [256]u8 = undefined;
    for (0..2) |round| {
        var daemon = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
        defer daemon.deinit();
        try fx.h.waitForSocket(5_000);
        try waitReadyAfterAdmission(&fx.h, fx.rx);
        if (round == 0) try fx.h.writeLine(input);
        var timer = try shared_module.clock.Timer.start();
        var decided = false;
        while (timer.read() < startup_timeout_ns) {
            const status = try fx.h.queryStatus();
            defer a.free(status);
            if (std.mem.indexOf(u8, status, "\"decisions_total\":1") != null and std.mem.indexOf(u8, status, "\"unhealthy_sources\":0") != null) {
                var store = try @import("engine").native_store_mod.Store.openReadOnly(a, fx.p.state_file);
                defer store.close();
                const Cursor = struct {
                    offset: ?u64 = null,
                    fn visit(_: []const u8, _: []const u8, bytes: []const u8, context: ?*anyopaque) !void {
                        const self: *@This() = @ptrCast(@alignCast(context.?));
                        if (self.offset != null) return error.UnexpectedSourceCount;
                        const parsed = try std.json.parseFromSlice(struct { offset: u64 }, t.allocator, bytes, .{ .ignore_unknown_fields = true });
                        defer parsed.deinit();
                        self.offset = parsed.value.offset;
                    }
                };
                var cursor = Cursor{};
                try store.visitSources("sshd", Cursor.visit, &cursor);
                if (cursor.offset != null and cursor.offset.? > input.len) return error.UnexpectedSourceOffset;
                if (cursor.offset == input.len) {
                    decided = true;
                    break;
                }
            }
            shared_module.clock.sleep(20 * std.time.ns_per_ms);
        }
        try t.expect(decided);
        const shared = @import("shared");
        const health = try fx.h.sendCommand(.{ .query_v1 = try shared.Command.Body.init("{\"schema_version\":1,\"kind\":\"health\"}") });
        defer a.free(health);
        try t.expect(std.mem.indexOf(u8, health, "\"ready\":true") != null);
        try daemon.signal(posix.SIG.TERM);
        try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
        try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try daemon.waitBounded(10 * std.time.ns_per_s));
        var store = try @import("engine").native_store_mod.Store.openReadOnly(a, fx.p.state_file);
        defer store.close();
        try t.expect(try store.inspectInteger("SELECT count(*) FROM records WHERE disposition='time-eligible-receipt-encoding-replaced';") <= 2);
        try t.expectEqual(@as(i64, 1), try store.inspectInteger("SELECT count(*) FROM retry_decisions;"));
        try t.expectEqual(@as(usize, 0), try store.pendingReceiptCount());
    }
}

test "lifecycle: SIGINT stops cleanly with STOPPING and exit 0" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{});
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    var buf: [256]u8 = undefined;
    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);
    try d.signal(posix.SIG.INT);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
    try expectNoSocket(&fx.h);
}

test "lifecycle: SIGUSR1 after rename reopens the log target and leaves the rotated file untouched" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{ .log_target = fx.p.log_target });
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    var buf: [256]u8 = undefined;
    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);
    try waitFileContains(fx.p.log_target, "native: ready", 5 * std.time.ns_per_s);

    const rotated = try std.fmt.allocPrint(a, "{s}.1", .{fx.p.log_target});
    defer a.free(rotated);
    try std.Io.Dir.cwd().rename(fx.p.log_target, std.Io.Dir.cwd(), rotated, io);
    try d.signal(posix.SIG.USR1);
    shared_module.clock.sleep(300 * std.time.ns_per_ms);
    const old_len = (try std.Io.Dir.cwd().statFile(io, rotated, .{})).size;

    try d.signal(posix.SIG.HUP);
    try fx.rx.expectSilence(&buf, 500 * std.time.ns_per_ms);
    try waitFileContains(fx.p.log_target, "native reload (SIGHUP): outcome=noop", 5 * std.time.ns_per_s);
    const fresh = try std.Io.Dir.cwd().statFile(io, fx.p.log_target, .{});
    try t.expectEqual(@as(u32, 0o640), @as(u32, @intCast(fresh.permissions.toMode() & 0o777)));
    try t.expectEqual(old_len, (try std.Io.Dir.cwd().statFile(io, rotated, .{})).size);
    const old = try std.Io.Dir.cwd().readFileAlloc(io, rotated, a, .limited(1 << 20));
    defer a.free(old);
    try t.expect(std.mem.indexOf(u8, old, "outcome=noop") == null);

    try d.signal(posix.SIG.TERM);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
}

fn expectRefusal(a: std.mem.Allocator, fx: *Fixture, stderr_needle: []const u8) !void {
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, true);
    defer d.deinit();
    const stderr = try d.readStderr(a);
    defer a.free(stderr);
    const term = try d.waitBounded(10 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 1 }, term);
    if (std.mem.indexOf(u8, stderr, stderr_needle) == null) {
        std.debug.print("stderr was:\n{s}\n", .{stderr});
        return error.RefusalReasonMissing;
    }
    try t.expect(std.mem.indexOf(u8, stderr, "refusing to start") != null);
    var buf: [256]u8 = undefined;
    try fx.rx.expectSilence(&buf, 200 * std.time.ns_per_ms);
    try expectNoSocket(&fx.h);
}

test "lifecycle: startup refusal reaches the file log before exit" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{ .log_target = fx.p.log_target, .state_file = fx.p.state_dir });
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    try t.expectEqual(std.process.Child.Term{ .exited = 1 }, try d.waitBounded(startup_timeout_ns));
    const logged = try std.Io.Dir.cwd().readFileAlloc(io, fx.p.log_target, a, .limited(1 << 20));
    defer a.free(logged);
    try t.expect(std.mem.indexOf(u8, logged, "native: startup failed:") != null);
    try t.expect(std.mem.indexOf(u8, logged, "refusing to start") != null);
    var buf: [256]u8 = undefined;
    try fx.rx.expectSilence(&buf, 200 * std.time.ns_per_ms);
    try expectNoSocket(&fx.h);
}

test "lifecycle: unwritable state directory is a typed refusal with exit 1 and no READY" {
    if (linux.geteuid() == 0) return error.SkipZigTest;
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{});
    try sys.fchmodat(posix.AT.FDCWD, fx.p.state_dir, 0o500, 0);
    defer sys.fchmodat(posix.AT.FDCWD, fx.p.state_dir, 0o750, 0) catch {};
    try expectRefusal(a, &fx, "native: startup failed:");
}

test "lifecycle: log target with a missing parent is refused before the daemon starts" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    const missing = try std.fmt.allocPrint(a, "{s}/absent/daemon.log", .{fx.h.tmp_abs});
    defer a.free(missing);
    try writeConfig(&fx.h, &fx.p, .{ .log_target = missing });
    try expectRefusal(a, &fx, "log target");
}

test "lifecycle: journal jail without journalctl is refused naming the transport" {
    if (std.Io.Dir.cwd().access(io, "/usr/bin/journalctl", .{})) |_| return error.SkipZigTest else |_| {}
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try writeConfig(&fx.h, &fx.p, .{ .journal = true });
    try expectRefusal(a, &fx, "journalctl");
}

const failed_password = "Failed password for root from 203.0.113.7 port 22 ssh2\n";

fn sshdRecordCount(a: std.mem.Allocator, state_file: []const u8) !i64 {
    var store = try @import("engine").native_store_mod.Store.openReadOnly(a, state_file);
    defer store.close();
    return store.inspectInteger("SELECT count(*) FROM records WHERE jail='sshd';");
}

fn seedOneRecord(a: std.mem.Allocator, fx: *Fixture) !void {
    try writeConfig(&fx.h, &fx.p, .{});
    try fx.h.writeLine(failed_password);
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    var buf: [256]u8 = undefined;
    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < startup_timeout_ns) {
        const count = sshdRecordCount(a, fx.p.state_file) catch 0;
        if (count == 1) break;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    } else return error.TimedOut;
    try d.signal(posix.SIG.TERM);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
    try t.expectEqual(@as(i64, 1), try sshdRecordCount(a, fx.p.state_file));
}

test "lifecycle: a jail added to the configuration starts on the existing state" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try seedOneRecord(a, &fx);

    const second_log = try std.fmt.allocPrint(a, "{s}/second.log", .{fx.h.tmp_abs});
    defer a.free(second_log);
    (try std.Io.Dir.cwd().createFile(io, second_log, .{ .truncate = true })).close(io);
    try writeConfig(&fx.h, &fx.p, .{ .second_log = second_log });

    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    var buf: [256]u8 = undefined;
    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);
    const jails = try fx.h.sendCommand(.{ .list_jails = {} });
    defer a.free(jails);
    try t.expect(std.mem.indexOf(u8, jails, "\"name\":\"sshd\"") != null);
    try t.expect(std.mem.indexOf(u8, jails, "\"name\":\"sshd2\"") != null);
    try t.expectEqual(@as(i64, 1), try sshdRecordCount(a, fx.p.state_file));

    try d.signal(posix.SIG.TERM);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
    try t.expectEqual(@as(i64, 1), try sshdRecordCount(a, fx.p.state_file));
}

test "lifecycle: a changed ban time on an existing jail is refused at start with the retry generation mismatch" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    try seedOneRecord(a, &fx);
    try writeConfig(&fx.h, &fx.p, .{ .bantime = 120 });
    try expectRefusal(a, &fx, "RetryGenerationMismatch");
    try t.expectEqual(@as(i64, 1), try sshdRecordCount(a, fx.p.state_file));
}

fn jailObject(json: []const u8, name: []const u8) ![]const u8 {
    var key_buf: [64]u8 = undefined;
    const key = try std.fmt.bufPrint(&key_buf, "{{\"name\":\"{s}\"", .{name});
    const start = std.mem.indexOf(u8, json, key) orelse return error.MissingField;
    const end = std.mem.indexOfScalarPos(u8, json, start, '}') orelse return error.MissingField;
    return json[start .. end + 1];
}

fn jailDecisions(a: std.mem.Allocator, h: *harness.Harness, name: []const u8) !u32 {
    const jails = try h.sendCommand(.{ .list_jails = {} });
    defer a.free(jails);
    return harness.parseJsonUintField(try jailObject(jails, name), "decisions") orelse error.MissingField;
}

fn waitDecisionsAbove(a: std.mem.Allocator, h: *harness.Harness, name: []const u8, floor: u32) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < startup_timeout_ns) {
        if (try jailDecisions(a, h, name) > floor) return;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn jailDetectionCount(a: std.mem.Allocator, state_file: []const u8, comptime jail: []const u8) !i64 {
    var store = try @import("engine").native_store_mod.Store.openReadOnly(a, state_file);
    defer store.close();
    return store.inspectInteger("SELECT count(*) FROM record_detections WHERE pattern IS NOT NULL AND jail='" ++ jail ++ "';");
}

test "lifecycle: a restart-policy jail whose log is absent at start does not delay readiness or the other jail" {
    const a = t.allocator;
    var fx = try Fixture.init(a);
    defer fx.deinit(a);
    const second_log = try std.fmt.allocPrint(a, "{s}/second.log", .{fx.h.tmp_abs});
    defer a.free(second_log);
    const arrival_log = try std.fmt.allocPrint(a, "{s}/arrival.tmp", .{fx.h.tmp_abs});
    defer a.free(arrival_log);
    var buf: [256]u8 = undefined;

    try writeConfig(&fx.h, &fx.p, .{ .maxretry = 1, .second_log = second_log });
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = second_log, .data = "" });
    {
        var seed = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
        defer seed.deinit();
        try fx.h.waitForSocket(5_000);
        try waitReadyAfterAdmission(&fx.h, fx.rx);
        try fx.h.writeLine("Failed password for root from 203.0.113.7 port 22 ssh2");
        {
            var second_file = try std.Io.Dir.cwd().openFile(io, second_log, .{ .mode = .write_only });
            defer second_file.close(io);
            try second_file.writeStreamingAll(io, "Failed password for root from 203.0.113.8 port 22 ssh2\n");
        }
        var timer = try shared_module.clock.Timer.start();
        while (timer.read() < startup_timeout_ns) {
            const first = jailDetectionCount(a, fx.p.state_file, "sshd") catch 0;
            const second = jailDetectionCount(a, fx.p.state_file, "sshd2") catch 0;
            if (first == 1 and second == 1) break;
            shared_module.clock.sleep(25 * std.time.ns_per_ms);
        } else return error.TimedOut;
        try seed.signal(posix.SIG.TERM);
        try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
        try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try seed.waitBounded(10 * std.time.ns_per_s));
    }

    try std.Io.Dir.cwd().deleteFile(io, second_log);
    try writeConfig(&fx.h, &fx.p, .{ .maxretry = 1, .second_log = second_log, .second_extra = "on_truncation = \"restart\"" });
    var d = try Daemon.spawn(a, &fx.h, fx.p.notify, false);
    defer d.deinit();
    try fx.h.waitForSocket(5_000);
    try waitReadyAfterAdmission(&fx.h, fx.rx);

    {
        const jails = try fx.h.sendCommand(.{ .list_jails = {} });
        defer a.free(jails);
        const first = try jailObject(jails, "sshd");
        try t.expect(std.mem.indexOf(u8, first, "\"healthy\":true") != null);
        try t.expect(std.mem.indexOf(u8, first, "\"source_paused\":false") != null);
        const second = try jailObject(jails, "sshd2");
        try t.expect(std.mem.indexOf(u8, second, "\"source_paused\":false") != null);
        try t.expect(std.mem.indexOf(u8, second, "\"cause\":\"none\"") != null);
    }

    const first_floor = try jailDecisions(a, &fx.h, "sshd");
    try fx.h.writeLine("Failed password for root from 203.0.113.9 port 22 ssh2");
    try waitDecisionsAbove(a, &fx.h, "sshd", first_floor);

    const second_floor = try jailDecisions(a, &fx.h, "sshd2");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = arrival_log, .data = "Failed password for root from 203.0.113.10 port 22 ssh2\n" });
    try std.Io.Dir.cwd().rename(arrival_log, std.Io.Dir.cwd(), second_log, io);
    try waitDecisionsAbove(a, &fx.h, "sshd2", second_floor);
    try t.expectEqual(@as(i64, 2), try jailDetectionCount(a, fx.p.state_file, "sshd2"));
    {
        var store = try @import("engine").native_store_mod.Store.openReadOnly(a, fx.p.state_file);
        defer store.close();
        try t.expectEqual(@as(i64, 1), try store.inspectInteger("SELECT count(*) FROM continuity_loss_events WHERE reason=3;"));
        try t.expectEqual(@as(i64, 1), try store.inspectInteger("SELECT count(*) FROM continuity_loss_events;"));
    }
    const jails = try fx.h.sendCommand(.{ .list_jails = {} });
    defer a.free(jails);
    try t.expect(std.mem.indexOf(u8, try jailObject(jails, "sshd2"), "\"source_paused\":false") != null);

    try d.signal(posix.SIG.TERM);
    try fx.rx.expectNext(&buf, "STOPPING=1\n", 5 * std.time.ns_per_s);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try d.waitBounded(10 * std.time.ns_per_s));
}
