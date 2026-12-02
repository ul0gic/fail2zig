// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves the daemon refuses to start, with exit class, cause and no trace, on bad sockets, ports, configs, state and journals.
// Holds: Each refusal case asserts a literal exit class and cause text, and the cases that retain state compare its bytes before and after.

const std = @import("std");
const harness = @import("harness.zig");
const io = std.testing.io;
const shared = @import("shared");
const sys = @import("shared").sys;
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;

const testing = std.testing;

const daemon_path = "zig-out/bin/fail2zig";
const max_output_bytes: usize = 1 << 20;
const watchdog_timeout_ms: u64 = 10_000;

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

fn watchdog(pid: posix.pid_t, done: *std.atomic.Value(bool), timeout_ms: u64) void {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 10) {
        if (done.load(.acquire)) return;
        shared.clock.sleep(10 * std.time.ns_per_ms);
    }
    posix.kill(pid, posix.SIG.KILL) catch {};
}

const RunFault = enum {
    none,
    watchdog_start,
    output_collection,
    output_eof,
};

fn terminateAndReap(child: *std.process.Child) void {
    posix.kill(child.id.?, posix.SIG.KILL) catch {};
    _ = child.wait(io) catch {
        _ = sys.waitpid(child.id.?, 0);
        child.id = undefined;
        if (child.stdout) |*file| file.close(io);
        if (child.stderr) |*file| file.close(io);
        child.stdout = null;
        child.stderr = null;
    };
}

fn startWatchdog(pid: posix.pid_t, done: *std.atomic.Value(bool), timeout_ms: u64, fault: RunFault) !std.Thread {
    if (fault == .watchdog_start) return error.InjectedWatchdogStartFailure;
    return std.Thread.spawn(.{}, watchdog, .{ pid, done, timeout_ms });
}

fn waitForExitWithoutReaping(pid: posix.pid_t) !void {
    var info: linux.siginfo_t = undefined;
    while (true) switch (posix.errno(linux.waitid(.PID, pid, &info, linux.W.EXITED | linux.W.NOWAIT, null))) {
        .SUCCESS => return,
        .INTR => continue,
        else => |err| return posix.unexpectedErrno(err),
    };
}

fn collectChildOutput(
    child: *std.process.Child,
    a: std.mem.Allocator,
    out: *std.ArrayListUnmanaged(u8),
    err_out: *std.ArrayListUnmanaged(u8),
    fault: RunFault,
) !void {
    if (fault == .output_collection) return error.InjectedOutputCollectionFailure;
    if (fault == .output_eof) {
        child.stdout.?.close(io);
        child.stderr.?.close(io);
        child.stdout = null;
        child.stderr = null;
        return;
    }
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
    try out.appendSlice(a, multi_reader.reader(0).buffered());
    try err_out.appendSlice(a, multi_reader.reader(1).buffered());
}

fn runDaemonWithFault(
    a: std.mem.Allocator,
    argv: []const []const u8,
    fault: RunFault,
    timeout_ms: u64,
    spawned_pid: ?*posix.pid_t,
) !Run {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    var child_needs_reap = true;
    errdefer if (child_needs_reap) terminateAndReap(&child);
    if (spawned_pid) |pid| pid.* = child.id.?;

    var done = std.atomic.Value(bool).init(false);
    const guard = try startWatchdog(child.id.?, &done, timeout_ms, fault);
    var guard_running = true;
    defer if (guard_running) {
        done.store(true, .release);
        guard.join();
    };

    var out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer out.deinit(a);
    var err_out: std.ArrayListUnmanaged(u8) = .empty;
    errdefer err_out.deinit(a);
    try collectChildOutput(&child, a, &out, &err_out, fault);

    // Why: WNOWAIT observes the exit without reaping, so the PID stays reserved until the watchdog thread has joined.
    try waitForExitWithoutReaping(child.id.?);
    done.store(true, .release);
    guard.join();
    guard_running = false;
    const term = try child.wait(io);
    child_needs_reap = false;

    const stdout = try out.toOwnedSlice(a);
    errdefer a.free(stdout);
    const stderr = try err_out.toOwnedSlice(a);

    return .{
        .term = term,
        .stdout = stdout,
        .stderr = stderr,
    };
}

fn runDaemon(a: std.mem.Allocator, argv: []const []const u8) !Run {
    return runDaemonWithFault(a, argv, .none, watchdog_timeout_ms, null);
}

fn expectReaped(pid: posix.pid_t) !void {
    try testing.expectError(error.ProcessNotFound, posix.kill(pid, @fromBackingInt(0)));
}

fn expectFaultCleansUp(fault: RunFault, expected: anyerror) !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const sleep_path = "/usr/bin/sleep";
    std.Io.Dir.accessAbsolute(io, sleep_path, .{}) catch return error.SkipZigTest;

    var pid: posix.pid_t = undefined;
    var timer = try shared.clock.Timer.start();
    const result = runDaemonWithFault(
        testing.allocator,
        &.{ sleep_path, "30" },
        fault,
        watchdog_timeout_ms,
        &pid,
    );
    if (result) |run_value| {
        var run = run_value;
        run.deinit(testing.allocator);
        return error.ExpectedInjectedHarnessFailure;
    } else |err| try testing.expectEqual(expected, err);

    try testing.expect(timer.read() < 2 * std.time.ns_per_s);
    try expectReaped(pid);
}

test "startup harness reaps child on watchdog-start and output-collection failures" {
    try expectFaultCleansUp(.watchdog_start, error.InjectedWatchdogStartFailure);
    try expectFaultCleansUp(.output_collection, error.InjectedOutputCollectionFailure);
}

test "startup harness deadline covers EOF before child exit" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const sleep_path = "/usr/bin/sleep";
    std.Io.Dir.accessAbsolute(io, sleep_path, .{}) catch return error.SkipZigTest;

    var pid: posix.pid_t = undefined;
    var timer = try shared.clock.Timer.start();
    var run = try runDaemonWithFault(
        testing.allocator,
        &.{ sleep_path, "30" },
        .output_eof,
        200,
        &pid,
    );
    defer run.deinit(testing.allocator);

    try testing.expectEqual(std.process.Child.Term{ .signal = posix.SIG.KILL }, run.term);
    try testing.expect(timer.read() < 2 * std.time.ns_per_s);
    try expectReaped(pid);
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

fn lineOf(text: []const u8, needle: []const u8) ?usize {
    const pos = std.mem.indexOf(u8, text, needle) orelse return null;
    return 1 + std.mem.count(u8, text[0..pos], "\n");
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

fn expectFailClosed(run: *const Run) !void {
    try expectFailClosedClass(run, 1);
}

fn expectFailClosedClass(run: *const Run, class: u8) !void {
    try testing.expectEqual(@as(?u8, class), run.exitCode());
    try testing.expect(run.stderr.len > 0);
    if (hasErrorReturnTrace(run.stderr)) {
        std.debug.print("error return trace leaked on a fail-closed exit:\n{s}\n", .{run.stderr});
        return error.TestErrorReturnTraceLeaked;
    }
}

const Scenario = struct {
    a: std.mem.Allocator,
    tmp: std.testing.TmpDir,
    root: []const u8,
    config_path: []const u8,
    log_path: []const u8,
    metrics_port: u16,

    fn init(a: std.mem.Allocator) !Scenario {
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
            .metrics_port = port,
        };
    }

    fn deinit(self: *Scenario) void {
        self.a.free(self.log_path);
        self.a.free(self.config_path);
        self.a.free(self.root);
        self.tmp.cleanup();
        self.* = undefined;
    }

    fn writeConfig(self: *Scenario, socket_path: []const u8, source_line: []const u8, mode: posix.mode_t) ![]u8 {
        const state_path = try std.fmt.allocPrint(self.a, "{s}/state.bin", .{self.root});
        defer self.a.free(state_path);
        return self.writeConfigWithState(socket_path, source_line, mode, state_path);
    }

    fn writeConfigWithState(self: *Scenario, socket_path: []const u8, source_line: []const u8, mode: posix.mode_t, state_path: []const u8) ![]u8 {
        const text = try std.fmt.allocPrint(self.a,
            \\[global]
            \\socket_path = "{s}"
            \\state_file = "{s}"
            \\metrics_bind = "127.0.0.1"
            \\metrics_port = {d}
            \\memory_ceiling_mb = 64
            \\
            \\[defaults]
            \\banaction = "log-only"
            \\
            \\[jails.sshd]
            \\enabled = true
            \\filter = "sshd"
            \\timestamp = "undated"
            \\{s}
            \\logpath = ["{s}"]
            \\
        , .{ socket_path, state_path, self.metrics_port, source_line, self.log_path });
        errdefer self.a.free(text);

        var f = try std.Io.Dir.cwd().createFile(io, self.config_path, .{ .truncate = true, .permissions = .fromMode(0o640) });
        defer f.close(io);
        try f.writeStreamingAll(io, text);
        try f.setPermissions(io, .fromMode(mode));
        return text;
    }

    fn defaultSocketPath(self: *Scenario) ![]u8 {
        return std.fmt.allocPrint(self.a, "{s}/sock/fail2zig.sock", .{self.root});
    }

    fn run(self: *Scenario) !Run {
        const argv = [_][]const u8{ daemon_path, "--foreground", "--config", self.config_path };
        return runDaemon(self.a, &argv);
    }
};

test "integration: fail-closed (a) socket dir with a missing parent exits 1 naming the dir, no trace" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    const sock = try std.fmt.allocPrint(a, "{s}/missing/deeper/fail2zig.sock", .{s.root});
    defer a.free(sock);
    const text = try s.writeConfig(sock, "source = \"file\"", 0o640);
    defer a.free(text);

    var r = try s.run();
    defer r.deinit(a);

    try expectFailClosed(&r);
    try expectContains(r.stderr, "socket");
    const missing_dir = try std.fmt.allocPrint(a, "{s}/missing/deeper", .{s.root});
    defer a.free(missing_dir);
    try expectContains(r.stderr, missing_dir);
}

test "integration: fail-closed (b) metrics port already bound exits 1 with a cause, no trace" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    const text = try s.writeConfig(sock, "source = \"file\"", 0o640);
    defer a.free(text);

    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
    var holder = try addr.listen(io, .{ .reuse_address = true });
    defer holder.deinit(io);

    var r = try s.run();
    defer r.deinit(a);

    try expectFailClosed(&r);

    const http_cause = try std.fmt.allocPrint(a, "native: HTTP listener 127.0.0.1:{d}: AddressInUse", .{s.metrics_port});
    defer a.free(http_cause);
    try expectContains(r.stderr, http_cause);
}

test "integration: fail-closed (c) world-writable config exits 2 naming the mode and the fix, no trace" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    const text = try s.writeConfig(sock, "source = \"file\"", 0o666);
    defer a.free(text);

    var r = try s.run();
    defer r.deinit(a);

    try expectFailClosedClass(&r, 2);
    try expectContains(r.stderr, s.config_path);
    try expectContains(r.stderr, "world-writable (mode 0666)");
    try expectContains(r.stderr, "refusing to start");
    try expectContains(r.stderr, "chmod 0640");
}

test "integration: fail-closed (c') group-writable config with a non-root group is refused, 0640 is not" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    const sock = try s.defaultSocketPath();
    defer a.free(sock);

    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
    var holder = try addr.listen(io, .{ .reuse_address = true });
    defer holder.deinit(io);

    {
        const text = try s.writeConfig(sock, "source = \"file\"", 0o660);
        defer a.free(text);
        const f = try std.Io.Dir.cwd().openFile(io, s.config_path, .{});
        const st = try sys.fstat(f.handle);
        f.close(io);

        var r = try s.run();
        defer r.deinit(a);
        try expectFailClosedClass(&r, 2);
        if (st.gid != 0) {
            try expectContains(r.stderr, "non-root group (mode 0660)");
            try expectContains(r.stderr, "refusing to start");
            try expectContains(r.stderr, "chmod 0640");
        } else {
            try expectNotContains(r.stderr, "mode 0660");
        }
    }

    {
        const text = try s.writeConfig(sock, "source = \"file\"", 0o640);
        defer a.free(text);
        var r = try s.run();
        defer r.deinit(a);
        try expectNotContains(r.stderr, "world-writable");
        try expectNotContains(r.stderr, "non-root group");
        try expectNotContains(r.stderr, "chmod 0640");
    }
}

test "integration: fail-closed (d) backend = \"bogus\" exits 2 with path:line:col, key and section, no trace" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();

    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    const text = try s.writeConfig(sock, "backend = \"bogus\"", 0o640);
    defer a.free(text);
    const line = lineOf(text, "backend = \"bogus\"") orelse return error.TestBadFixture;

    var r = try s.run();
    defer r.deinit(a);

    try expectFailClosedClass(&r, 2);
    const position = try std.fmt.allocPrint(a, "config: {s}:{d}:11: InvalidValue", .{ s.config_path, line });
    defer a.free(position);
    try expectContains(r.stderr, position);
    try expectContains(r.stderr, "(key 'backend' in [jails.sshd])");
}

fn expectStorageRefusal(r: *const Run, socket_path: []const u8) !void {
    try expectFailClosed(r);
    try expectContains(r.stderr, "refusing to start");
    try expectNotContains(r.stderr, "firewall backend:");
    try expectNotContains(r.stderr, "scaffold installed");
    try expectNotContains(r.stderr, "no usable backend");
    try expectNotContains(r.stderr, "http:");
    try expectNotContains(r.stderr, "native: HTTP listener");
    try testing.expectError(error.FileNotFound, std.Io.Dir.cwd().access(io, socket_path, .{}));
}

test "integration: persistence missing parent refuses startup before backend and listeners" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    const state_path = try std.fmt.allocPrint(a, "{s}/missing/state.bin", .{s.root});
    defer a.free(state_path);
    const text = try s.writeConfigWithState(sock, "source = \"file\"", 0o640, state_path);
    defer a.free(text);
    var r = try s.run();
    defer r.deinit(a);
    try expectStorageRefusal(&r, sock);
    try expectContains(r.stderr, state_path);
    try expectContains(r.stderr, "native: path admission");
    try expectContains(r.stderr, "FileNotFound");
}

test "integration: legacy state format refuses before SQLite and preserves saved bytes" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    const text = try s.writeConfig(sock, "source = \"file\"", 0o640);
    defer a.free(text);
    {
        const file = try s.tmp.dir.createFile(io, "state.bin", .{ .permissions = .fromMode(0o600) });
        defer file.close(io);
        try file.writeStreamingAll(io, "F2ZS\x04retained legacy bytes");
    }
    try s.tmp.dir.createDir(io, "state.bin.tmp", .fromMode(0o755));
    var r = try s.run();
    defer r.deinit(a);
    try expectStorageRefusal(&r, sock);
    try expectContains(r.stderr, "native: state authority");
    try expectContains(r.stderr, "NativeStateMigrationRequired");
    var retained_sidecar = try s.tmp.dir.openDir(io, "state.bin.tmp", .{});
    retained_sidecar.close(io);
    const saved = try s.tmp.dir.readFileAlloc(io, "state.bin", a, .limited(100));
    defer a.free(saved);
    try testing.expectEqualStrings("F2ZS\x04retained legacy bytes", saved);
}

test "integration: unwritable persistence refuses startup then advances after repair" {
    // Why: uid 0 bypasses directory permission bits, so this case would not see the refusal and skips.
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest;
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const sock = try s.defaultSocketPath();
    defer a.free(sock);
    try s.tmp.dir.createDir(io, "storage", .fromMode(0o755));
    var storage = try s.tmp.dir.openDir(io, "storage", .{ .iterate = true });
    defer storage.close(io);
    const state_path = try std.fmt.allocPrint(a, "{s}/storage/state.bin", .{s.root});
    defer a.free(state_path);
    const text = try s.writeConfigWithState(sock, "source = \"file\"", 0o640, state_path);
    defer a.free(text);
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
    var holder = try addr.listen(io, .{ .reuse_address = true });
    defer holder.deinit(io);
    try sys.fchmod(storage.handle, 0o500);
    defer sys.fchmod(storage.handle, 0o700) catch {};
    {
        var r = try s.run();
        defer r.deinit(a);
        try expectStorageRefusal(&r, sock);
        try expectContains(r.stderr, "native: state authority");
        try expectContains(r.stderr, state_path);
        try expectContains(r.stderr, "AccessDenied");
    }
    try sys.fchmod(storage.handle, 0o700);
    var repaired = try s.run();
    defer repaired.deinit(a);
    try expectFailClosed(&repaired);
    try expectContains(repaired.stderr, "native: HTTP listener");
    try expectNotContains(repaired.stderr, "startup check");
}

test "integration: state admission identifies foreign and unsupported databases without changing bytes" {
    const a = testing.allocator;
    // Why: SQLite header offset 68 is the application id and offset 60 the user version (sqlite.org/fileformat2.html).
    const cases = .{
        .{ @as(u64, 68), @as(u32, 0x12345678), "ForeignDatabase" },
        .{ @as(u64, 60), @as(u32, 0x7fffffff), "UnsupportedSchema" },
    };
    inline for (cases) |case| {
        var s = try Scenario.init(a);
        defer s.deinit();
        const sock = try s.defaultSocketPath();
        defer a.free(sock);
        const text = try s.writeConfig(sock, "source = \"file\"", 0o640);
        defer a.free(text);
        const address = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
        var holder = try address.listen(io, .{ .reuse_address = true });
        defer holder.deinit(io);
        var initial = try s.run();
        defer initial.deinit(a);
        try expectFailClosed(&initial);
        try expectContains(initial.stderr, "native: HTTP listener");
        {
            const file = try s.tmp.dir.openFile(io, "state.bin", .{ .mode = .read_write });
            defer file.close(io);
            var value: [4]u8 = undefined;
            std.mem.writeInt(u32, &value, case[1], .big);
            try file.writePositionalAll(io, &value, case[0]);
        }
        const before = try s.tmp.dir.readFileAlloc(io, "state.bin", a, .limited(32 * 1024 * 1024));
        defer a.free(before);
        var refused = try s.run();
        defer refused.deinit(a);
        try expectStorageRefusal(&refused, sock);
        try expectContains(refused.stderr, "state installation snapshot failed");
        try expectContains(refused.stderr, case[2]);
        try expectContains(refused.stderr, "stage=schema_validation");
        try expectContains(refused.stderr, "posix_cause=none; sqlite_code=null");
        try expectNotContains(refused.stderr, "delete");
        const after = try s.tmp.dir.readFileAlloc(io, "state.bin", a, .limited(32 * 1024 * 1024));
        defer a.free(after);
        try testing.expectEqualSlices(u8, before, after);
    }
}

test "integration: fail-closed helper: trace detector matches Zig frame lines and nothing else" {
    try testing.expect(hasErrorReturnTrace("error: AddressInUse\n/x/main.zig:3:23: 0x10ddf13 in main (fail2zig)\n"));
    try testing.expect(hasErrorReturnTrace("... error return trace ..."));
    try testing.expect(!hasErrorReturnTrace("error: http: init on 127.0.0.1:9100 failed: AddressInUse\n"));
    try testing.expect(!hasErrorReturnTrace("config: /etc/fail2zig/config.toml:37:1: UnknownKey (key 'x' in [global])\n"));
    try testing.expect(!hasErrorReturnTrace("0x in nothing"));
}

fn writeJournalProfileConfig(s: *Scenario, source: []const u8, profile: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, s.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\socket_path = "{s}/control.sock"
        \\state_file = "{s}/state.bin"
        \\metrics_bind = "127.0.0.1"
        \\metrics_port = {d}
        \\[defaults]
        \\enforce = false
        \\[jails.sshd]
        \\enabled = true
        \\filter = "sshd"
        \\{s}
        \\{s}
        \\
    , .{ s.root, s.root, s.metrics_port, source, profile });
}

fn requireJournalProfileHost() !void {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_][]const u8{ "/usr/bin/true", "/usr/bin/false", "/usr/bin/journalctl" }) |path| {
        var file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch |err| switch (err) {
            error.FileNotFound => return error.SkipZigTest,
            else => return err,
        };
        defer file.close(io);
        const stat = try sys.fstat(file.handle);
        try testing.expect(posix.S.ISREG(stat.mode));
        try testing.expectEqual(@as(u32, 0), stat.uid);
        try testing.expect(stat.mode & 0o022 == 0 and stat.mode & 0o111 != 0);
    }
}

test "integration: journal profile omitted auto and explicit sources pass source admission" {
    try requireJournalProfileHost();
    std.Io.Dir.accessAbsolute(io, "/usr/sbin/sshd", .{}) catch return error.SkipZigTest;
    const a = testing.allocator;
    for ([_][]const u8{ "", "source = \"journald\"" }) |source| {
        var s = try Scenario.init(a);
        defer s.deinit();
        const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
        var holder = try addr.listen(io, .{ .reuse_address = true });
        defer holder.deinit(io);
        try writeJournalProfileConfig(&s, source, "");
        var validation = try runDaemon(a, &.{ daemon_path, "--config", s.config_path, "--validate-config" });
        defer validation.deinit(a);
        try testing.expectEqual(@as(?u8, 0), validation.exitCode());
        var run = try s.run();
        defer run.deinit(a);
        try expectFailClosed(&run);
        try expectContains(run.stderr, "native: HTTP listener");
        try expectContains(run.stderr, "AddressInUse");
        try expectNotContains(run.stderr, "InvalidJournalExecutables");
        try s.tmp.dir.access(io, "state.bin", .{});
        try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "control.sock", .{}));
    }
}

test "integration: journal profile explicit empty missing duplicate and excessive lists refuse before state creation" {
    try requireJournalProfileHost();
    const a = testing.allocator;
    const cases = [_]struct { value: []const u8, cause: []const u8 }{
        .{ .value = "[]", .cause = "InvalidJournalExecutables" },
        .{ .value = "[\"/usr/bin/true\", \"/usr/bin/true\"]", .cause = "DuplicateJournalExecutable" },
        .{ .value = "[\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\",\"/usr/bin/true\"]", .cause = "InvalidJournalExecutables" },
    };
    for (cases) |case| {
        var s = try Scenario.init(a);
        defer s.deinit();
        const setting = try std.fmt.allocPrint(a, "journal_executables = {s}", .{case.value});
        defer a.free(setting);
        try writeJournalProfileConfig(&s, "source = \"journald\"", setting);
        var run = try s.run();
        defer run.deinit(a);
        try expectFailClosed(&run);
        try expectContains(run.stderr, case.cause);
        try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "state.bin", .{}));
    }
    var s = try Scenario.init(a);
    defer s.deinit();
    const setting = try std.fmt.allocPrint(a, "journal_executables = [\"{s}/missing-sshd\"]", .{s.root});
    defer a.free(setting);
    try writeJournalProfileConfig(&s, "source = \"journald\"", setting);
    var run = try s.run();
    defer run.deinit(a);
    try expectFailClosed(&run);
    try expectContains(run.stderr, "FileNotFound");
    try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "state.bin", .{}));
}

test "integration: journal profile custom rules cannot inherit automatic SSH trust" {
    try requireJournalProfileHost();
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const rule =
        \\{"id":"login","source":"application","format":"json","subject":"peer","subject_kind":"ip","conditions":[{"field":"result","text":"denied"}]}
    ;
    try s.tmp.dir.writeFile(io, .{ .sub_path = "rule.json", .data = rule, .flags = .{ .permissions = .fromMode(0o600) } });
    const setting = try std.fmt.allocPrint(a, "rule_files = [\"{s}/rule.json\"]", .{s.root});
    defer a.free(setting);
    try writeJournalProfileConfig(&s, "source = \"journald\"", setting);
    var run = try s.run();
    defer run.deinit(a);
    try expectFailClosed(&run);
    try expectContains(run.stderr, "InvalidJournalExecutables");
    try expectContains(run.stderr, "nonempty explicit profile");
    try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "state.bin", .{}));
}

test "integration: journal profile refuses unsafe file and directory origins" {
    try requireJournalProfileHost();
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const setting = try std.fmt.allocPrint(a, "journal_executables = [\"{s}/origin\"]", .{s.root});
    defer a.free(setting);
    try writeJournalProfileConfig(&s, "source = \"journald\"", setting);
    for ([_]posix.mode_t{ 0o777, 0o644 }) |mode| {
        var file = try s.tmp.dir.createFile(io, "origin", .{});
        try file.setPermissions(io, .fromMode(mode));
        file.close(io);
        var run = try s.run();
        defer run.deinit(a);
        try expectFailClosed(&run);
        try expectContains(run.stderr, "UnqualifiedJournalExecutable");
        try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "state.bin", .{}));
    }
    try s.tmp.dir.deleteFile(io, "origin");
    try s.tmp.dir.createDir(io, "origin", .fromMode(0o755));
    var run = try s.run();
    defer run.deinit(a);
    try expectFailClosed(&run);
    try expectContains(run.stderr, "UnqualifiedJournalExecutable");
    try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, "state.bin", .{}));
}

fn expectJournalStateClosed(s: *Scenario) !void {
    for ([_][]const u8{ "state.bin-wal", "state.bin-shm", "state.bin-journal" }) |name|
        try testing.expectError(error.FileNotFound, s.tmp.dir.access(io, name, .{}));
}

test "integration: journal profile changed ordering refuses while retaining database contents" {
    try requireJournalProfileHost();
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    const addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", s.metrics_port);
    var holder = try addr.listen(io, .{ .reuse_address = true });
    defer holder.deinit(io);
    const original = "journal_executables = [\"/usr/bin/true\", \"/usr/bin/false\"]";
    try writeJournalProfileConfig(&s, "source = \"journald\"", original);
    {
        var run = try s.run();
        defer run.deinit(a);
        try expectFailClosed(&run);
        try expectContains(run.stderr, "native: HTTP listener");
        try expectContains(run.stderr, "AddressInUse");
    }
    try expectJournalStateClosed(&s);
    const before = try s.tmp.dir.readFileAlloc(io, "state.bin", a, .limited(16 * 1024 * 1024));
    defer a.free(before);
    try writeJournalProfileConfig(&s, "source = \"journald\"", "journal_executables = [\"/usr/bin/false\", \"/usr/bin/true\"]");
    {
        var run = try s.run();
        defer run.deinit(a);
        try expectFailClosed(&run);
        try expectContains(run.stderr, "RetryGenerationMismatch");
    }
    try expectJournalStateClosed(&s);
    const after = try s.tmp.dir.readFileAlloc(io, "state.bin", a, .limited(16 * 1024 * 1024));
    defer a.free(after);
    try testing.expect(before.len >= 100);
    try testing.expectEqual(before.len, after.len);
    // Why: SQLite may advance the change counter at offset 24 and its copy at offset 92, so they are compared as a pair, not byte for byte.
    try testing.expectEqualSlices(u8, before[24..28], before[92..96]);
    try testing.expectEqualSlices(u8, after[24..28], after[92..96]);
    try testing.expectEqualSlices(u8, before[0..24], after[0..24]);
    try testing.expectEqualSlices(u8, before[28..92], after[28..92]);
    try testing.expectEqualSlices(u8, before[96..], after[96..]);
    try writeJournalProfileConfig(&s, "source = \"journald\"", original);
    var restored = try s.run();
    defer restored.deinit(a);
    try expectFailClosed(&restored);
    try expectContains(restored.stderr, "native: HTTP listener");
    try expectContains(restored.stderr, "AddressInUse");
    try expectNotContains(restored.stderr, "RetryGenerationMismatch");
}

fn writeFileLogConfig(s: *Scenario) !void {
    var file = try std.Io.Dir.cwd().createFile(io, s.config_path, .{ .truncate = true, .permissions = .fromMode(0o640) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\socket_path = "{s}/sock/fail2zig.sock"
        \\state_file = "{s}/state.bin"
        \\metrics_enabled = false
        \\memory_ceiling_mb = 64
        \\log_target = "{s}/daemon.log"
        \\[defaults]
        \\enforce = false
        \\[jails.sshd]
        \\enabled = true
        \\filter = "sshd"
        \\timestamp = "undated"
        \\source = "file"
        \\logpath = ["{s}"]
        \\
    , .{ s.root, s.root, s.root, s.log_path });
    try file.setPermissions(io, .fromMode(0o640));
}

fn spawnDaemon(s: *Scenario, env: ?*const std.process.Environ.Map) !std.process.Child {
    const argv = [_][]const u8{ daemon_path, "--foreground", "--config", s.config_path };
    const child = try std.process.spawn(io, .{
        .argv = &argv,
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .environ_map = env,
    });
    return child;
}

fn stopDaemon(child: *std.process.Child) !void {
    try posix.kill(child.id.?, posix.SIG.TERM);
    const term = try child.wait(io);
    try testing.expectEqual(std.process.Child.Term{ .exited = 0 }, term);
}

fn waitForFileText(dir: std.Io.Dir, name: []const u8, needle: []const u8, timeout_ms: u64) !void {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 50) {
        const text = dir.readFileAlloc(io, name, testing.allocator, .limited(max_output_bytes)) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (text) |bytes| {
            defer testing.allocator.free(bytes);
            if (std.mem.indexOf(u8, bytes, needle) != null) return;
        }
        shared.clock.sleep(50 * std.time.ns_per_ms);
    }
    return error.TestExpectedTextMissing;
}

test "integration: a refused source at startup is paused and the daemon stays up with its cause in a file log target" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    try writeFileLogConfig(&s);
    {
        var child = try spawnDaemon(&s, null);
        errdefer terminateAndReap(&child);
        try waitForFileText(s.tmp.dir, "daemon.log", "native: ready", watchdog_timeout_ms);
        var log = try std.Io.Dir.cwd().openFile(io, s.log_path, .{ .mode = .write_only });
        defer log.close(io);
        var log_writer = log.writer(io, &.{});
        try log_writer.seekTo(try log.length(io));
        for (1..4) |i| try log_writer.interface.print("sshd[123]: Failed password for root from 203.0.113.{d} port 22 ssh2\n", .{i});
        shared.clock.sleep(2 * std.time.ns_per_s);
        try stopDaemon(&child);
    }
    try s.tmp.dir.writeFile(io, .{ .sub_path = "auth.log", .data = "" });
    try s.tmp.dir.writeFile(io, .{ .sub_path = "daemon.log", .data = "" });
    {
        var child = try spawnDaemon(&s, null);
        errdefer terminateAndReap(&child);
        try waitForFileText(s.tmp.dir, "daemon.log", "paused at startup: ResumeLost", watchdog_timeout_ms);
        try waitForFileText(s.tmp.dir, "daemon.log", "native: ready", watchdog_timeout_ms);
        try stopDaemon(&child);
    }
    const logged = try s.tmp.dir.readFileAlloc(io, "daemon.log", a, .limited(max_output_bytes));
    defer a.free(logged);
    try expectNotContains(logged, "native: startup recovery failed: ");
    try expectNotContains(logged, "refusing to start");
}

const NotifyReceiver = struct {
    fd: posix.fd_t,

    fn bind(path: []const u8) !NotifyReceiver {
        const fd = try sys.socket(posix.AF.UNIX, posix.SOCK.DGRAM | posix.SOCK.CLOEXEC, 0);
        errdefer sys.close(fd);
        var addr: posix.sockaddr.un = .{ .family = posix.AF.UNIX, .path = @splat(0) };
        if (path.len >= addr.path.len) return error.NameTooLong;
        @memcpy(addr.path[0..path.len], path);
        try sys.bind(fd, @ptrCast(&addr), @intCast(@sizeOf(posix.sockaddr.un) - addr.path.len + path.len));
        return .{ .fd = fd };
    }

    fn recv(self: NotifyReceiver, buf: []u8, timeout_ms: i32) !?[]const u8 {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        if (try posix.poll(&fds, timeout_ms) == 0) return null;
        const n = try sys.recv(self.fd, buf, 0);
        return buf[0..n];
    }
};

fn extensionUsec(message: []const u8) !?u64 {
    const key = "EXTEND_TIMEOUT_USEC=";
    if (!std.mem.startsWith(u8, message, key)) return null;
    const end = std.mem.indexOfScalar(u8, message, '\n') orelse return error.TestMalformedNotify;
    return try std.fmt.parseInt(u64, message[key.len..end], 10);
}

test "integration: startup notify extends the deadline through construction and sends READY once at readiness" {
    const a = testing.allocator;
    var s = try Scenario.init(a);
    defer s.deinit();
    try writeFileLogConfig(&s);
    const socket_path = try std.fmt.allocPrint(a, "{s}/notify", .{s.root});
    defer a.free(socket_path);
    const rx = try NotifyReceiver.bind(socket_path);
    defer sys.close(rx.fd);
    var env = try std.testing.environ.createMap(a);
    defer env.deinit();
    try env.put("NOTIFY_SOCKET", socket_path);

    var messages = std.array_list.Managed([]u8).init(a);
    defer {
        for (messages.items) |message| a.free(message);
        messages.deinit();
    }
    var child = try spawnDaemon(&s, &env);
    {
        errdefer terminateAndReap(&child);
        var buf: [600]u8 = undefined;
        var ready = false;
        var waited: u64 = 0;
        while (!ready and waited < watchdog_timeout_ms) : (waited += 100) {
            const message = try rx.recv(&buf, 100) orelse continue;
            try messages.append(try a.dupe(u8, message));
            ready = std.mem.eql(u8, message, "READY=1\n");
        }
        try testing.expect(ready);
        try stopDaemon(&child);
        while (try rx.recv(&buf, 0)) |message| try messages.append(try a.dupe(u8, message));
    }

    try testing.expect(try extensionUsec(messages.items[0]) != null);
    try expectContains(messages.items[0], "STATUS=admission 0\n");
    const phases = [_][]const u8{ "STATUS=admission", "STATUS=schema", "STATUS=maintenance validation", "STATUS=recovery" };
    var next_phase: usize = 0;
    var ready_index: ?usize = null;
    for (messages.items, 0..) |message, i| {
        if (try extensionUsec(message)) |usec| {
            try testing.expect(ready_index == null);
            try testing.expect(usec > 0 and usec <= 30 * std.time.us_per_s);
            if (next_phase < phases.len and std.mem.indexOf(u8, message, phases[next_phase]) != null) next_phase += 1;
        } else if (std.mem.eql(u8, message, "READY=1\n")) {
            try testing.expectEqual(@as(?usize, null), ready_index);
            ready_index = i;
        }
    }
    try testing.expectEqual(phases.len, next_phase);
    try testing.expect(ready_index.? > 0);
    const logged = try s.tmp.dir.readFileAlloc(io, "daemon.log", a, .limited(max_output_bytes));
    defer a.free(logged);
    try expectContains(logged, "native: ready; all readiness components verified");
}
