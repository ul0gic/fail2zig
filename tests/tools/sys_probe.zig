// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves the shared system-call and clock modules on a real kernel: files, sockets, epoll, timers, a child process and SQLite.
// Holds: Exits 0 only when every check passed; on a compiler that still has std.posix it also requires both to give identical results.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const clock = shared.clock;
const posix = std.posix;
const linux = std.os.linux;

extern fn sqlite3_open(path: [*:0]const u8, db: *?*anyopaque) c_int;
extern fn sqlite3_exec(db: *anyopaque, sql: [*:0]const u8, callback: ?*anyopaque, context: ?*anyopaque, message: ?*anyopaque) c_int;
extern fn sqlite3_close(db: *anyopaque) c_int;

var checks: u32 = 0;
var failures: u32 = 0;

fn say(comptime format: []const u8, args: anytype) void {
    var buffer: [512]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, format ++ "\n", args) catch return;
    _ = sys.write(1, text) catch {};
}

fn check(name: []const u8, passed: bool) void {
    checks += 1;
    if (passed) {
        say("ok {s}", .{name});
    } else {
        failures += 1;
        say("FAIL {s}", .{name});
    }
}

fn path(buffer: []u8, dir: []const u8, name: []const u8) [:0]const u8 {
    const text = std.fmt.bufPrint(buffer[0 .. buffer.len - 1], "{s}/{s}", .{ dir, name }) catch unreachable;
    buffer[text.len] = 0;
    return buffer[0..text.len :0];
}

fn unixAddress(text: []const u8) linux.sockaddr.un {
    var address: linux.sockaddr.un = .{ .path = undefined };
    @memset(&address.path, 0);
    @memcpy(address.path[0..text.len], text);
    return address;
}

fn files(dir: []const u8) void {
    var a_buffer: [256]u8 = undefined;
    var b_buffer: [256]u8 = undefined;
    const a = path(&a_buffer, dir, "a");
    const b = path(&b_buffer, dir, "b");

    check("open missing", if (sys.open(a, .{ .ACCMODE = .RDONLY }, 0)) |_| false else |err| err == error.FileNotFound);
    const fd = sys.open(a, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true }, 0o600) catch {
        check("open create", false);
        return;
    };
    check("open create", true);
    check("open exclusive", if (sys.openZ(a, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true }, 0o600)) |_| false else |err| err == error.PathAlreadyExists);
    check("write", if (sys.write(fd, "hello")) |n| n == 5 else |_| false);
    check("fsync", if (sys.fsync(fd)) |_| true else |_| false);
    check("fstat", if (sys.fstat(fd)) |st| st.size == 5 and (st.mode & 0o777) == 0o600 else |_| false);
    check("fchmod", if (sys.fchmod(fd, 0o640)) |_| true else |_| false);
    check("fstatat", if (sys.fstatat(posix.AT.FDCWD, a, 0)) |st| (st.mode & 0o777) == 0o640 else |_| false);
    check("fstatat missing", if (sys.fstatat(posix.AT.FDCWD, b, 0)) |_| false else |err| err == error.FileNotFound);
    check("fchmodat", if (sys.fchmodat(posix.AT.FDCWD, a, 0o600, 0)) |_| true else |_| false);
    check("fcntl", if (sys.fcntl(fd, posix.F.GETFD, 0)) |flags| (flags & posix.FD_CLOEXEC) != 0 else |_| false);
    check("isatty", !sys.isatty(fd));
    check("access", if (sys.access(a, posix.F_OK)) |_| true else |_| false);
    check("access missing", if (sys.access(b, posix.F_OK)) |_| false else |err| err == error.FileNotFound);
    check("link", if (sys.linkZ(a, b)) |_| true else |_| false);
    check("link exists", if (sys.linkZ(a, b)) |_| false else |err| err == error.PathAlreadyExists);
    check("unlink", if (sys.unlinkZ(a)) |_| true else |_| false);
    check("unlink missing", if (sys.unlinkZ(a)) |_| false else |err| err == error.FileNotFound);
    check("rename", if (sys.renameZ(b, a)) |_| true else |_| false);
    var link_buffer: [512]u8 = undefined;
    check("readlinkat", if (sys.readlinkat(posix.AT.FDCWD, "/proc/self/exe", &link_buffer)) |target| target.len > 0 else |_| false);
    check("write closed", blk: {
        const other = sys.open(a, .{ .ACCMODE = .RDONLY }, 0) catch break :blk false;
        defer sys.close(other);
        break :blk if (sys.write(other, "x")) |_| false else |err| err == error.NotOpenForWriting;
    });
    sys.close(fd);
    sys.unlinkZ(a) catch {};
    check("getenv", sys.getenv("F2Z_PROBE_DIR") != null and sys.getenv("F2Z_PROBE_ABSENT") == null);
}

fn sockets(dir: []const u8) void {
    var s_buffer: [256]u8 = undefined;
    const socket_path = path(&s_buffer, dir, "s");
    const address = unixAddress(socket_path);
    const length: posix.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + socket_path.len + 1);

    const refused = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch {
        check("socket", false);
        return;
    };
    check("socket", true);
    check("connect missing", if (sys.connect(refused, @ptrCast(&address), length)) |_| false else |err| err == error.FileNotFound);
    sys.close(refused);

    const server = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch return;
    defer sys.close(server);
    check("bind", if (sys.bind(server, @ptrCast(&address), length)) |_| true else |_| false);
    check("bind in use", blk: {
        const second = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch break :blk false;
        defer sys.close(second);
        break :blk if (sys.bind(second, @ptrCast(&address), length)) |_| false else |err| err == error.AddressInUse;
    });
    check("connect not listening", blk: {
        const early = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch break :blk false;
        defer sys.close(early);
        break :blk if (sys.connect(early, @ptrCast(&address), length)) |_| false else |err| err == error.ConnectionRefused;
    });
    check("listen", if (sys.listen(server, 4)) |_| true else |_| false);
    var bound: linux.sockaddr.un = undefined;
    var bound_length: posix.socklen_t = @sizeOf(linux.sockaddr.un);
    check("getsockname", if (sys.getsockname(server, @ptrCast(&bound), &bound_length)) |_| bound.family == posix.AF.UNIX else |_| false);

    const client = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM | posix.SOCK.CLOEXEC, 0) catch return;
    defer sys.close(client);
    check("connect", if (sys.connect(client, @ptrCast(&address), length)) |_| true else |_| false);
    check("getsockoptError", if (sys.getsockoptError(client)) |_| true else |_| false);
    const peer = sys.accept(server, null, null, posix.SOCK.CLOEXEC) catch {
        check("accept", false);
        return;
    };
    defer sys.close(peer);
    check("accept", true);
    check("send", if (sys.send(client, "ping", 0)) |n| n == 4 else |_| false);
    var buffer: [16]u8 = undefined;
    check("recv", if (sys.recv(peer, &buffer, 0)) |n| std.mem.eql(u8, buffer[0..n], "ping") else |_| false);
    check("sendto", if (sys.sendto(peer, "pong", 0, null, 0)) |n| n == 4 else |_| false);
    check("recvfrom", if (sys.recvfrom(client, &buffer, 0, null, null)) |n| std.mem.eql(u8, buffer[0..n], "pong") else |_| false);
    check("recv would block", blk: {
        const flags = sys.fcntl(client, posix.F.GETFL, 0) catch break :blk false;
        const nonblock: usize = @as(u32, @bitCast(posix.O{ .NONBLOCK = true }));
        _ = sys.fcntl(client, posix.F.SETFL, flags | nonblock) catch break :blk false;
        break :blk if (sys.recv(client, &buffer, 0)) |_| false else |err| err == error.WouldBlock;
    });
    sys.unlinkZ(socket_path) catch {};
}

fn events() void {
    const epoll = sys.epoll_create1(linux.EPOLL.CLOEXEC) catch {
        check("epoll_create1", false);
        return;
    };
    defer sys.close(epoll);
    check("epoll_create1", true);
    const wake = sys.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK) catch {
        check("eventfd", false);
        return;
    };
    defer sys.close(wake);
    check("eventfd", true);
    var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .fd = wake } };
    check("epoll_ctl add", if (sys.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, wake, &event)) |_| true else |_| false);
    check("epoll_ctl add twice", if (sys.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, wake, &event)) |_| false else |err| err == error.FileDescriptorAlreadyPresentInSet);
    var ready: [4]linux.epoll_event = undefined;
    check("epoll_wait idle", sys.epoll_wait(epoll, &ready, 0) == 0);
    const one: u64 = 1;
    check("eventfd write", if (sys.write(wake, std.mem.asBytes(&one))) |n| n == 8 else |_| false);
    check("epoll_wait ready", sys.epoll_wait(epoll, &ready, 1000) == 1 and ready[0].data.fd == wake);
    check("epoll_ctl del", if (sys.epoll_ctl(epoll, linux.EPOLL.CTL_DEL, wake, null)) |_| true else |_| false);
    check("epoll_ctl del twice", if (sys.epoll_ctl(epoll, linux.EPOLL.CTL_DEL, wake, null)) |_| false else |err| err == error.FileDescriptorNotRegistered);

    const timer = sys.timerfd_create(.MONOTONIC, .{ .CLOEXEC = true }) catch {
        check("timerfd_create", false);
        return;
    };
    defer sys.close(timer);
    check("timerfd_create", true);
    const spec: linux.itimerspec = .{ .it_interval = .{ .sec = 0, .nsec = 0 }, .it_value = .{ .sec = 0, .nsec = 5 * std.time.ns_per_ms } };
    check("timerfd_settime", if (sys.timerfd_settime(timer, .{}, &spec, null)) |_| true else |_| false);
    var timer_event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .fd = timer } };
    sys.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, timer, &timer_event) catch {};
    check("timerfd fires", sys.epoll_wait(epoll, &ready, 1000) == 1 and ready[0].data.fd == timer);
}

fn processes() void {
    const pipe = sys.pipe2(.{ .CLOEXEC = true }) catch {
        check("pipe2", false);
        return;
    };
    check("pipe2", true);
    const child = sys.fork() catch {
        check("fork", false);
        return;
    };
    if (child == 0) {
        _ = sys.write(pipe[1], "c") catch {};
        linux.exit(7);
    }
    check("fork", true);
    sys.close(pipe[1]);
    var byte: [1]u8 = undefined;
    check("child wrote", if (posix.read(pipe[0], &byte)) |n| n == 1 and byte[0] == 'c' else |_| false);
    sys.close(pipe[0]);
    const waited = sys.waitpid(child, 0);
    check("waitpid", waited.pid == child and posix.W.IFEXITED(waited.status) and posix.W.EXITSTATUS(waited.status) == 7);
}

fn clocks() void {
    check("clock_gettime", if (sys.clock_gettime(.MONOTONIC)) |ts| ts.sec > 0 or ts.nsec > 0 else |_| false);
    // Why: 1,700,000,000 seconds is November 2023; a wall clock before it means the realtime read failed and returned zero.
    check("timestamp", clock.timestamp() > 1_700_000_000);
    check("timestamp units", @divFloor(clock.microTimestamp(), std.time.us_per_s) - clock.timestamp() <= 1 and @divFloor(clock.milliTimestamp(), std.time.ms_per_s) - clock.timestamp() <= 1);
    var timer = clock.Timer.start() catch {
        check("timer", false);
        return;
    };
    clock.sleep(5 * std.time.ns_per_ms);
    const elapsed = timer.read();
    check("timer and sleep", elapsed >= 5 * std.time.ns_per_ms and elapsed < 5 * std.time.ns_per_s);
    check("timer lap", timer.lap() >= elapsed and timer.read() < elapsed);
}

fn database(dir: []const u8) void {
    var d_buffer: [256]u8 = undefined;
    const db_path = path(&d_buffer, dir, "probe.db");
    var handle: ?*anyopaque = null;
    check("sqlite open", sqlite3_open(db_path, &handle) == 0 and handle != null);
    const db = handle orelse return;
    check("sqlite write", sqlite3_exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE t(v INTEGER); INSERT INTO t VALUES (42);", null, null, null) == 0);
    check("sqlite close", sqlite3_close(db) == 0);
    check("sqlite file", if (sys.fstatat(posix.AT.FDCWD, db_path, 0)) |st| st.size > 0 else |_| false);
    sys.unlinkZ(db_path) catch {};
}

// Holds: Every field the daemon reads agrees with std.posix.Stat, including the combined device number and the timestamps.
fn sameStat(ours: sys.Stat, theirs: anytype) bool {
    return ours.dev == theirs.dev and ours.ino == theirs.ino and ours.nlink == theirs.nlink and ours.mode == theirs.mode and
        ours.uid == theirs.uid and ours.gid == theirs.gid and ours.rdev == theirs.rdev and ours.size == theirs.size and
        ours.blocks == theirs.blocks and ours.blksize == theirs.blksize and
        ours.mtim.sec == theirs.mtim.sec and ours.mtim.nsec == theirs.mtim.nsec and
        ours.ctim.sec == theirs.ctim.sec and ours.ctim.nsec == theirs.ctim.nsec and
        ours.atim.sec == theirs.atim.sec and ours.atim.nsec == theirs.atim.nsec;
}

fn sameError(a: anytype, b: anytype) bool {
    const left: ?anyerror = if (a) |_| null else |err| err;
    const right: ?anyerror = if (b) |_| null else |err| err;
    return left == right;
}

// Does:  Compares each replaced function with std.posix on the same inputs; compiled only where std.posix still has them.
fn differential(dir: []const u8) void {
    if (!@hasDecl(posix, "fstat")) return;
    var a_buffer: [256]u8 = undefined;
    var m_buffer: [256]u8 = undefined;
    const a = path(&a_buffer, dir, "d");
    const missing = path(&m_buffer, dir, "missing");
    const fd = sys.open(a, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true }, 0o600) catch return;
    defer sys.close(fd);
    _ = sys.write(fd, "0123456789") catch {};

    check("same fstat", blk: {
        const ours = sys.fstat(fd) catch break :blk false;
        const theirs = posix.fstat(fd) catch break :blk false;
        break :blk sameStat(ours, theirs);
    });
    check("same fstatat", blk: {
        const ours = sys.fstatat(posix.AT.FDCWD, a, 0) catch break :blk false;
        const theirs = posix.fstatat(posix.AT.FDCWD, a, 0) catch break :blk false;
        break :blk sameStat(ours, theirs);
    });
    check("same fstatat device", blk: {
        const ours = sys.fstatat(posix.AT.FDCWD, "/dev/null", 0) catch break :blk false;
        const theirs = posix.fstatat(posix.AT.FDCWD, "/dev/null", 0) catch break :blk false;
        break :blk sameStat(ours, theirs) and ours.rdev != 0;
    });
    check("same fstatat directory", blk: {
        const ours = sys.fstatat(posix.AT.FDCWD, dir, posix.AT.SYMLINK_NOFOLLOW) catch break :blk false;
        const theirs = posix.fstatat(posix.AT.FDCWD, dir, posix.AT.SYMLINK_NOFOLLOW) catch break :blk false;
        break :blk sameStat(ours, theirs);
    });
    check("same open missing", sameError(sys.open(missing, .{ .ACCMODE = .RDONLY }, 0), posix.open(missing, .{ .ACCMODE = .RDONLY }, 0)));
    check("same open directory", sameError(sys.open(dir, .{ .ACCMODE = .WRONLY }, 0), posix.open(dir, .{ .ACCMODE = .WRONLY }, 0)));
    check("same open through file", sameError(sys.open("/proc/self/exe/x", .{ .ACCMODE = .RDONLY }, 0), posix.open("/proc/self/exe/x", .{ .ACCMODE = .RDONLY }, 0)));
    check("same fstatat missing", sameError(sys.fstatat(posix.AT.FDCWD, missing, 0), posix.fstatat(posix.AT.FDCWD, missing, 0)));
    check("same access", sameError(sys.access(a, posix.F_OK), posix.access(a, posix.F_OK)) and sameError(sys.access(missing, posix.F_OK), posix.access(missing, posix.F_OK)));
    check("same access denied", sameError(sys.access("/proc/1/mem", posix.W_OK), posix.access("/proc/1/mem", posix.W_OK)));
    check("same unlink missing", sameError(sys.unlinkZ(missing), posix.unlinkZ(missing)));
    check("same rename missing", sameError(sys.renameZ(missing, a), posix.renameZ(missing, a)));
    check("same link exists", sameError(sys.linkZ(a, a), posix.linkZ(a, a)));
    check("same fchmodat missing", sameError(sys.fchmodat(posix.AT.FDCWD, missing, 0o600, 0), posix.fchmodat(posix.AT.FDCWD, missing, 0o600, 0)));
    check("same readlinkat", blk: {
        var one: [512]u8 = undefined;
        var two: [512]u8 = undefined;
        const ours = sys.readlinkat(posix.AT.FDCWD, "/proc/self/exe", &one) catch break :blk false;
        const theirs = posix.readlinkat(posix.AT.FDCWD, "/proc/self/exe", &two) catch break :blk false;
        break :blk std.mem.eql(u8, ours, theirs);
    });
    check("same readlinkat not a link", blk: {
        var one: [64]u8 = undefined;
        var two: [64]u8 = undefined;
        break :blk sameError(sys.readlinkat(posix.AT.FDCWD, a, &one), posix.readlinkat(posix.AT.FDCWD, a, &two));
    });
    check("same fcntl", blk: {
        const ours = sys.fcntl(fd, posix.F.GETFL, 0) catch break :blk false;
        const theirs = posix.fcntl(fd, posix.F.GETFL, 0) catch break :blk false;
        break :blk ours == theirs;
    });
    check("same isatty", sys.isatty(fd) == posix.isatty(fd) and sys.isatty(2) == posix.isatty(2));
    check("same getenv", blk: {
        const ours = sys.getenv("F2Z_PROBE_DIR") orelse break :blk false;
        const theirs = posix.getenv("F2Z_PROBE_DIR") orelse break :blk false;
        break :blk std.mem.eql(u8, ours, theirs) and sys.getenv("F2Z_PROBE_ABSENT") == null and posix.getenv("F2Z_PROBE_ABSENT") == null;
    });
    check("same write read-only", blk: {
        const other = sys.open(a, .{ .ACCMODE = .RDONLY }, 0) catch break :blk false;
        defer sys.close(other);
        break :blk sameError(sys.write(other, "x"), posix.write(other, "x"));
    });
    check("same socket family", sameError(sys.socket(9999, posix.SOCK.STREAM, 0), posix.socket(9999, posix.SOCK.STREAM, 0)));
    check("same socket errors", blk: {
        var s_buffer: [256]u8 = undefined;
        const socket_path = path(&s_buffer, dir, "ds");
        const address = unixAddress(socket_path);
        const length: posix.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + socket_path.len + 1);
        const one = sys.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0) catch break :blk false;
        defer sys.close(one);
        const two = posix.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0) catch break :blk false;
        defer sys.close(two);
        var same = sameError(sys.connect(one, @ptrCast(&address), length), posix.connect(two, @ptrCast(&address), length));
        same = same and sameError(sys.listen(fd, 1), posix.listen(fd, 1));
        var n_buffer: [256]u8 = undefined;
        const nowhere_path = path(&n_buffer, dir, "absent/ds");
        const nowhere = unixAddress(nowhere_path);
        const nowhere_length: posix.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + nowhere_path.len + 1);
        same = same and sameError(sys.bind(one, @ptrCast(&nowhere), nowhere_length), posix.bind(two, @ptrCast(&nowhere), nowhere_length));
        break :blk same;
    });
    check("same epoll errors", blk: {
        const epoll = sys.epoll_create1(linux.EPOLL.CLOEXEC) catch break :blk false;
        defer sys.close(epoll);
        var event: linux.epoll_event = .{ .events = linux.EPOLL.IN, .data = .{ .fd = fd } };
        break :blk sameError(sys.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, fd, &event), posix.epoll_ctl(epoll, linux.EPOLL.CTL_ADD, fd, &event)) and
            sameError(sys.epoll_ctl(epoll, linux.EPOLL.CTL_DEL, 1, null), posix.epoll_ctl(epoll, linux.EPOLL.CTL_DEL, 1, null));
    });
    check("same clock", blk: {
        const ours = sys.clock_gettime(.REALTIME) catch break :blk false;
        const theirs = posix.clock_gettime(.REALTIME) catch break :blk false;
        break :blk theirs.sec - ours.sec <= 1 and @abs(clock.timestamp() - std.time.timestamp()) <= 1 and @abs(clock.milliTimestamp() - std.time.milliTimestamp()) < 1000;
    });
    sys.unlinkZ(a) catch {};
}

pub fn main() void {
    const dir = sys.getenv("F2Z_PROBE_DIR") orelse {
        say("sys_probe: set F2Z_PROBE_DIR to an empty writable directory", .{});
        std.process.exit(2);
    };
    files(dir);
    sockets(dir);
    events();
    processes();
    clocks();
    database(dir);
    differential(dir);
    say("sys_probe: {d} checks, {d} failed", .{ checks, failures });
    std.process.exit(if (failures == 0) 0 else 1);
}
