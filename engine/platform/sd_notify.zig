// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Sends sd_notify(3) state messages to the service manager, paces startup extensions, retries first READY, resends STATUS on change.
// Holds: No message exceeds 512 bytes and no STATUS value carries a newline, so caller text cannot add another assignment.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const posix = std.posix;
const linux = std.os.linux;

pub const max_message_bytes: usize = 512;
pub const max_status_bytes: usize = 256;

pub const Result = enum { sent, disabled };

pub const Error = error{
    MessageTooLong,
    SendFailed,
};

pub const InitError = error{
    PathTooLong,
    SocketCreateFailed,
};

const sun_path_len: usize = 108;

pub const Notifier = struct {
    fd: posix.fd_t = -1,
    addr: linux.sockaddr.un = .{ .path = @as([sun_path_len]u8, @splat(0)) },
    addr_len: posix.socklen_t = 0,

    pub fn fromEnvironment() InitError!Notifier {
        const path = sys.getenv("NOTIFY_SOCKET") orelse return .{};
        if (path.len == 0) return .{};
        return initWithPath(path);
    }

    pub fn initWithPath(path: []const u8) InitError!Notifier {
        if (path.len == 0 or path.len >= sun_path_len) return error.PathTooLong;
        var self: Notifier = .{};
        @memcpy(self.addr.path[0..path.len], path);
        // Why: A leading '@' names an abstract socket: sun_path starts with NUL and no trailing NUL is counted (sd_notify(3), unix(7)).
        if (path[0] == '@') self.addr.path[0] = 0;
        self.addr_len = @intCast(@offsetOf(linux.sockaddr.un, "path") + path.len + @as(usize, if (path[0] == '@') 0 else 1));
        const stype: u32 = posix.SOCK.DGRAM | posix.SOCK.CLOEXEC | posix.SOCK.NONBLOCK;
        self.fd = sys.socket(posix.AF.UNIX, stype, 0) catch return error.SocketCreateFailed;
        return self;
    }

    pub fn enabled(self: *const Notifier) bool {
        return self.fd != -1;
    }

    pub fn deinit(self: *Notifier) void {
        if (self.fd != -1) sys.close(self.fd);
        self.* = .{};
    }

    pub fn ready(self: *const Notifier) Error!Result {
        return self.send("READY=1\n");
    }

    pub fn stopping(self: *const Notifier) Error!Result {
        return self.send("STOPPING=1\n");
    }

    pub fn reloading(self: *const Notifier) Error!Result {
        return self.reloadingAt(monotonicUsec());
    }

    // Why: systemd.service(5) expects RELOADING=1 together with MONOTONIC_USEC set to the current CLOCK_MONOTONIC time in microseconds.
    pub fn reloadingAt(self: *const Notifier, monotonic_usec: u64) Error!Result {
        var buf: [64]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "RELOADING=1\nMONOTONIC_USEC={d}\n", .{monotonic_usec}) catch return error.MessageTooLong;
        return self.send(msg);
    }

    pub fn status(self: *const Notifier, text: []const u8) Error!Result {
        if (std.mem.indexOfScalar(u8, text, '\n') != null) return error.MessageTooLong;
        const ellipsis = "...";
        const shown = if (text.len <= max_status_bytes) text else text[0 .. max_status_bytes - ellipsis.len];
        var buf: [max_message_bytes]u8 = undefined;
        const msg = std.fmt.bufPrint(&buf, "STATUS={s}{s}\n", .{ shown, if (shown.len < text.len) ellipsis else "" }) catch return error.MessageTooLong;
        return self.send(msg);
    }

    pub fn send(self: *const Notifier, message: []const u8) Error!Result {
        if (self.fd == -1) return .disabled;
        if (message.len > max_message_bytes) return error.MessageTooLong;
        const rc = linux.sendto(self.fd, message.ptr, message.len, linux.MSG.NOSIGNAL, @ptrCast(&self.addr), self.addr_len);
        switch (sys.linuxErrno(rc)) {
            .SUCCESS => {
                if (rc != message.len) return error.SendFailed;
                return .sent;
            },
            else => return error.SendFailed,
        }
    }
};

pub const Phase = enum(u8) { admission, schema, migration, maintenance, recovery, readiness };

pub const ProgressTiming = struct {
    extension_usec: u64 = 30 * std.time.us_per_s,
    cadence_usec: u64 = 10 * std.time.us_per_s,
};

pub const Progress = struct {
    notifier: ?*const Notifier,
    timing: ProgressTiming = .{},
    clock_context: ?*anyopaque = null,
    clock: *const fn (?*anyopaque) ?u64 = monotonicClock,
    mutex: std.Io.Mutex = .init,
    phase: ?Phase = null,
    high_water: u64 = 0,
    last_sent_usec: ?u64 = null,
    unsent_usec: ?u64 = null,
    phase_unsent: bool = false,
    status_buf: [max_status_bytes]u8 = undefined,
    status_len: usize = 0,
    finished: bool = false,
    send_failed: bool = false,
    ready_pending: bool = false,
    ready_failed: bool = false,

    // Holds: Startup is extended only after progress advances, and never past extension_usec from the moment that advance was seen.
    pub fn report(self: *Progress, phase: Phase, label: []const u8, done: u64, total: u64) void {
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        if (self.finished or self.notifier == null) return;
        const now = self.clock(self.clock_context) orelse return;
        const advanced = if (self.phase) |current|
            @backingInt(phase) > @backingInt(current) or (phase == current and done > self.high_water)
        else
            true;
        if (advanced) {
            if (self.phase != phase) self.phase_unsent = true;
            self.phase = phase;
            self.high_water = done;
            self.unsent_usec = now;
            self.formatStatus(label, done, total);
        }
        const observed = self.unsent_usec orelse return;
        const due = self.phase_unsent or self.last_sent_usec == null or now -| self.last_sent_usec.? >= self.timing.cadence_usec;
        if (!due) return;
        const age = now -| observed;
        self.unsent_usec = null;
        self.phase_unsent = false;
        if (age >= self.timing.extension_usec) return;
        self.send(self.timing.extension_usec - age);
        self.last_sent_usec = now;
    }

    // Does:  Ends startup progress; READY=1 then stays pending for deliverReady when a manager socket is configured.
    pub fn finish(self: *Progress) void {
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        if (!self.finished and self.notifier != null) self.ready_pending = true;
        self.finished = true;
    }

    // Holds: READY=1 counts as delivered only after a send succeeds, and is resent on every call until then.
    pub fn deliverReady(self: *Progress) void {
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        if (!self.ready_pending) return;
        const notifier = self.notifier orelse return;
        if (notifier.ready()) |_| {
            self.ready_pending = false;
            if (self.ready_failed) std.log.info("sd_notify READY delivered after an earlier failed send", .{});
        } else |err| {
            if (!self.ready_failed) std.log.warn("sd_notify READY failed: {s}; retrying on each publication tick", .{@errorName(err)});
            self.ready_failed = true;
        }
    }

    // Holds: After finish, STATUS goes out only when its text differs from the last text sent, and a failed send is never retried.
    pub fn publishStatus(self: *Progress, text: []const u8) void {
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        const notifier = self.notifier orelse return;
        if (!self.finished) return;
        const kept = text[0..@min(text.len, max_status_bytes)];
        if (std.mem.eql(u8, kept, self.status_buf[0..self.status_len])) return;
        @memcpy(self.status_buf[0..kept.len], kept);
        self.status_len = kept.len;
        _ = notifier.status(text) catch |err| {
            if (!self.send_failed) std.log.warn("sd_notify STATUS failed: {s}", .{@errorName(err)});
            self.send_failed = true;
        };
    }

    pub fn migrationHook(self: *Progress) Hook {
        return .{ .context = self, .report_fn = reportMigration };
    }

    fn reportMigration(context: *anyopaque, done: u64, total: u64) void {
        const self: *Progress = @ptrCast(@alignCast(context));
        self.report(.migration, "migration", done, total);
    }

    fn formatStatus(self: *Progress, label: []const u8, done: u64, total: u64) void {
        const safe = if (std.mem.indexOfScalar(u8, label, '\n') == null and label.len <= 64) label else "startup";
        const text = if (total == 0)
            std.fmt.bufPrint(&self.status_buf, "{s} {d}", .{ safe, done })
        else
            std.fmt.bufPrint(&self.status_buf, "{s} {d}/{d}", .{ safe, done, total });
        self.status_len = if (text) |written| written.len else |_| 0;
    }

    fn send(self: *Progress, extension_usec: u64) void {
        var buf: [max_message_bytes]u8 = undefined;
        const message = std.fmt.bufPrint(&buf, "EXTEND_TIMEOUT_USEC={d}\nSTATUS={s}\n", .{ extension_usec, self.status_buf[0..self.status_len] }) catch return;
        _ = self.notifier.?.send(message) catch |err| {
            if (!self.send_failed) std.log.warn("sd_notify startup extension failed: {s}", .{@errorName(err)});
            self.send_failed = true;
        };
    }
};

pub const Hook = struct {
    context: *anyopaque,
    report_fn: *const fn (*anyopaque, u64, u64) void,

    pub fn report(self: Hook, done: u64, total: u64) void {
        self.report_fn(self.context, done, total);
    }
};

fn monotonicClock(_: ?*anyopaque) ?u64 {
    const ts = sys.clock_gettime(.MONOTONIC) catch return null;
    const sec: u64 = @intCast(ts.sec);
    const nsec: u64 = @intCast(ts.nsec);
    return sec * std.time.us_per_s + nsec / std.time.ns_per_us;
}

fn monotonicUsec() u64 {
    const ts = sys.clock_gettime(.MONOTONIC) catch return 0;
    const sec: u64 = @intCast(ts.sec);
    const nsec: u64 = @intCast(ts.nsec);
    return sec * std.time.us_per_s + nsec / std.time.ns_per_us;
}
