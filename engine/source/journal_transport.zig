// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds the journalctl argument list, runs it with capped output and a deadline, and decodes its JSON entries.
// Holds: Each turn caps stdout, each child has one deadline and 4 KiB of stderr, and teardown kills and reaps a running child.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const records = @import("source_record.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
pub const max_line_bytes = 64 * 1024;
pub const max_cursor_bytes = 512;
pub const parse_bytes = 512 * 1024;
pub const max_fields = 256;
pub const Target = union(enum) { system, directory: []const u8, files: []const []const u8 };
pub const Options = struct {
    executable: []const u8 = "/usr/bin/journalctl",
    target: Target = .system,
    namespace: ?[]const u8 = null,
    matches: []const []const u8 = &.{},
    timeout_ms: u32 = 5000,
    batch_records: u16 = 16,
};
pub const Query = union(enum) { tail, cursor: []const u8, since_us: i64 };
pub const Diagnostic = struct {
    exit_code: ?u8 = null,
    signal: ?u32 = null,
    stderr: [4096]u8 = undefined,
    stderr_len: usize = 0,
    pub fn message(self: *const Diagnostic) []const u8 {
        return self.stderr[0..self.stderr_len];
    }
};
pub const Executor = struct {
    context: ?*anyopaque = null,
    run: *const fn (std.mem.Allocator, []const []const u8, []u8, *Diagnostic, u32, ?*anyopaque) anyerror![]const u8 = execute,
};
fn bounded(value: []const u8, maximum: usize) !void {
    if (value.len == 0 or value.len > maximum or std.mem.indexOfScalar(u8, value, 0) != null) return error.InvalidJournalArgument;
}
fn path(value: []const u8) !void {
    try bounded(value, 4096);
    if (!std.fs.path.isAbsolute(value)) return error.InvalidJournalPath;
}
pub fn validate(options: Options) !void {
    try path(options.executable);
    if (options.batch_records == 0 or options.batch_records > 128 or options.timeout_ms == 0 or options.timeout_ms > 60_000) return error.InvalidJournalLimits;
    switch (options.target) {
        .system => {},
        .directory => |value| try path(value),
        .files => |paths| {
            if (paths.len == 0 or paths.len > 64) return error.InvalidJournalFiles;
            for (paths) |value| try path(value);
        },
    }
    if (options.namespace) |value| {
        if (options.target != .system) return error.ConflictingJournalSelection;
        try bounded(value, 255);
        for (value) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-' or c == '.')) return error.InvalidJournalNamespace;
    }
    if (options.matches.len > 64) return error.JournalSelectionLimit;
    var need_match = true;
    for (options.matches) |value| {
        try bounded(value, 4096);
        if (std.mem.eql(u8, value, "+")) {
            if (need_match) return error.InvalidJournalMatch;
            need_match = true;
        } else {
            const equal = std.mem.indexOfScalar(u8, value, '=') orelse return error.InvalidJournalMatch;
            if (!fieldName(value[0..equal])) return error.InvalidJournalMatch;
            need_match = false;
        }
    }
    if (options.matches.len > 0 and need_match) return error.InvalidJournalMatch;
}
fn fieldName(value: []const u8) bool {
    if (value.len == 0 or value.len > 64 or std.ascii.isDigit(value[0])) return false;
    for (value) |c| if (!(std.ascii.isUpper(c) or std.ascii.isDigit(c) or c == '_')) return false;
    return true;
}
pub fn argv(a: std.mem.Allocator, options: Options, query: Query, count: usize) ![]const []const u8 {
    try validate(options);
    if (count == 0 or count > @as(usize, options.batch_records) + 1) return error.InvalidPollBudget;
    var args = std.array_list.Managed([]const u8).init(a);
    // Why: Without --all, json output encodes a field over 4096 bytes as null (journalctl(1)).
    try args.appendSlice(&.{ options.executable, "--output=json", "--all", "--no-pager", "--quiet" });
    switch (options.target) {
        .system => try args.append("--system"),
        .directory => |value| try args.append(try std.fmt.allocPrint(a, "--directory={s}", .{value})),
        .files => |values| for (values) |value| try args.append(try std.fmt.allocPrint(a, "--file={s}", .{value})),
    }
    if (options.namespace) |value| try args.append(try std.fmt.allocPrint(a, "--namespace={s}", .{value}));
    switch (query) {
        .tail => try args.append("--lines=1"),
        .cursor => |value| {
            try bounded(value, max_cursor_bytes);
            try args.append(try std.fmt.allocPrint(a, "--cursor={s}", .{value}));
            try args.append(try std.fmt.allocPrint(a, "--lines=+{d}", .{count}));
        },
        .since_us => |value| {
            if (value < 0) return error.InvalidJournalStart;
            try args.append(try std.fmt.allocPrint(a, "--since=@{d}.{d:0>6}", .{ @as(u64, @intCast(@divFloor(value, 1_000_000))), @as(u64, @intCast(@mod(value, 1_000_000))) }));
            try args.append(try std.fmt.allocPrint(a, "--lines=+{d}", .{count}));
        },
    }
    // Why: The matches follow --, so journalctl can never read one of them as an option.
    try args.append("--");
    try args.appendSlice(options.matches);
    return args.toOwnedSlice();
}

pub const Child = struct {
    pid: std.posix.pid_t,
    pipes: [2]std.Io.File,
    timer: shared.clock.Timer,
    reaped: bool = false,
    eof: [2]bool = .{ false, false },
    status: u32 = 0,

    pub fn start(args: []const []const u8) !Child {
        if (std.fs.path.isAbsolute(args[0])) sys.access(args[0], std.posix.X_OK) catch |err| return if (err == error.PermissionDenied) error.AccessDenied else err;
        const timer = try shared.clock.Timer.start();
        const process = try std.process.spawn(shared.runtime.io(), .{ .argv = args, .stdin = .close, .stdout = .pipe, .stderr = .pipe });
        if (comptime build_options.diag) diag_mod.count(.spawns, 1);
        var child = Child{ .pid = process.id.?, .pipes = .{ process.stdout.?, process.stderr.? }, .timer = timer };
        errdefer child.close();
        for (child.pipes) |pipe| {
            const flags = try sys.fcntl(pipe.handle, std.posix.F.GETFL, 0);
            _ = try sys.fcntl(pipe.handle, std.posix.F.SETFL, flags | @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true })));
        }
        return child;
    }

    pub fn close(self: *Child) void {
        if (!self.reaped) {
            std.posix.kill(self.pid, std.posix.SIG.KILL) catch {};
            _ = sys.waitpid(self.pid, 0);
        }
        for (self.pipes) |pipe| pipe.close(shared.runtime.io());
    }

    pub fn turn(self: *Child, sink: anytype, budget: usize, diagnostic: *Diagnostic, timeout_ms: u32) !bool {
        const turn_start = self.timer.read();
        var used: usize = 0;
        while (used < budget) {
            const now = self.timer.read();
            if (now / std.time.ns_per_ms >= timeout_ms) return error.JournalTimeout;
            if (now - turn_start >= 10 * std.time.ns_per_ms) return false;
            var progress = false;
            for (self.pipes, 0..) |pipe, i| {
                if (self.eof[i]) continue;
                var chunk: [4096]u8 = undefined;
                const cap = if (i == 0) @min(chunk.len, budget - used) else chunk.len;
                const n = std.posix.read(pipe.handle, chunk[0..cap]) catch |err| switch (err) {
                    error.WouldBlock => continue,
                    else => return err,
                };
                progress = true;
                if (n == 0) {
                    self.eof[i] = true;
                } else if (i == 0) {
                    used += n;
                    try sink.feed(chunk[0..n]);
                } else {
                    const take = @min(n, diagnostic.stderr.len - diagnostic.stderr_len);
                    @memcpy(diagnostic.stderr[diagnostic.stderr_len..][0..take], chunk[0..take]);
                    diagnostic.stderr_len += take;
                    if (take < n) return error.JournalDiagnosticLimit;
                }
            }
            if (!self.reaped) {
                const result = sys.waitpid(self.pid, std.posix.W.NOHANG);
                if (result.pid != 0) {
                    self.status = result.status;
                    self.reaped = true;
                }
            }
            if (self.reaped and self.eof[0] and self.eof[1]) {
                if (std.posix.W.IFEXITED(self.status)) diagnostic.exit_code = std.posix.W.EXITSTATUS(self.status) else {
                    if (std.posix.W.IFSIGNALED(self.status)) diagnostic.signal = @backingInt(std.posix.W.TERMSIG(self.status));
                    return error.JournalChildFailed;
                }
                if (diagnostic.exit_code.? != 0) return error.JournalChildFailed;
                if (diagnostic.stderr_len != 0) return error.JournalDiagnostic;
                return true;
            }
            if (!progress) {
                var pollers = [_]std.posix.pollfd{
                    .{ .fd = if (self.eof[0]) -1 else self.pipes[0].handle, .events = std.posix.POLL.IN, .revents = 0 },
                    .{ .fd = if (self.eof[1]) -1 else self.pipes[1].handle, .events = std.posix.POLL.IN, .revents = 0 },
                };
                _ = try std.posix.poll(&pollers, 1);
            }
        }
        return false;
    }
};

const BoundedOutput = struct {
    output: []u8,
    used: usize = 0,
    fn feed(self: *BoundedOutput, chunk: []const u8) !void {
        if (chunk.len > self.output.len - self.used) return error.JournalOutputLimit;
        @memcpy(self.output[self.used..][0..chunk.len], chunk);
        self.used += chunk.len;
    }
};

pub fn execute(_: std.mem.Allocator, args: []const []const u8, output: []u8, diagnostic: *Diagnostic, timeout_ms: u32, _: ?*anyopaque) ![]const u8 {
    diagnostic.* = .{};
    var child = try Child.start(args);
    defer child.close();
    var sink = BoundedOutput{ .output = output };
    while (!try child.turn(&sink, max_line_bytes, diagnostic, timeout_ms)) {}
    return output[0..sink.used];
}

const stream = @import("journal_stream.zig");
const Rejection = struct { bytes: u64, raw_hash: [32]u8 };
const Frame = struct { start: u32, end: u32, oversized: ?Rejection };

fn summaryEntry(cursor: []const u8, rejected: Rejection) Entry {
    return .{
        .cursor = cursor,
        .message = "",
        .oversized_bytes = rejected.bytes,
        .realtime_us = null,
        .monotonic_us = null,
        .fields = &.{},
        .raw_hash = rejected.raw_hash,
    };
}

pub const Line = struct {
    data: []const u8,
    oversized: ?Rejection,

    pub fn entry(self: Line, scratch: []u8, limit: usize) !Entry {
        if (self.oversized) |rejected| return summaryEntry(self.data, rejected);
        return decode(scratch, self.data, limit) catch |err| switch (err) {
            error.JournalParseLimit, error.OutOfMemory => blk: {
                var decoder = stream.Decoder.init();
                try decoder.feed(self.data, true);
                const summary = try decoder.finish();
                const cursor = summary.cursor();
                if (scratch.len < cursor.len) return error.JournalParseLimit;
                @memcpy(scratch[0..cursor.len], cursor);
                break :blk summaryEntry(scratch[0..cursor.len], .{ .bytes = summary.oversized_bytes, .raw_hash = summary.raw_hash });
            },
            else => return err,
        };
    }
};

pub const Lines = struct {
    frames: []const Frame,
    output: []const u8,
    pub fn next(self: *Lines) !?Line {
        if (self.frames.len == 0) return null;
        const frame = self.frames[0];
        self.frames = self.frames[1..];
        return .{ .data = self.output[frame.start..frame.end], .oversized = frame.oversized };
    }
};

pub const Batch = struct {
    frames: [129]Frame = undefined,
    count: usize = 0,
    requested: usize,
    output: []u8,
    start: usize = 0,
    used: usize = 0,
    decoder: ?stream.Decoder = null,

    fn append(self: *Batch, incoming: []const u8) !void {
        if (incoming.len == 0) return;
        if (self.count >= self.requested) return error.JournalRecordLimit;
        var suffix = incoming;
        if (self.decoder == null) {
            const kept = self.used - self.start;
            const n = @min(max_line_bytes - kept, suffix.len);
            if (n > self.output.len - self.used) return error.JournalOutputLimit;
            @memmove(self.output[self.used..][0..n], suffix[0..n]);
            self.used += n;
            suffix = suffix[n..];
            if (suffix.len == 0) return;
            self.decoder = stream.Decoder.init();
            try self.decoder.?.feed(self.output[self.start..self.used], false);
        }
        try self.decoder.?.feed(suffix, false);
    }

    fn closeLine(self: *Batch) !void {
        if (self.count >= self.requested or self.used == self.start) return error.JournalRecordLimit;
        const oversized: ?Rejection = if (self.decoder) |*decoder| blk: {
            try decoder.feed("", true);
            const summary = try decoder.finish();
            const cursor = summary.cursor();
            @memcpy(self.output[self.start..][0..cursor.len], cursor);
            self.used = self.start + cursor.len;
            self.decoder = null;
            break :blk .{ .bytes = summary.oversized_bytes, .raw_hash = summary.raw_hash };
        } else null;
        self.frames[self.count] = .{ .start = @intCast(self.start), .end = @intCast(self.used), .oversized = oversized };
        self.count += 1;
        self.start = self.used;
    }

    pub fn feed(self: *Batch, chunk: []const u8) !void {
        var remaining = chunk;
        while (std.mem.indexOfScalar(u8, remaining, '\n')) |end| {
            try self.append(remaining[0..end]);
            try self.closeLine();
            remaining = remaining[end + 1 ..];
        }
        try self.append(remaining);
    }

    pub fn lines(self: *const Batch) !Lines {
        if (self.used != self.start) return error.IncompleteJournalRecord;
        return .{ .frames = self.frames[0..self.count], .output = self.output[0..self.used] };
    }
};

pub const Entry = struct {
    cursor: []const u8,
    message: []const u8,
    oversized_bytes: ?u64 = null,
    realtime_us: ?u64,
    monotonic_us: ?u64,
    fields: []records.JournalField,
    raw_hash: [32]u8,
};

pub fn verifyPending(entry: Entry, expected_cursor: []const u8, expected_hash: [32]u8) !void {
    try bounded(expected_cursor, max_cursor_bytes);
    if (!std.mem.eql(u8, entry.cursor, expected_cursor) or !std.mem.eql(u8, &entry.raw_hash, &expected_hash)) return error.PendingRecordMismatch;
}

fn unsigned(value: ?std.json.Value) !?u64 {
    const v = value orelse return null;
    if (v != .string or v.string.len == 0 or v.string.len > 20) return error.MalformedJournalRecord;
    for (v.string) |c| if (!std.ascii.isDigit(c)) return error.MalformedJournalRecord;
    return std.fmt.parseInt(u64, v.string, 10) catch error.MalformedJournalRecord;
}
fn bytes(a: std.mem.Allocator, value: std.json.Value) ![]const u8 {
    if (value == .string) return value.string;
    if (value != .array) return error.UnsupportedJournalField;
    const out = try a.alloc(u8, value.array.items.len);
    for (value.array.items, out) |item, *c| {
        if (item != .integer or item.integer < 0 or item.integer > 255) return error.UnsupportedJournalField;
        c.* = @intCast(item.integer);
    }
    return out;
}
fn less(_: void, a: records.JournalField, b: records.JournalField) bool {
    const order = std.mem.order(u8, a.name, b.name);
    return order == .lt or (order == .eq and std.mem.lessThan(u8, a.value, b.value));
}
const Hash = std.crypto.hash.sha2.Sha256;

fn consumeMessage(scanner: *std.json.Scanner, hash: ?*Hash) !usize {
    var length: usize = 0;
    if (try scanner.peekNextTokenType() == .array_begin) {
        _ = try scanner.next();
        var chunk: [512]u8 = undefined;
        while (true) switch (try scanner.next()) {
            .array_end => {
                if (hash) |h| h.update(chunk[0 .. length % chunk.len]);
                return length;
            },
            .number => |digits| {
                if (digits[0] == '-') return error.UnsupportedJournalField;
                chunk[length % chunk.len] = std.fmt.parseInt(u8, digits, 10) catch return error.UnsupportedJournalField;
                length += 1;
                if (length % chunk.len == 0) if (hash) |h| h.update(&chunk);
            },
            else => return error.UnsupportedJournalField,
        };
    }
    while (true) {
        const token = try scanner.next();
        const part: []const u8 = switch (token) {
            .string, .partial_string => |s| s,
            .partial_string_escaped_1 => |*s| s,
            .partial_string_escaped_2 => |*s| s,
            .partial_string_escaped_3 => |*s| s,
            .partial_string_escaped_4 => |*s| s,
            else => return error.UnsupportedJournalField,
        };
        length += part.len;
        if (hash) |h| h.update(part);
        if (token == .string) return length;
    }
}

const Oversized = struct { start: usize, end: usize, length: usize };

fn oversizedMessage(a: std.mem.Allocator, line: []const u8, limit: usize) !?Oversized {
    if (line.len <= limit) return null;
    var scanner = std.json.Scanner.initCompleteInput(a, line);
    defer scanner.deinit();
    if (try scanner.next() != .object_begin) return error.MalformedJournalRecord;
    while (try scanner.peekNextTokenType() == .string) {
        const key: []const u8 = switch (try scanner.nextAllocMax(a, .alloc_if_needed, 64)) {
            .string, .allocated_string => |s| s,
            else => return error.MalformedJournalRecord,
        };
        const kind = try scanner.peekNextTokenType();
        if (std.mem.eql(u8, key, "MESSAGE")) {
            const start = scanner.cursor;
            const length = try consumeMessage(&scanner, null);
            return if (length > limit) .{ .start = start, .end = scanner.cursor, .length = length } else null;
        }
        switch (kind) {
            .end_of_document, .array_end, .object_end => return error.MalformedJournalRecord,
            else => try scanner.skipValue(),
        }
    }
    return null;
}

pub fn decode(scratch: []u8, line: []const u8, message_limit: usize) !Entry {
    if (line.len == 0 or line.len > max_line_bytes) return error.JournalRecordLimit;
    var fba = std.heap.FixedBufferAllocator.init(scratch);
    const a = fba.allocator();
    const oversized = oversizedMessage(a, line, message_limit) catch |err| switch (err) {
        error.OutOfMemory => return error.JournalParseLimit,
        error.UnsupportedJournalField => return error.UnsupportedJournalField,
        else => return error.MalformedJournalRecord,
    };
    // Why: Replacing only the validated value lets the JSON parser check every field without allocating the oversized message.
    const metadata = if (oversized) |msg| blk: {
        const buf = a.alloc(u8, msg.start + 2 + line.len - msg.end) catch return error.JournalParseLimit;
        @memcpy(buf[0..msg.start], line[0..msg.start]);
        @memcpy(buf[msg.start..][0..2], "\"\"");
        @memcpy(buf[msg.start + 2 ..], line[msg.end..]);
        break :blk buf;
    } else line;
    const value = std.json.parseFromSliceLeaky(std.json.Value, a, metadata, .{ .allocate = .alloc_always, .max_value_len = max_line_bytes }) catch |err| switch (err) {
        error.OutOfMemory => return error.JournalParseLimit,
        else => return error.MalformedJournalRecord,
    };
    if (value != .object) return error.MalformedJournalRecord;
    if (value.object.count() > max_fields) return error.JournalParseLimit;
    const c = value.object.get("__CURSOR") orelse return error.MissingJournalCursor;
    if (c != .string) return error.MalformedJournalRecord;
    try bounded(c.string, max_cursor_bytes);
    const m = value.object.get("MESSAGE") orelse return error.MissingJournalMessage;
    const message = try bytes(a, m);
    const all = try a.alloc(records.JournalField, max_fields);
    var count: usize = 0;
    var iterator = value.object.iterator();
    while (iterator.next()) |field| {
        if (!fieldName(field.key_ptr.*)) return error.MalformedJournalRecord;
        const v = field.value_ptr.*;
        // Why: journalctl prints a repeated field as an array of its values and a non-UTF-8 one as an array of bytes (journalctl(1)).
        if (v == .array and v.array.items.len > 0 and v.array.items[0] == .string) {
            for (v.array.items) |item| {
                if (item != .string) return error.UnsupportedJournalField;
                if (count == max_fields) return error.JournalParseLimit;
                all[count] = .{ .name = field.key_ptr.*, .value = item.string };
                count += 1;
            }
        } else {
            if (count == max_fields) return error.JournalParseLimit;
            all[count] = .{ .name = field.key_ptr.*, .value = try bytes(a, v) };
            count += 1;
        }
    }
    const fields = all[0..count];
    // Why: Fields are sorted before hashing, so the raw hash does not depend on the order journalctl prints them in.
    std.mem.sort(records.JournalField, fields, {}, less);
    var hash = Hash.init(.{});
    hash.update("fail2zig-native-journal-record-v1\x00");
    for (fields) |field| {
        hashField(&hash, field.name);
        if (oversized) |msg| if (std.mem.eql(u8, field.name, "MESSAGE")) {
            var size: [8]u8 = undefined;
            std.mem.writeInt(u64, &size, msg.length, .little);
            hash.update(&size);
            var scanner = std.json.Scanner.initCompleteInput(a, line[msg.start..msg.end]);
            defer scanner.deinit();
            _ = try consumeMessage(&scanner, &hash);
            continue;
        };
        hashField(&hash, field.value);
    }
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return .{
        .cursor = c.string,
        .message = message,
        .oversized_bytes = if (oversized) |msg| msg.length else null,
        .realtime_us = try unsigned(value.object.get("__REALTIME_TIMESTAMP")),
        .monotonic_us = try unsigned(value.object.get("__MONOTONIC_TIMESTAMP")),
        .fields = if (oversized != null) fields[0..0] else fields,
        .raw_hash = digest,
    };
}

fn hashField(hash: *Hash, part: []const u8) void {
    var size: [8]u8 = undefined;
    std.mem.writeInt(u64, &size, part.len, .little);
    hash.update(&size);
    hash.update(part);
}
