// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes the ban records of a time range as JSON Lines, walking every records page, to a new file or to standard output.
// Holds: A file appears only whole and ends with its end line; a refused, incomplete or interrupted walk leaves no file and no end line.

const std = @import("std");
const shared = @import("shared");
const build_options = @import("build_options");
const main = @import("main.zig");
const args = @import("args.zig");
const socket = @import("socket.zig");
const format = @import("format.zig");
const exclusive_file = @import("exclusive_file.zig");
const Forwarding = @import("format/shared.zig").Forwarding;

// Why: The records query serves at most 1,024 rows a page; the records and list exports both ask for full pages of that size.
pub const page_rows: u32 = 1_024;
// Why: 128 bytes is the longest cursor the daemon issues or accepts.
pub const cursor_max_bytes = 128;

pub fn run(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, request: args.Command.ExportArgs) main.ExitCode {
    const started_us = shared.clock.microTimestamp();
    const until_us = request.until_us orelse started_us;
    if (request.since_us) |since| if (since >= until_us) {
        stderr.writeAll("error: --since must be earlier than --until\n") catch {};
        return .client_error;
    };
    var walk: Walk = .{
        .allocator = allocator,
        .globals = globals,
        .stderr = stderr,
        .color = .{ .enabled = format.shouldColor(globals.color) },
        .since_us = request.since_us,
        .until_us = until_us,
        .exported_us = started_us,
    };
    var count_buffer: [32]u8 = undefined;
    if (std.mem.eql(u8, request.out, "-")) {
        var buffer: [4096]u8 = undefined;
        var forwarding = Forwarding.init(stdout, &buffer);
        const written = walk.writeTo(&forwarding.interface);
        const flushed = forwarding.interface.flush();
        written catch |err| return walk.failed(err, "standard output");
        flushed catch |err| return walk.failed(err, "standard output");
        stderr.print("Exported {s} records to standard output\n", .{format.formatGrouped(&count_buffer, walk.records)}) catch {};
        return .success;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const result = exclusive_file.writeNew(arena.allocator(), request.out, &walk) catch |err| return walk.failed(err, request.out);
    const failure = result orelse {
        stdout.print("Exported {s} records to {s}\n", .{ format.formatGrouped(&count_buffer, walk.records), request.out }) catch {};
        return .success;
    };
    const exit: main.ExitCode = switch (failure.step) {
        .create, .content => walk.failed(failure.err, request.out),
        .rename => if (failure.err == error.PathAlreadyExists) exists: {
            stderr.print("error: {s} exists; export never replaces a file\n", .{request.out}) catch {};
            break :exists .daemon_error;
        } else walk.failed(failure.err, request.out),
    };
    if (failure.cleanup) |err| stderr.print("error: cannot remove {s}: {s}\n", .{ failure.temp_path, @errorName(err) }) catch {};
    return exit;
}

const Page = struct {
    items: []const std.json.Value,
    next_cursor: ?[]const u8,
    records_since_us: ?i64,
};

// Does:  One export's walk over the records pages, and why it stopped when it stopped early.
const Walk = struct {
    allocator: std.mem.Allocator,
    globals: args.Globals,
    stderr: *std.Io.Writer,
    color: format.Color,
    since_us: ?i64,
    until_us: i64,
    exported_us: i64,
    records: u64 = 0,
    // Does:  The exit code of a walk that stopped, set when its message was printed.
    stopped: ?main.ExitCode = null,

    pub fn writeTo(self: *Walk, writer: *std.Io.Writer) !void {
        var page_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer page_arena.deinit();
        var cursor_buffer: [cursor_max_bytes]u8 = undefined;
        var cursor: ?[]const u8 = null;
        var page_number: usize = 1;
        while (true) : (page_number += 1) {
            _ = page_arena.reset(.retain_capacity);
            const page = try self.fetch(page_arena.allocator(), cursor, page_number);
            if (page_number == 1) try self.writeHeader(writer, page.records_since_us);
            for (page.items) |item| {
                try writeRecord(writer, item.object);
                self.records += 1;
            }
            const next = page.next_cursor orelse break;
            // Why: A reply is untrusted, so a page that repeats the cursor it was asked with would never end the walk.
            if (cursor != null and std.mem.eql(u8, cursor.?, next))
                return self.stop(.daemon_error, "error: export stopped at page {d}: the daemon did not advance its cursor; no file was written\n", .{page_number});
            @memcpy(cursor_buffer[0..next.len], next);
            cursor = cursor_buffer[0..next.len];
        }
        try writer.print("{{\"type\":\"end\",\"records\":{d}}}\n", .{self.records});
    }

    fn fetch(self: *Walk, arena: std.mem.Allocator, cursor: ?[]const u8, page_number: usize) !Page {
        const command = main.queryCommand(.{ .kind = "records", .since_us = self.since_us orelse 0, .until_us = self.until_us, .limit = page_rows, .cursor = cursor }) catch
            return self.stop(.client_error, "error: could not encode the records request\n", .{});
        var diag: socket.DiagBuf = .{};
        var client = socket.connect(self.allocator, self.globals.socket_path, self.globals.timeout_ms, &diag) catch
            return self.lost(page_number, diag.message());
        defer client.close();
        const response = client.sendCommand(command) catch return self.lost(page_number, client.errorMessage());
        defer response.deinit(self.allocator);
        const payload = switch (response) {
            .ok => |ok| ok.payload,
            .err => |e| {
                var echo: [format.diagnostic_max_bytes]u8 = undefined;
                if (page_number != 1) return self.stop(.daemon_error, "error: export stopped at page {d}: {s} (code {d}); no file was written\n", .{ page_number, format.escapeArgument(&echo, e.message), e.code });
                // Why: A daemon without the records query refuses its since_us and until_us keys before it reads the kind.
                const unsupported = e.code == 400 and (std.mem.eql(u8, e.message, "unknown query kind") or std.mem.eql(u8, e.message, "malformed query request"));
                format.formatError(self.stderr, e.code, if (unsupported) main.unsupported_command else e.message, .table, self.color) catch {};
                self.stopped = .daemon_error;
                return error.ExportStopped;
            },
        };
        const page = parsePage(arena, payload) orelse
            return self.stop(.daemon_error, "error: malformed records response from daemon at page {d}; no file was written\n", .{page_number});
        if (page.incomplete) return self.stop(.daemon_error, "error: the export is incomplete: retention removed records in its range while it ran; no file was written\n", .{});
        return page.page;
    }

    fn lost(self: *Walk, page_number: usize, message: []const u8) error{ExportStopped} {
        if (page_number == 1) return self.stop(.connection_failed, "error: {s}\n", .{message});
        var count_buffer: [32]u8 = undefined;
        return self.stop(.connection_failed, "error: the daemon stopped answering after {s} records; no file was written\n", .{format.formatGrouped(&count_buffer, self.records)});
    }

    fn stop(self: *Walk, exit: main.ExitCode, comptime message: []const u8, values: anytype) error{ExportStopped} {
        self.stderr.print(message, values) catch {};
        self.stopped = exit;
        return error.ExportStopped;
    }

    // Does:  The exit code of an export that did not finish: the walk's own when it stopped itself, else a write that failed.
    fn failed(self: *Walk, err: anyerror, target: []const u8) main.ExitCode {
        if (self.stopped) |exit| return exit;
        self.stderr.print("error: cannot write {s}: {s}\n", .{ target, @errorName(err) }) catch {};
        return .daemon_error;
    }

    fn writeHeader(self: *Walk, writer: *std.Io.Writer, records_since_us: ?i64) !void {
        try std.json.Stringify.value(.{
            .type = "header",
            .schema_version = @as(u32, 1),
            .product = "fail2zig",
            .version = build_options.version,
            .since_us = self.since_us orelse records_since_us,
            .until_us = self.until_us,
            .exported_us = self.exported_us,
            .records_since_us = records_since_us,
        }, .{}, writer);
        try writer.writeAll("\n");
    }
};

// Does:  Checks a records reply's shape and returns its page and incomplete flag; null when a key is missing or of the wrong type.
fn parsePage(arena: std.mem.Allocator, payload: []const u8) ?struct { page: Page, incomplete: bool } {
    const value = std.json.parseFromSliceLeaky(std.json.Value, arena, payload, .{ .allocate = .alloc_always }) catch return null;
    if (value != .object) return null;
    const object = value.object;
    const items = switch (object.get("items") orelse return null) {
        .array => |array| array.items,
        else => return null,
    };
    for (items) |item| if (item != .object) return null;
    const next_cursor: ?[]const u8 = switch (object.get("next_cursor") orelse return null) {
        .null => null,
        .string => |text| if (text.len == 0 or text.len > cursor_max_bytes) return null else text,
        else => return null,
    };
    const incomplete = switch (object.get("incomplete") orelse return null) {
        .bool => |flag| flag,
        else => return null,
    };
    const records_since_us: ?i64 = switch (object.get("records_since_us") orelse return null) {
        .null => null,
        .integer => |number| number,
        else => return null,
    };
    return .{ .page = .{ .items = items, .next_cursor = next_cursor, .records_since_us = records_since_us }, .incomplete = incomplete };
}

fn writeRecord(writer: *std.Io.Writer, item: std.json.ObjectMap) !void {
    var json: std.json.Stringify = .{ .writer = writer, .options = .{} };
    try json.beginObject();
    try json.objectField("type");
    try json.write("record");
    var members = item.iterator();
    while (members.next()) |member| {
        try json.objectField(member.key_ptr.*);
        try json.write(member.value_ptr.*);
    }
    try json.endObject();
    try writer.writeAll("\n");
}
