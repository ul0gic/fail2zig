// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes a list's edition in force as lines the loader reads back, walking every entries page, to a new file or standard output.
// Holds: A file appears only whole and ends with its end line; every entry written passed the strict parse and is in canonical form.

const std = @import("std");
const shared = @import("shared");
const IgnoreEntry = shared.types.IgnoreEntry;
const main = @import("main.zig");
const args = @import("args.zig");
const socket = @import("socket.zig");
const format = @import("format.zig");
const blocklist = @import("blocklist.zig");
const exclusive_file = @import("exclusive_file.zig");
const export_records = @import("export.zig");
const Forwarding = @import("format/shared.zig").Forwarding;

pub fn run(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: args.Command.BlocklistExportArgs) main.ExitCode {
    if (!blocklist.validName(request.name)) return blocklist.refuseName(stderr, request.name);
    var walk: Walk = .{ .allocator = allocator, .globals = globals, .stderr = stderr, .color = color, .name = request.name };
    var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
    var count_buffer: [32]u8 = undefined;
    const name = format.renderDiagnostic(&name_buffer, request.name);
    if (std.mem.eql(u8, request.out, "-")) {
        var buffer: [4096]u8 = undefined;
        var forwarding = Forwarding.init(stdout, &buffer);
        const written = walk.writeTo(&forwarding.interface);
        const flushed = forwarding.interface.flush();
        written catch |err| return walk.failed(err, "standard output");
        flushed catch |err| return walk.failed(err, "standard output");
        stderr.print("Exported {s} entries of {s} to standard output\n", .{ format.formatGrouped(&count_buffer, walk.written), name }) catch {};
        return .success;
    }
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const result = exclusive_file.writeNew(arena.allocator(), request.out, &walk) catch |err| return walk.failed(err, request.out);
    const failure = result orelse {
        stdout.print("Exported {s} entries of {s} to {s}\n", .{ format.formatGrouped(&count_buffer, walk.written), name, request.out }) catch {};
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
    sha256: []const u8,
    entries: u64,
    loaded_us: i64,
    items: []const []const u8,
    next_cursor: ?[]const u8,
};

// Does:  One export's walk over the list's entries pages, and why it stopped when it stopped early.
const Walk = struct {
    allocator: std.mem.Allocator,
    globals: args.Globals,
    stderr: *std.Io.Writer,
    color: format.Color,
    name: []const u8,
    written: u64 = 0,
    // Does:  The exit code of a walk that stopped, set when its message was printed.
    stopped: ?main.ExitCode = null,

    pub fn writeTo(self: *Walk, writer: *std.Io.Writer) !void {
        var page_arena = std.heap.ArenaAllocator.init(self.allocator);
        defer page_arena.deinit();
        var cursor_buffer: [export_records.cursor_max_bytes]u8 = undefined;
        var cursor: ?[]const u8 = null;
        var page_number: usize = 1;
        while (true) : (page_number += 1) {
            _ = page_arena.reset(.retain_capacity);
            const page = try self.fetch(page_arena.allocator(), cursor, page_number);
            if (page_number == 1) try self.writeHeader(writer, page);
            for (page.items) |text| {
                const entry = IgnoreEntry.parseStrict(text) catch
                    return self.stop(.daemon_error, "error: malformed blocklist_entries response from daemon at page {d}; no file was written\n", .{page_number});
                var canonical_buffer: [64]u8 = undefined;
                try writer.print("{s}\n", .{entry.canonical(&canonical_buffer)});
                self.written += 1;
            }
            const next = page.next_cursor orelse break;
            // Why: A reply is untrusted, so a page that repeats the cursor it was asked with would never end the walk.
            if (cursor) |asked| if (std.mem.eql(u8, asked, next))
                return self.stop(.daemon_error, "error: export stopped at page {d}: the daemon did not advance its cursor; no file was written\n", .{page_number});
            @memcpy(cursor_buffer[0..next.len], next);
            cursor = cursor_buffer[0..next.len];
        }
        try writer.print("# end {d}\n", .{self.written});
    }

    fn fetch(self: *Walk, arena: std.mem.Allocator, cursor: ?[]const u8, page_number: usize) !Page {
        var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&body_bytes);
        std.json.Stringify.value(.{
            .schema_version = @as(u32, 1),
            .kind = "blocklist_entries",
            .name = self.name,
            .limit = export_records.page_rows,
            .cursor = cursor,
        }, .{ .emit_null_optional_fields = false }, &stream) catch
            return self.stop(.client_error, "error: could not encode the blocklist_entries request\n", .{});
        var diag: socket.DiagBuf = .{};
        const response = blocklist.query(self.allocator, self.globals, stream.buffered(), &diag) catch return self.lost(page_number, diag.message());
        defer response.deinit(self.allocator);
        const payload = switch (response) {
            .ok => |ok| ok.payload,
            .err => |reply| return self.refused(reply, page_number),
        };
        const page = std.json.parseFromSliceLeaky(Page, arena, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch
            return self.malformed(page_number);
        if (!isDigest(page.sha256)) return self.malformed(page_number);
        if (page.next_cursor) |next| if (next.len == 0 or next.len > export_records.cursor_max_bytes) return self.malformed(page_number);
        return page;
    }

    fn refused(self: *Walk, reply: shared.Response.Err, page_number: usize) error{ExportStopped} {
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        const name = format.renderDiagnostic(&name_buffer, self.name);
        const outcome = std.json.parseFromSlice(blocklist.Outcome, self.allocator, reply.message, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
            if (page_number != 1) {
                var echo: [format.diagnostic_max_bytes]u8 = undefined;
                return self.stop(.daemon_error, "error: export stopped at page {d}: {s} (code {d}); no file was written\n", .{ page_number, format.escapeArgument(&echo, reply.message), reply.code });
            }
            self.stopped = blocklist.printRefused(self.stderr, self.globals, self.color, reply);
            return error.ExportStopped;
        };
        defer outcome.deinit();
        if (outcome.value.refused("no_list")) return self.stop(.daemon_error, "No list is named {s}. Lists: fail2zig blocklist list\n", .{name});
        if (outcome.value.refused("list_replaced")) return self.stop(.daemon_error, "error: list {s} was replaced during the export; run it again\n", .{name});
        var reason_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        return self.stop(.daemon_error, "error: {s}\n", .{format.renderDiagnostic(&reason_buffer, outcome.value.reason())});
    }

    fn malformed(self: *Walk, page_number: usize) error{ExportStopped} {
        return self.stop(.daemon_error, "error: malformed blocklist_entries response from daemon at page {d}; no file was written\n", .{page_number});
    }

    fn lost(self: *Walk, page_number: usize, message: []const u8) error{ExportStopped} {
        if (page_number == 1) return self.stop(.connection_failed, "error: {s}\n", .{message});
        var count_buffer: [32]u8 = undefined;
        return self.stop(.connection_failed, "error: the daemon stopped answering after {s} entries; no file was written\n", .{format.formatGrouped(&count_buffer, self.written)});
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

    fn writeHeader(self: *Walk, writer: *std.Io.Writer, page: Page) !void {
        var time_buffer: [32]u8 = undefined;
        const time = format.formatUtc(&time_buffer, page.loaded_us);
        // Why: formatUtc writes a printed time as YYYY-MM-DD HH:MM:SS, so a 19-byte result is a time and anything else is its word.
        if (time.len != 19) return self.malformed(1);
        try writer.print("# fail2zig blocklist {s}\n# {d} entries, loaded {s}T{s}Z, sha256 {s}\n", .{ self.name, page.entries, time[0..10], time[11..19], page.sha256 });
    }
};

// Does:  True when text is a SHA-256 digest as the daemon shows it: 64 lowercase hex digits.
fn isDigest(text: []const u8) bool {
    if (text.len != 64) return false;
    for (text) |byte| if (!std.ascii.isDigit(byte) and !(byte >= 'a' and byte <= 'f')) return false;
    return true;
}
