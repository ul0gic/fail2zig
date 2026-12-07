// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders the activity replies: bans placed per window with the span the records cover, repeat offenders and promotion candidates.
// Holds: JSON output is the daemon's reply unchanged, and every daemon string in a table passes through renderDiagnostic or writeEscaped.

const std = @import("std");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const writeEscaped = @import("shared.zig").writeEscaped;
const padRightPrint = @import("shared.zig").padRightPrint;
const writeSpaces = @import("shared.zig").writeSpaces;
const colWidth = @import("shared.zig").colWidth;
const writeCell = @import("shared.zig").writeCell;
const formatUtc = @import("shared.zig").formatUtc;
const formatGrouped = @import("shared.zig").formatGrouped;
const plainObject = @import("shared.zig").plainObject;
const Forwarding = @import("shared.zig").Forwarding;

// Why: The bare command shows the first 10 rows of each list; a list with more names the command that pages it.
pub const activity_section_rows: u32 = 10;

const Window = struct { seconds: ?u64 = null, placed: ?u64 = null, covered_s: ?u64 = null };
const WindowsPayload = struct { records_since_us: ?i64 = null, windows: []const Window = &.{} };

const Offender = struct {
    address: ?[]const u8 = null,
    strike: ?u8 = null,
    state: ?[]const u8 = null,
    jail: ?[]const u8 = null,
    last_ended_us: ?i64 = null,
    window_ends_us: ?i64 = null,
};

const Candidate = struct {
    address: ?[]const u8 = null,
    strike: ?u8 = null,
    state: ?[]const u8 = null,
    jail: ?[]const u8 = null,
    cause: ?[]const u8 = null,
};

fn Page(comptime Item: type) type {
    return struct { items: []const Item = &.{}, next_cursor: ?[]const u8 = null };
}

const offenders_title = "Repeat offenders (strike 2 or higher, strike window open)";
const offender_headers = [6][]const u8{ "ADDRESS", "STRIKE", "STATE", "JAIL", "LAST BAN ENDED (UTC)", "COUNT RESETS (UTC)" };
const candidates_title = "Promotion candidates (the next offence is permanent, or a fourth strike waits for room in standing)";
const candidate_headers = [5][]const u8{ "ADDRESS", "STRIKE", "STATE", "JAIL", "WAITING" };
const candidates_hint = "Ban one for good now: fail2zig promote <address> (active) or fail2zig ban <address> --permanent\n";
// Why: STATE is the third column of both lists, and its live words take the state colour.
const state_column: usize = 2;

pub fn formatActivityWindows(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    if (try writeData(allocator, writer, payload_json, fmt)) return;
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    const parsed = try std.json.parseFromSlice(WindowsPayload, allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    defer parsed.deinit();
    try writeWindows(out, parsed.value, color);
    try out.flush();
}

pub fn formatActivityOffenders(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    return formatList(Offender, allocator, writer, payload_json, fmt, color);
}

pub fn formatActivityCandidates(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    return formatList(Candidate, allocator, writer, payload_json, fmt, color);
}

// Does:  Draws the bare command's table output from the activity, offenders and candidates replies, in that order.
pub fn formatActivity(allocator: std.mem.Allocator, writer: *std.Io.Writer, payloads: [3][]const u8, color: Color) !void {
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true, .allocate = .alloc_always };
    const windows = try std.json.parseFromSlice(WindowsPayload, allocator, payloads[0], options);
    defer windows.deinit();
    const offenders = try std.json.parseFromSlice(Page(Offender), allocator, payloads[1], options);
    defer offenders.deinit();
    const candidates = try std.json.parseFromSlice(Page(Candidate), allocator, payloads[2], options);
    defer candidates.deinit();
    try writeWindows(out, windows.value, color);
    try out.writeAll("\n");
    try writeSection(Offender, allocator, out, offenders.value, color);
    if (offenders.value.next_cursor != null) try out.writeAll("More: fail2zig activity offenders\n");
    try out.writeAll("\n");
    try writeSection(Candidate, allocator, out, candidates.value, color);
    if (candidates.value.next_cursor != null) try out.writeAll("More: fail2zig activity candidates\n");
    if (candidates.value.items.len != 0) try out.writeAll(candidates_hint);
    try out.flush();
}

// Does:  Prints JSON output as the daemon sent it and plain output as key lines; false for table output, which the caller draws.
fn writeData(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat) !bool {
    switch (fmt) {
        .json => {
            try writer.writeAll(payload_json);
            if (payload_json.len == 0 or payload_json[payload_json.len - 1] != '\n') try writer.writeAll("\n");
        },
        .plain => {
            const parsed = try std.json.parseFromSlice(std.json.Value, allocator, payload_json, .{ .allocate = .alloc_always });
            defer parsed.deinit();
            try plainObject(writer, parsed.value);
        },
        .table => return false,
    }
    return true;
}

fn formatList(comptime Item: type, allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    if (try writeData(allocator, writer, payload_json, fmt)) return;
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    const parsed = try std.json.parseFromSlice(Page(Item), allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
    defer parsed.deinit();
    try writeSection(Item, allocator, out, parsed.value, color);
    if (Item == Candidate and parsed.value.items.len != 0) try out.writeAll(candidates_hint);
    if (parsed.value.next_cursor) |cursor| {
        try out.writeAll(if (Item == Offender) "Next page: fail2zig activity offenders --cursor " else "Next page: fail2zig activity candidates --cursor ");
        try writeEscaped(out, cursor);
        try out.writeAll("\n");
    }
    try out.flush();
}

fn writeWindows(writer: *std.Io.Writer, payload: WindowsPayload, color: Color) !void {
    var label_buffers: [4][32]u8 = undefined;
    var bans_buffers: [4][32]u8 = undefined;
    const shown = payload.windows[0..@min(payload.windows.len, label_buffers.len)];
    var label_width: usize = "WINDOW".len;
    var bans_width: usize = "BANS".len;
    var labels: [4][]const u8 = undefined;
    var bans: [4][]const u8 = undefined;
    for (shown, 0..) |window, index| {
        labels[index] = windowLabel(&label_buffers[index], window.seconds);
        bans[index] = if (window.placed) |placed| formatGrouped(&bans_buffers[index], placed) else "-";
        label_width = @max(label_width, labels[index].len);
        bans_width = @max(bans_width, bans[index].len);
    }
    try color.on(writer, Color.bold);
    try writer.writeAll("Bans placed\n");
    try padRightPrint(writer, "WINDOW", label_width + 2);
    try padLeftPrint(writer, "BANS", bans_width);
    try writer.writeAll("    RECORDS COVER");
    try color.off(writer);
    try writer.writeAll("\n");
    for (shown, 0..) |window, index| {
        try padRightPrint(writer, labels[index], label_width + 2);
        try padLeftPrint(writer, bans[index], bans_width);
        try writer.writeAll("    ");
        try writeCoverage(writer, window, payload.records_since_us, color);
        try writer.writeAll("\n");
    }
}

fn padLeftPrint(writer: *std.Io.Writer, s: []const u8, width: usize) !void {
    if (s.len < width) try writeSpaces(writer, width - s.len);
    try writer.writeAll(s);
}

fn windowLabel(buffer: *[32]u8, seconds: ?u64) []const u8 {
    const value = seconds orelse return "-";
    if (value == 3_600) return "1 hour";
    if (value % 3_600 == 0 and value <= 86_400) return std.fmt.bufPrint(buffer, "{d} hours", .{value / 3_600}) catch "-";
    if (value % 86_400 == 0) return std.fmt.bufPrint(buffer, "{d} days", .{value / 86_400}) catch "-";
    return std.fmt.bufPrint(buffer, "{d} seconds", .{value}) catch "-";
}

fn writeCoverage(writer: *std.Io.Writer, window: Window, records_since_us: ?i64, color: Color) !void {
    const seconds = window.seconds orelse return writer.writeAll("-");
    const covered = window.covered_s orelse return writer.writeAll("-");
    if (covered >= seconds) return writer.writeAll("the whole window");
    var span_buffer: [32]u8 = undefined;
    try color.on(writer, Color.yellow);
    try writer.print("{s} of it", .{spanText(&span_buffer, covered)});
    if (records_since_us) |since| {
        var time_buffer: [32]u8 = undefined;
        try writer.print(" (records start {s} UTC)", .{formatUtc(&time_buffer, since)});
    }
    try color.off(writer);
}

// Does:  Writes a span as its largest unit and the next one when that is not zero: 9d 4h, 4h 10m, 10m.
fn spanText(buffer: *[32]u8, seconds: u64) []const u8 {
    const sizes = [_]u64{ 86_400, 3_600, 60, 1 };
    const suffixes = "dhms";
    for (sizes, 0..) |size, index| {
        const count = seconds / size;
        if (count == 0) continue;
        const next = if (index + 1 < sizes.len) (seconds % size) / sizes[index + 1] else 0;
        if (next == 0) return std.fmt.bufPrint(buffer, "{d}{c}", .{ count, suffixes[index] }) catch "-";
        return std.fmt.bufPrint(buffer, "{d}{c} {d}{c}", .{ count, suffixes[index], next, suffixes[index + 1] }) catch "-";
    }
    return "0s";
}

fn writeSection(comptime Item: type, allocator: std.mem.Allocator, writer: *std.Io.Writer, page: Page(Item), color: Color) !void {
    const title = if (Item == Offender) offenders_title else candidates_title;
    const headers = if (Item == Offender) offender_headers else candidate_headers;
    const columns = headers.len;
    try color.on(writer, Color.bold);
    try writer.writeAll(title);
    try color.off(writer);
    try writer.writeAll("\n");
    if (page.items.len == 0) return writer.writeAll("none\n");
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rows = try arena.alloc([columns][]const u8, page.items.len);
    var widths: [columns]usize = undefined;
    for (headers, &widths) |header, *width| width.* = header.len;
    for (page.items, rows) |item, *row| {
        row.* = try cells(Item, arena, item);
        for (row.*, &widths) |cell, *width| width.* = @max(width.*, cell.len);
    }
    for (headers, &widths) |header, *width| width.* = colWidth(header, width.*) + 1;
    try color.on(writer, Color.bold);
    for (headers, widths, 0..) |header, width, index| {
        if (index + 1 == columns) try writer.writeAll(header) else try padRightPrint(writer, header, width);
    }
    try color.off(writer);
    try writer.writeAll("\n");
    for (rows) |row| {
        for (row, widths, 0..) |cell, width, index| {
            const live = index == state_column and (std.mem.eql(u8, cell, "active") or std.mem.eql(u8, cell, "standing"));
            if (live) try color.on(writer, Color.cyan);
            if (index + 1 == columns) try writer.writeAll(cell) else try writeCell(writer, cell, width);
            if (live) try color.off(writer);
        }
        try writer.writeAll("\n");
    }
}

fn cells(comptime Item: type, arena: std.mem.Allocator, item: Item) ![if (Item == Offender) offender_headers.len else candidate_headers.len][]const u8 {
    var name_buffer: [diagnostic_max_bytes]u8 = undefined;
    var time_buffer: [32]u8 = undefined;
    const address = try arena.dupe(u8, renderDiagnostic(&name_buffer, item.address orelse "-"));
    const strike = if (item.strike) |strike| try std.fmt.allocPrint(arena, "{d}", .{strike}) else "-";
    const state = try arena.dupe(u8, stateText(&name_buffer, item.state));
    const jail = try arena.dupe(u8, renderDiagnostic(&name_buffer, item.jail orelse "-"));
    if (Item == Offender) {
        const last_ended = try arena.dupe(u8, formatUtc(&time_buffer, item.last_ended_us));
        const resets = try arena.dupe(u8, formatUtc(&time_buffer, item.window_ends_us));
        return .{ address, strike, state, jail, last_ended, resets };
    }
    return .{ address, strike, state, jail, try arena.dupe(u8, waitingText(&name_buffer, item.cause)) };
}

fn stateText(buffer: *[diagnostic_max_bytes]u8, state: ?[]const u8) []const u8 {
    const word = state orelse return "-";
    if (std.mem.eql(u8, word, "not_banned")) return "not banned";
    return renderDiagnostic(buffer, word);
}

// Does:  What a candidate waits for: nothing at strike three, or room in standing for a fourth strike held as a 7-day ban.
fn waitingText(buffer: *[diagnostic_max_bytes]u8, cause: ?[]const u8) []const u8 {
    const word = cause orelse return "-";
    if (std.mem.eql(u8, word, "strike_three")) return "-";
    if (std.mem.eql(u8, word, "ceiling")) return "standing is full";
    if (std.mem.eql(u8, word, "unavailable")) return "standing unavailable (ipset)";
    return renderDiagnostic(buffer, word);
}
