// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders the activity replies: bans placed per window and per jail, their time to kernel, repeat offenders and candidates.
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
const formatSpan = @import("shared.zig").formatSpan;
const plainObject = @import("shared.zig").plainObject;
const Forwarding = @import("shared.zig").Forwarding;

// Why: The bare command shows the first 10 rows of each list; a list with more names the command that pages it.
pub const activity_section_rows: u32 = 10;

// Does:  One window as the host's entry or a jail's sends it; a jail's carries only seconds, placed and previous.
const Window = struct {
    seconds: ?u64 = null,
    placed: ?u64 = null,
    previous: ?u64 = null,
    covered_s: ?u64 = null,
    confirmed: ?u64 = null,
    confirm_ms: ?u64 = null,
    slowest_ms: ?u64 = null,
};
// Does:  One jail's windows in the order of the host's; jail is null on the entry of the bans no named jail placed.
const JailWindows = struct { jail: ?[]const u8 = null, windows: []const Window = &.{} };
const WindowsPayload = struct { records_since_us: ?i64 = null, windows: []const Window = &.{}, jails: []const JailWindows = &.{} };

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
    try writeWindows(allocator, out, parsed.value, color);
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
    try writeWindows(allocator, out, windows.value, color);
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

// Does:  Draws the tables of the windows reply: bans placed with their change and coverage, bans by jail, and time to kernel.
fn writeWindows(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: WindowsPayload, color: Color) !void {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const rows = try arena.alloc([3][]const u8, payload.windows.len);
    var widths = [3]usize{ "WINDOW".len, "BANS".len, "CHANGE".len };
    for (payload.windows, rows) |window, *row| {
        var buffer: [32]u8 = undefined;
        row.* = .{ try arena.dupe(u8, windowLabel(&buffer, window.seconds)), try countText(arena, window.placed), try changeText(arena, window) };
        for (row.*, &widths) |cell, *width| width.* = @max(width.*, cell.len);
    }
    try color.on(writer, Color.bold);
    try writer.writeAll("Bans placed\n");
    try padRightPrint(writer, "WINDOW", widths[0] + 2);
    try padLeftPrint(writer, "BANS", widths[1]);
    try writer.writeAll("  ");
    try padLeftPrint(writer, "CHANGE", widths[2]);
    try writer.writeAll("    RECORDS COVER");
    try color.off(writer);
    try writer.writeAll("\n");
    for (payload.windows, rows) |window, row| {
        try padRightPrint(writer, row[0], widths[0] + 2);
        try padLeftPrint(writer, row[1], widths[1]);
        try writer.writeAll("  ");
        try padLeftPrint(writer, row[2], widths[2]);
        try writer.writeAll("    ");
        try writeCoverage(writer, window, payload.records_since_us, color);
        try writer.writeAll("\n");
    }
    try writer.writeAll("\n");
    try writeJails(arena, writer, payload, color);
    try writer.writeAll("\n");
    try writeKernelTimes(arena, writer, payload.windows, color);
}

// Does:  Draws a row per jail: under each window its bans, then their change against the span of the same length before.
fn writeJails(arena: std.mem.Allocator, writer: *std.Io.Writer, payload: WindowsPayload, color: Color) !void {
    const headers = try arena.alloc([]const u8, 1 + 2 * payload.windows.len);
    headers[0] = "JAIL";
    for (payload.windows, 0..) |window, index| {
        var buffer: [32]u8 = undefined;
        headers[1 + 2 * index] = try std.ascii.allocUpperString(arena, windowLabel(&buffer, window.seconds));
        headers[2 + 2 * index] = "+/-";
    }
    const rows = try arena.alloc([]const []const u8, payload.jails.len);
    for (payload.jails, rows) |jail, *row| {
        var name: [diagnostic_max_bytes]u8 = undefined;
        const line = try arena.alloc([]const u8, headers.len);
        line[0] = if (jail.jail) |value| try arena.dupe(u8, renderDiagnostic(&name, value)) else "(other)";
        for (0..payload.windows.len) |index| {
            const window: Window = if (index < jail.windows.len) jail.windows[index] else .{};
            line[1 + 2 * index] = try countText(arena, window.placed);
            line[2 + 2 * index] = try changeText(arena, window);
        }
        row.* = line;
    }
    try writeGrid(arena, writer, "By jail", headers, rows, color);
}

// Does:  Draws, for the bans placed in each window, how many the kernel confirmed and the average and slowest time that took.
fn writeKernelTimes(arena: std.mem.Allocator, writer: *std.Io.Writer, windows: []const Window, color: Color) !void {
    const headers = [_][]const u8{ "WINDOW", "CONFIRMED", "AVERAGE", "SLOWEST" };
    const rows = try arena.alloc([]const []const u8, windows.len);
    for (windows, rows) |window, *row| {
        var buffer: [32]u8 = undefined;
        const confirmed = window.confirmed orelse 0;
        const line = try arena.alloc([]const u8, headers.len);
        line[0] = try arena.dupe(u8, windowLabel(&buffer, window.seconds));
        line[1] = try countText(arena, window.confirmed);
        line[2] = if (confirmed == 0) "-" else try msText(arena, if (window.confirm_ms) |total| (total +| confirmed / 2) / confirmed else null);
        line[3] = if (confirmed == 0) "-" else try msText(arena, window.slowest_ms);
        row.* = line;
    }
    try writeGrid(arena, writer, "Time from decision to kernel", &headers, rows, color);
}

// Does:  Draws a titled table of cells, the first column left-aligned and the others right-aligned, or none when it has no row.
fn writeGrid(arena: std.mem.Allocator, writer: *std.Io.Writer, title: []const u8, headers: []const []const u8, rows: []const []const []const u8, color: Color) !void {
    const widths = try arena.alloc(usize, headers.len);
    for (headers, widths) |header, *width| width.* = header.len;
    for (rows) |row| for (row, widths) |cell, *width| {
        width.* = @max(width.*, cell.len);
    };
    try color.on(writer, Color.bold);
    try writer.writeAll(title);
    try writer.writeAll("\n");
    if (rows.len != 0) try writeGridRow(writer, headers, widths);
    try color.off(writer);
    if (rows.len == 0) return writer.writeAll("none\n");
    for (rows) |row| try writeGridRow(writer, row, widths);
}

fn writeGridRow(writer: *std.Io.Writer, line: []const []const u8, widths: []const usize) !void {
    for (line, widths, 0..) |cell, width, index| {
        if (index == 0) {
            try padRightPrint(writer, cell, width);
            continue;
        }
        try writer.writeAll("  ");
        try padLeftPrint(writer, cell, width);
    }
    try writer.writeAll("\n");
}

fn countText(arena: std.mem.Allocator, count: ?u64) ![]const u8 {
    var buffer: [32]u8 = undefined;
    return if (count) |value| arena.dupe(u8, formatGrouped(&buffer, value)) else "-";
}

fn msText(arena: std.mem.Allocator, ms: ?u64) ![]const u8 {
    var buffer: [32]u8 = undefined;
    return if (ms) |value| std.fmt.allocPrint(arena, "{s} ms", .{formatGrouped(&buffer, value)}) else "-";
}

// Does:  A window's bans against the span before it as +N, -N or 0, and - when the reply carries no earlier count.
fn changeText(arena: std.mem.Allocator, window: Window) ![]const u8 {
    const placed = window.placed orelse return "-";
    const previous = window.previous orelse return "-";
    if (placed == previous) return "0";
    var buffer: [32]u8 = undefined;
    const sign: u8 = if (placed > previous) '+' else '-';
    return std.fmt.allocPrint(arena, "{c}{s}", .{ sign, formatGrouped(&buffer, @max(placed, previous) - @min(placed, previous)) });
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
    try writer.print("{s} of it", .{formatSpan(&span_buffer, covered)});
    if (records_since_us) |since| {
        var time_buffer: [32]u8 = undefined;
        try writer.print(" (records start {s} UTC)", .{formatUtc(&time_buffer, since)});
    }
    try color.off(writer);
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
