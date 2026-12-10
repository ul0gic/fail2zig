// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders a page of closed ban records as the daemon's JSON, plain key lines, or a table or stacked rows fitted to the terminal.
// Holds: Every daemon-supplied string in plain and table output passes through writeEscaped or renderDiagnostic before the terminal.

const std = @import("std");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const terminalColumns = @import("shared.zig").terminalColumns;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const writeEscaped = @import("shared.zig").writeEscaped;
const writeMatchedLine = @import("shared.zig").writeMatchedLine;
const padRightPrint = @import("shared.zig").padRightPrint;
const colWidth = @import("shared.zig").colWidth;
const writeCell = @import("shared.zig").writeCell;
const formatUtc = @import("shared.zig").formatUtc;
const Forwarding = @import("shared.zig").Forwarding;
const plainObject = @import("shared.zig").plainObject;
const record = @import("record.zig");
const Record = record.Record;

pub const HistoryPayload = struct {
    generation: ?[]const u8 = null,
    items: []const Record = &.{},
    next_cursor: ?[]const u8 = null,
};

pub fn formatHistory(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    return formatHistoryWithDetails(allocator, writer, payload_json, fmt, color, false);
}

pub fn formatHistoryDetailed(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    return formatHistoryWithDetails(allocator, writer, payload_json, fmt, color, true);
}

fn formatHistoryWithDetails(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color, details: bool) !void {
    if (fmt == .json) {
        try writer.writeAll(payload_json);
        if (payload_json.len == 0 or payload_json[payload_json.len - 1] != '\n') try writer.writeAll("\n");
        return;
    }
    // Why: Rows go out a cell and a padding byte at a time and stdout has no buffer, so without this each one is its own write.
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    if (fmt == .plain) {
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, payload_json, .{ .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse history payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try plainObject(out, parsed.value);
    } else {
        const parsed = std.json.parseFromSlice(HistoryPayload, allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse history payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try writeHistoryTable(out, parsed.value, color, terminalColumns(), details);
    }
    try out.flush();
}

// Does:  The cells of one table row, rendered once so the column widths and the row agree.
const Row = struct {
    entry_buffer: [diagnostic_max_bytes]u8 = undefined,
    placed_by_buffer: [record.placed_by_max_bytes]u8 = undefined,
    strike_buffer: [4]u8 = undefined,
    term_buffer: [32]u8 = undefined,
    placed_buffer: [32]u8 = undefined,
    confirmed_buffer: [32]u8 = undefined,
    end_buffer: [diagnostic_max_bytes]u8 = undefined,
    ended_buffer: [32]u8 = undefined,
    cells: [8][]const u8 = undefined,

    fn fill(self: *Row, item: Record) void {
        self.cells = .{
            record.entryText(&self.entry_buffer, item),
            record.placedBy(&self.placed_by_buffer, item),
            record.strikeText(&self.strike_buffer, item),
            record.termText(&self.term_buffer, item),
            formatUtc(&self.placed_buffer, item.placed_us),
            formatUtc(&self.confirmed_buffer, item.confirmed_us),
            record.endText(&self.end_buffer, item),
            record.endedText(&self.ended_buffer, item),
        };
    }
};

const headers = [8][]const u8{ "ADDRESS", "PLACED BY", "STRIKE", "TERM", "PLACED (UTC)", "CONFIRMED (UTC)", "END", "ENDED (UTC)" };
const stacked_labels = [8][]const u8{ "ADDRESS:   ", "PLACED BY: ", "STRIKE:    ", "TERM:      ", "PLACED:    ", "CONFIRMED: ", "END:       ", "ENDED:     " };

fn writeHistoryTable(writer: *std.Io.Writer, payload: HistoryPayload, color: Color, columns: usize, details: bool) !void {
    if (payload.items.len == 0) {
        try writer.writeAll("No closed records.\n");
    } else {
        var widths: [8]usize = undefined;
        for (headers, &widths) |header, *width| width.* = header.len;
        for (payload.items) |item| {
            var row: Row = .{};
            row.fill(item);
            for (row.cells, &widths) |cell, *width| width.* = @max(width.*, cell.len);
        }
        var total: usize = 0;
        for (headers, &widths) |header, *width| {
            width.* = colWidth(header, width.*);
            total += width.*;
        }
        if (total <= columns) {
            try color.on(writer, Color.bold);
            for (headers, widths) |header, width| try padRightPrint(writer, header, width);
            try color.off(writer);
            try writer.writeAll("\n");
        }
        for (payload.items, 0..) |*item, index| {
            var row: Row = .{};
            row.fill(item.*);
            if (total <= columns) {
                for (row.cells, widths) |cell, width| try writeCell(writer, cell, width);
            } else {
                if (index != 0) try writer.writeAll("\n");
                const value_width = @max(@as(usize, 4), columns -| stacked_labels[0].len);
                for (row.cells, stacked_labels, 0..) |cell, label, cell_index| {
                    if (cell_index != 0) try writer.writeAll("\n");
                    try writer.writeAll(label);
                    try writeCell(writer, cell, value_width);
                }
            }
            try writer.writeAll("\n");
            if (details) try writeMatchedLine(writer, if (item.match) |*text| text[0..1] else null, columns);
        }
        try writer.print("Total: {d} records\n", .{payload.items.len});
    }
    if (payload.generation) |generation| {
        try writer.writeAll("generation: ");
        try writeEscaped(writer, generation);
        try writer.writeAll("\n");
    }
    if (payload.next_cursor) |cursor| {
        try writer.writeAll("more available: rerun with --cursor ");
        try writeEscaped(writer, cursor);
        try writer.writeAll("\n");
    }
}
