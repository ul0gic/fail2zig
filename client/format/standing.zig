// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders a page of standing entries as the daemon's JSON, plain key lines, or a table with the ceiling, set state and next page.
// Holds: Every daemon string in plain and table output passes through writeEscaped or renderDiagnostic, and a set not confirmed is named.

const std = @import("std");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const terminalColumns = @import("shared.zig").terminalColumns;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const writeEscaped = @import("shared.zig").writeEscaped;
const padRightPrint = @import("shared.zig").padRightPrint;
const colWidth = @import("shared.zig").colWidth;
const writeCell = @import("shared.zig").writeCell;
const formatUtc = @import("shared.zig").formatUtc;
const formatUtcZone = @import("shared.zig").formatUtcZone;
const formatGrouped = @import("shared.zig").formatGrouped;
const Forwarding = @import("shared.zig").Forwarding;
const plainObject = @import("shared.zig").plainObject;
const StandingSet = @import("status_sources.zig").StandingSet;
const record = @import("record.zig");
const Record = record.Record;

const StandingPayload = struct {
    entries: ?u64 = null,
    ceiling: ?u64 = null,
    sets: []const StandingSet = &.{},
    items: []const Record = &.{},
    next_cursor: ?[]const u8 = null,
};

// Does:  The filter and page size the operator asked for, repeated in the next-page command.
pub const StandingView = struct {
    origin: ?[]const u8 = null,
    limit: ?u32 = null,
};

pub fn formatStanding(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color, view: StandingView) !void {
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
            try writer.print("error: could not parse standing payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try plainObject(out, parsed.value);
    } else {
        const parsed = std.json.parseFromSlice(StandingPayload, allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse standing payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try writeStandingTable(out, parsed.value, color, terminalColumns(), view);
    }
    try out.flush();
}

// Does:  The cells of one table row, rendered once so the column widths and the row agree.
const Row = struct {
    entry_buffer: [diagnostic_max_bytes]u8 = undefined,
    placed_by_buffer: [record.placed_by_max_bytes + 10]u8 = undefined,
    strike_buffer: [4]u8 = undefined,
    placed_buffer: [32]u8 = undefined,
    set_buffer: [diagnostic_max_bytes + 10]u8 = undefined,
    cells: [5][]const u8 = undefined,

    fn fill(self: *Row, item: Record) void {
        self.cells = .{
            record.entryText(&self.entry_buffer, item),
            self.placedBy(item),
            record.strikeText(&self.strike_buffer, item),
            formatUtc(&self.placed_buffer, if (item.promoted) |promoted| promoted.at_us orelse item.placed_us else item.placed_us),
            self.setName(item),
        };
    }

    fn placedBy(self: *Row, item: Record) []const u8 {
        var name_buffer: [record.placed_by_max_bytes]u8 = undefined;
        const name = record.placedBy(&name_buffer, item);
        if (item.promoted == null) return std.fmt.bufPrint(&self.placed_by_buffer, "{s}", .{name}) catch "-";
        return std.fmt.bufPrint(&self.placed_by_buffer, "{s}, promoted", .{name}) catch "-";
    }

    // Why: A list spans several sets, so its row names none; its entries are read with blocklist export.
    fn setName(self: *Row, item: Record) []const u8 {
        if (record.isOrigin(item, "list")) return "-";
        const set = item.set orelse return "-";
        var name_buffer: [diagnostic_max_bytes]u8 = undefined;
        const name = renderDiagnostic(&name_buffer, set.name orelse return "-");
        if (item.pending == true) return std.fmt.bufPrint(&self.set_buffer, "{s} (pending)", .{name}) catch "-";
        return std.fmt.bufPrint(&self.set_buffer, "{s}", .{name}) catch "-";
    }
};

const headers = [5][]const u8{ "ENTRY", "PLACED BY", "STRIKE", "PLACED (UTC)", "SET" };
const stacked_labels = [5][]const u8{ "ENTRY:     ", "PLACED BY: ", "STRIKE:    ", "PLACED:    ", "SET:       " };

fn writeStandingTable(writer: *std.Io.Writer, payload: StandingPayload, color: Color, columns: usize, view: StandingView) !void {
    if (payload.items.len == 0) {
        var origin_buffer: [diagnostic_max_bytes]u8 = undefined;
        if (view.origin) |origin| {
            try writer.print("No standing entries of origin {s}.\n", .{renderDiagnostic(&origin_buffer, origin)});
        } else {
            try writer.writeAll("No standing entries.\n");
        }
    } else {
        var widths: [5]usize = undefined;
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
        for (payload.items, 0..) |item, index| {
            var row: Row = .{};
            row.fill(item);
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
        }
    }
    var held_buffer: [32]u8 = undefined;
    var ceiling_buffer: [32]u8 = undefined;
    if (payload.entries) |held| if (payload.ceiling) |ceiling|
        try writer.print("Standing holds {s} of {s} entries.\n", .{ formatGrouped(&held_buffer, held), formatGrouped(&ceiling_buffer, ceiling) });
    try writeSetsLine(writer, payload.sets, color);
    if (payload.next_cursor) |cursor| {
        var origin_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.writeAll("Next page: fail2zig standing");
        if (view.origin) |origin| try writer.print(" --origin {s}", .{renderDiagnostic(&origin_buffer, origin)});
        if (view.limit) |limit| try writer.print(" --limit {d}", .{limit});
        try writer.writeAll(" --cursor ");
        try writeEscaped(writer, cursor);
        try writer.writeAll("\n");
    }
}

// Does:  Says every set is confirmed with the oldest confirmation, or names each set that is not and its reload progress.
fn writeSetsLine(writer: *std.Io.Writer, sets: []const StandingSet, color: Color) !void {
    if (sets.len == 0) return;
    var oldest: ?i64 = null;
    var unconfirmed: usize = 0;
    for (sets) |set| {
        if (set.confirmed != true) unconfirmed += 1;
        if (set.confirmed_us) |at| oldest = if (oldest) |earlier| @min(earlier, at) else at;
    }
    try writer.writeAll("Sets: ");
    if (unconfirmed == 0) {
        try writer.writeAll("all ");
        try color.on(writer, Color.green);
        try writer.writeAll("confirmed");
        try color.off(writer);
        var time_buffer: [36]u8 = undefined;
        if (oldest) |at| try writer.print(", oldest {s}", .{formatUtcZone(&time_buffer, at)});
        return writer.writeAll("\n");
    }
    var written: usize = 0;
    for (sets) |set| {
        if (set.confirmed == true) continue;
        var name_buffer: [diagnostic_max_bytes]u8 = undefined;
        if (written != 0) try writer.writeAll("; ");
        written += 1;
        try writer.print("{s} ", .{renderDiagnostic(&name_buffer, set.name orelse "-")});
        try color.on(writer, Color.yellow);
        try writer.writeAll("NOT CONFIRMED");
        try color.off(writer);
        if (set.reload) |reload| if (reload.percent) |percent| try writer.print(" (reload {d}%)", .{percent});
    }
    try writer.writeAll("\n");
}
