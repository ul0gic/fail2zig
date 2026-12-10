// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Decodes the daemon's block list rows and renders the blocklist list table, a list's state words and byte sizes.
// Holds: Every daemon string reaches the terminal through renderDiagnostic, and a list whose set is not confirmed says NOT CONFIRMED.

const std = @import("std");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const terminalColumns = @import("shared.zig").terminalColumns;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const formatUtc = @import("shared.zig").formatUtc;
const formatGrouped = @import("shared.zig").formatGrouped;
const writeSpaces = @import("shared.zig").writeSpaces;
const padRightPrint = @import("shared.zig").padRightPrint;
const writeCell = @import("shared.zig").writeCell;
const Forwarding = @import("shared.zig").Forwarding;
const plainObject = @import("shared.zig").plainObject;

pub const Load = struct {
    request_id: ?[]const u8 = null,
    state: ?[]const u8 = null,
    phase: ?[]const u8 = null,
    percent: ?u64 = null,
    entries: ?u64 = null,
    started_us: ?i64 = null,
    ended_us: ?i64 = null,
    refusal: ?[]const u8 = null,

    pub fn is(self: Load, state: []const u8) bool {
        return std.mem.eql(u8, self.state orelse "", state);
    }
};

pub const ListSet = struct {
    confirmed: ?bool = null,
    confirmed_us: ?i64 = null,
};

pub const Row = struct {
    name: []const u8,
    state: ?[]const u8 = null,
    entries: ?u64 = null,
    loaded_us: ?i64 = null,
    sha256: ?[]const u8 = null,
    // Does:  The load whose edition is in force, so a loader tells its own published edition from one that replaced it.
    load_id: ?u64 = null,
    set: ?ListSet = null,
    load: ?Load = null,

    pub fn loaded(self: Row) bool {
        return std.mem.eql(u8, self.state orelse "", "loaded");
    }
};

pub const Standing = struct {
    available: bool,
    // Does:  The count held; null before the daemon's first pool sample.
    entries: ?u64,
    ceiling: u64,
    ceiling_setting: []const u8,
};

// Holds: Every limit is the daemon's; a reply without one fails to decode, and a null width limit means the daemon has none set.
pub const Limits = struct {
    lists: u64,
    chunk_entries: u64,
    min_prefix_v4: ?u8,
    min_prefix_v6: ?u8,
};

pub const Lists = struct {
    standing: Standing,
    limits: Limits,
    items: []const Row,

    pub fn find(self: Lists, name: []const u8) ?Row {
        for (self.items) |row| if (std.mem.eql(u8, row.name, name)) return row;
        return null;
    }

    // Does:  The list whose load or removal is running; the daemon runs one at a time.
    pub fn running(self: Lists) ?Row {
        for (self.items) |row| if (row.load) |load| if (load.is("loading") or load.is("removing")) return row;
        return null;
    }
};

// Does:  A count as grouped digits, or "unknown" for a count the daemon has not sampled yet, as status prints it.
pub fn formatCount(buffer: *[32]u8, count: ?u64) []const u8 {
    return if (count) |n| formatGrouped(buffer, n) else "unknown";
}

pub fn formatBlocklists(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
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
            try writer.print("error: could not parse blocklists payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try plainObject(out, parsed.value);
    } else {
        const parsed = std.json.parseFromSlice(Lists, allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse blocklists payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        const rows = try allocator.dupe(Row, parsed.value.items);
        defer allocator.free(rows);
        std.mem.sort(Row, rows, {}, nameLess);
        try writeTable(out, rows, parsed.value.standing, color, terminalColumns());
    }
    try out.flush();
}

fn nameLess(_: void, a: Row, b: Row) bool {
    return std.mem.lessThan(u8, a.name, b.name);
}

// Does:  The cells of one row as text, rendered once so the widths and the row agree; the state is written last with its colours.
const Cells = struct {
    name_buffer: [diagnostic_max_bytes]u8 = undefined,
    entries_buffer: [32]u8 = undefined,
    loaded_buffer: [32]u8 = undefined,
    sha_buffer: [diagnostic_max_bytes]u8 = undefined,
    name: []const u8 = "",
    entries: []const u8 = "",
    loaded: []const u8 = "",
    sha: []const u8 = "",
    state_len: usize = 0,

    fn fill(self: *Cells, row: Row) void {
        self.name = renderDiagnostic(&self.name_buffer, row.name);
        const in_force = row.loaded();
        self.entries = if (in_force) if (row.entries) |n| formatGrouped(&self.entries_buffer, n) else "-" else "-";
        self.loaded = if (in_force) formatUtc(&self.loaded_buffer, row.loaded_us) else "-";
        const sha = if (in_force) renderDiagnostic(&self.sha_buffer, row.sha256 orelse "-") else "-";
        // Why: Twelve hex digits tell editions apart at a glance; the whole digest is in the json output.
        self.sha = sha[0..@min(sha.len, 12)];
        var measure_buffer: [256]u8 = undefined;
        var measure: std.Io.Writer = .fixed(&measure_buffer);
        writeState(&measure, .{ .enabled = false }, row) catch {};
        self.state_len = measure.end;
    }
};

const loaded_width = "2026-11-29 03:00:11".len;
const sha_width = 12;

fn writeTable(writer: *std.Io.Writer, rows: []const Row, standing: Standing, color: Color, columns: usize) !void {
    var held_buffer: [32]u8 = undefined;
    var ceiling_buffer: [32]u8 = undefined;
    const held = formatCount(&held_buffer, standing.entries);
    const ceiling = formatGrouped(&ceiling_buffer, standing.ceiling);
    if (rows.len == 0) {
        try writer.writeAll("No lists are loaded.\n");
        return writer.print("Standing holds {s} of {s}.\n", .{ held, ceiling });
    }
    var name_width: usize = "NAME".len;
    var entries_width: usize = "ENTRIES".len;
    var state_width: usize = "STATE".len;
    var total_entries: u64 = 0;
    for (rows) |row| {
        var cells: Cells = .{};
        cells.fill(row);
        name_width = @max(name_width, cells.name.len);
        entries_width = @max(entries_width, cells.entries.len);
        state_width = @max(state_width, cells.state_len);
        if (row.loaded()) total_entries += row.entries orelse 0;
    }
    name_width += 2;
    const width = name_width + entries_width + 4 + loaded_width + 2 + sha_width + 2 + state_width;
    if (width <= columns) {
        try color.on(writer, Color.bold);
        try padRightPrint(writer, "NAME", name_width);
        try writeSpaces(writer, entries_width - "ENTRIES".len);
        try writer.writeAll("ENTRIES    ");
        try padRightPrint(writer, "LOADED (UTC)", loaded_width + 2);
        try padRightPrint(writer, "SHA-256", sha_width + 2);
        try writer.writeAll("STATE");
        try color.off(writer);
        try writer.writeAll("\n");
        for (rows) |row| {
            var cells: Cells = .{};
            cells.fill(row);
            try padRightPrint(writer, cells.name, name_width);
            try writeSpaces(writer, entries_width - cells.entries.len);
            try writer.writeAll(cells.entries);
            try writeSpaces(writer, 4);
            try padRightPrint(writer, cells.loaded, loaded_width + 2);
            try padRightPrint(writer, cells.sha, sha_width + 2);
            try writeState(writer, color, row);
            try writer.writeAll("\n");
        }
    } else {
        const labels = [_][]const u8{ "NAME:     ", "ENTRIES:  ", "LOADED:   ", "SHA-256:  " };
        const value_width = @max(@as(usize, 4), columns -| labels[0].len);
        for (rows, 0..) |row, index| {
            if (index != 0) try writer.writeAll("\n");
            var cells: Cells = .{};
            cells.fill(row);
            for (labels, [_][]const u8{ cells.name, cells.entries, cells.loaded, cells.sha }) |label, cell| {
                try writer.writeAll(label);
                try writeCell(writer, cell, value_width);
                try writer.writeAll("\n");
            }
            try writer.writeAll("STATE:    ");
            try writeState(writer, color, row);
            try writer.writeAll("\n");
        }
    }
    var total_buffer: [32]u8 = undefined;
    try writer.print("Total: {d} list{s}, {s} entries. Standing holds {s} of {s}.\n", .{
        rows.len,
        if (rows.len == 1) "" else "s",
        formatGrouped(&total_buffer, total_entries),
        held,
        ceiling,
    });
}

// Does:  Writes a list's STATE words: whether an edition is in force, whether its set is confirmed, and its running or last failed load.
pub fn writeState(writer: *std.Io.Writer, color: Color, row: Row) !void {
    if (row.load) |load| if (load.is("removing")) return writer.print("removing {d}%", .{load.percent orelse 0});
    const in_force = row.loaded();
    if (in_force) {
        try color.on(writer, Color.green);
        try writer.writeAll("loaded");
        try color.off(writer);
        if (row.set) |set| if (set.confirmed == false) {
            try writer.writeAll("; set ");
            try color.on(writer, Color.yellow);
            try writer.writeAll("NOT CONFIRMED");
            try color.off(writer);
        };
    } else try writer.writeAll("no edition");
    const load = row.load orelse return;
    if (load.is("loading")) {
        try writer.writeAll("; ");
        try color.on(writer, Color.yellow);
        try writer.writeAll("loading");
        try color.off(writer);
        return writer.print("{s} {d}%", .{ if (in_force) " a new edition" else "", load.percent orelse 0 });
    }
    var state_buffer: [diagnostic_max_bytes]u8 = undefined;
    var time_buffer: [32]u8 = undefined;
    try writer.writeAll("; last load ");
    try color.on(writer, Color.red);
    try writer.writeAll(renderDiagnostic(&state_buffer, load.state orelse "-"));
    try color.off(writer);
    try writer.print(" {s}", .{formatUtc(&time_buffer, load.ended_us)});
}

// Does:  Writes a byte count in binary units with one decimal, moving up a unit from a tenth of it: 61.2 KiB, 0.6 MiB.
pub fn formatSize(buffer: *[32]u8, bytes: u64) []const u8 {
    const units = [_][]const u8{ "KiB", "MiB", "GiB", "TiB" };
    var value: f64 = @floatFromInt(bytes);
    if (value < 102.4) return std.fmt.bufPrint(buffer, "{d} bytes", .{bytes}) catch "-";
    value /= 1024;
    var unit: usize = 0;
    while (value >= 102.4 and unit + 1 < units.len) : (unit += 1) value /= 1024;
    return std.fmt.bufPrint(buffer, "{d:.1} {s}", .{ value, units[unit] }) catch "-";
}
