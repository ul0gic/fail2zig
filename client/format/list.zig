// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders the active ban list as JSON, plain lines, a column table or stacked records fitted to the terminal width.
// Holds: Ban IP, jail and matched-line text pass through renderDiagnostic or the escaping matched-line writer before reaching the terminal.

const std = @import("std");
const shared = @import("shared");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const terminalColumns = @import("shared.zig").terminalColumns;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const repeatChar = @import("shared.zig").repeatChar;
const matchedText = @import("shared.zig").matchedText;
const writeMatchedLine = @import("shared.zig").writeMatchedLine;
const Forwarding = @import("shared.zig").Forwarding;
const padRightPrint = @import("shared.zig").padRightPrint;
const formatRemaining = @import("shared.zig").formatRemaining;
const formatOptU32Local = @import("shared.zig").formatOptU32Local;
const colWidth = @import("shared.zig").colWidth;
const writeCell = @import("shared.zig").writeCell;

// Does:  One active ban as a scopes page carries it; the daemon leaves out an unknown ban_count, and matches unless details were requested.
pub const Ban = struct {
    jail: ?[]const u8,
    scope: struct { address: []const u8, prefix: u8, subject_kind: []const u8 },
    lease: []const u8,
    deadline_us: ?i64,
    confirmed: ?bool,
    origin: ?[]const u8,
    expired: bool,
    id: ?[]const u8,
    strike: ?u8,
    held: ?[]const u8,
    ban_count: ?u32 = null,
    matches: []const []const u8 = &.{},

    pub fn network(self: Ban) bool {
        return std.mem.eql(u8, self.scope.subject_kind, "network");
    }

    fn permanent(self: Ban) bool {
        return std.mem.eql(u8, self.lease, "permanent");
    }

    pub fn expiryUs(self: Ban) ?i64 {
        return if (self.permanent()) null else self.deadline_us;
    }

    fn expiryS(self: Ban) ?i64 {
        return if (self.expiryUs()) |us| @divFloor(us, std.time.us_per_s) else null;
    }

    fn subject(self: Ban, buffer: *[64]u8) []const u8 {
        if (!self.network()) return self.scope.address;
        return std.fmt.bufPrint(buffer, "{s}/{d}", .{ self.scope.address, self.scope.prefix }) catch self.scope.address;
    }
};

pub fn formatList(writer: *std.Io.Writer, bans: []const Ban, fmt: OutputFormat, color: Color, details: bool) !void {
    const now = shared.clock.timestamp();
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    switch (fmt) {
        .json => try writeListJson(out, bans, details),
        .plain => try writeListPlain(out, bans, now, details),
        .table => try writeListTable(out, bans, color, now, terminalColumns(), details),
    }
    try out.flush();
}

fn writeListJson(writer: *std.Io.Writer, bans: []const Ban, details: bool) !void {
    var json: std.json.Stringify = .{ .writer = writer };
    try json.beginArray();
    for (bans) |ban| {
        var buffer: [64]u8 = undefined;
        const row = .{
            .ip = ban.subject(&buffer),
            .jail = ban.jail,
            .origin = ban.origin,
            .expired = ban.expired,
            .expiry_us = ban.expiryUs(),
            .ban_expiry = ban.expiryS(),
            .permanent = ban.permanent(),
            .ban_count = ban.ban_count,
            .enforced = ban.confirmed,
            .confirmed = ban.confirmed,
            .id = ban.id,
            .strike = ban.strike,
            .held = ban.held,
        };
        try json.beginObject();
        inline for (@typeInfo(@TypeOf(row)).@"struct".field_names) |name| {
            try json.objectField(name);
            try json.write(@field(row, name));
        }
        if (details) {
            try json.objectField("matches");
            try json.write(ban.matches);
        }
        try json.endObject();
    }
    try json.endArray();
    try writer.writeAll("\n");
}

fn remainingFromExpiry(ban_expiry: ?i64, now: i64) ?i64 {
    const exp = ban_expiry orelse return null;
    return std.math.sub(i64, exp, now) catch if (exp < now) std.math.minInt(i64) else std.math.maxInt(i64);
}

fn writeListPlain(writer: *std.Io.Writer, entries: []const Ban, now: i64, details: bool) !void {
    for (entries) |e| {
        var ip_buffer: [diagnostic_max_bytes]u8 = undefined;
        var subject_buffer: [64]u8 = undefined;
        var jail_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.print("{s}\t{s}\t{d}\t{d}", .{
            renderDiagnostic(&ip_buffer, e.subject(&subject_buffer)),
            if (e.jail) |jail| renderDiagnostic(&jail_buffer, jail) else "-",
            remainingFromExpiry(e.expiryS(), now) orelse 0,
            e.ban_count orelse 0,
        });
        if (details) {
            var matched: [diagnostic_max_bytes]u8 = undefined;
            try writer.print("\t{s}", .{matchedText(&matched, e.matches)});
        }
        try writer.writeAll("\n");
    }
}

fn writeListTable(writer: *std.Io.Writer, entries: []const Ban, color: Color, now: i64, columns: usize, details: bool) !void {
    if (entries.len == 0) {
        try writer.writeAll("No active bans.\n");
        return;
    }

    var ip_w: usize = 0;
    var jail_w: usize = 0;
    var origin_w: usize = 0;
    const strike_col = colWidth("STRIKE", 1);
    var time_w: usize = 0;
    var count_w: usize = 0;
    var confirmation_w: usize = 0;
    for (entries) |e| {
        var buffer: [diagnostic_max_bytes]u8 = undefined;
        var subject_buffer: [64]u8 = undefined;
        ip_w = @max(ip_w, renderDiagnostic(&buffer, e.subject(&subject_buffer)).len);
        jail_w = @max(jail_w, renderDiagnostic(&buffer, e.jail orelse "-").len);
        origin_w = @max(origin_w, renderDiagnostic(&buffer, e.origin orelse "-").len);
        time_w = @max(time_w, banExpiryText(e, now).len);
        count_w = @max(count_w, formatOptU32Local(e.ban_count).len);
        confirmation_w = @max(confirmation_w, confirmationText(e).len);
    }
    const ip_col = colWidth("IP ADDRESS", ip_w);
    const jail_col = colWidth("JAIL", jail_w);
    const origin_col = colWidth("ORIGIN", origin_w);
    const time_col = colWidth("TIME LEFT", time_w);
    const count_col = colWidth("BAN COUNT", count_w);
    const confirmation_col = colWidth("CONFIRMATION", confirmation_w);
    const full_width = ip_col + jail_col + origin_col + strike_col + time_col + confirmation_col + if (details) count_col else 0;
    if (full_width <= columns) return writeListColumns(writer, entries, color, now, .{ ip_col, jail_col, origin_col, strike_col, time_col, confirmation_col }, count_col, details, columns, details);
    // Why: 80 is the sum of the fixed widths passed below (25 + 13 + 10 + 7 + 12 + 13).
    if (columns >= 80) return writeListColumns(writer, entries, color, now, .{ 25, 13, 10, 7, 12, 13 }, 0, false, columns, details);
    try writeListStacked(writer, entries, color, now, columns, details);
}

fn writeListColumns(writer: *std.Io.Writer, entries: []const Ban, color: Color, now: i64, widths: [6]usize, count_col: usize, include_count: bool, columns: usize, details: bool) !void {
    const ip_col, const jail_col, const origin_col, const strike_col, const time_col, const confirmation_col = widths;
    try color.on(writer, Color.bold);
    try padRightPrint(writer, "IP ADDRESS", ip_col);
    try padRightPrint(writer, "JAIL", jail_col);
    try padRightPrint(writer, "ORIGIN", origin_col);
    try padRightPrint(writer, "STRIKE", strike_col);
    try padRightPrint(writer, "TIME LEFT", time_col);
    try padRightPrint(writer, "CONFIRMATION", confirmation_col);
    if (include_count) try padRightPrint(writer, "BAN COUNT", count_col);
    try color.off(writer);
    try writer.writeAll("\n");

    const total_w = ip_col + jail_col + origin_col + strike_col + time_col + confirmation_col + if (include_count) count_col else 0;
    try repeatChar(writer, '-', total_w);
    try writer.writeAll("\n");

    for (entries) |e| {
        var ip_buffer: [diagnostic_max_bytes]u8 = undefined;
        var subject_buffer: [64]u8 = undefined;
        var jail_buffer: [diagnostic_max_bytes]u8 = undefined;
        try color.on(writer, Color.cyan);
        try writeCell(writer, renderDiagnostic(&ip_buffer, e.subject(&subject_buffer)), ip_col);
        try color.off(writer);
        try writeCell(writer, if (e.jail) |jail| renderDiagnostic(&jail_buffer, jail) else "-", jail_col);
        var origin_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writeCell(writer, if (e.origin) |origin| renderDiagnostic(&origin_buffer, origin) else "-", origin_col);
        var strike_buffer: [4]u8 = undefined;
        try writeCell(writer, strikeText(&strike_buffer, e), strike_col);
        try writeCell(writer, banExpiryText(e, now), time_col);
        const confirmation = confirmationText(e);
        if (std.mem.eql(u8, confirmation, "confirmed")) try color.on(writer, Color.green);
        if (std.mem.eql(u8, confirmation, "pending")) try color.on(writer, Color.yellow);
        try writeCell(writer, confirmation, confirmation_col);
        try color.off(writer);
        if (include_count) try writeCell(writer, formatOptU32Local(e.ban_count), count_col);
        try writer.writeAll("\n");
        if (details) try writeMatchedLine(writer, e.matches, columns);
    }

    try writeListTotal(writer, entries.len);
}

fn writeListStacked(writer: *std.Io.Writer, entries: []const Ban, color: Color, now: i64, columns: usize, details: bool) !void {
    const value_width = @max(@as(usize, 4), columns -| "CONFIRMATION: ".len);
    for (entries, 0..) |e, index| {
        var ip_buffer: [diagnostic_max_bytes]u8 = undefined;
        var subject_buffer: [64]u8 = undefined;
        var jail_buffer: [diagnostic_max_bytes]u8 = undefined;
        if (index > 0) try writer.writeAll("\n");
        try writer.writeAll("IP ADDRESS: ");
        try color.on(writer, Color.cyan);
        try writeCell(writer, renderDiagnostic(&ip_buffer, e.subject(&subject_buffer)), value_width);
        try color.off(writer);
        try writer.writeAll("\nJAIL:       ");
        try writeCell(writer, if (e.jail) |jail| renderDiagnostic(&jail_buffer, jail) else "-", value_width);
        var origin_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.writeAll("\nORIGIN:     ");
        try writeCell(writer, if (e.origin) |origin| renderDiagnostic(&origin_buffer, origin) else "-", value_width);
        var strike_buffer: [4]u8 = undefined;
        try writer.writeAll("\nSTRIKE:     ");
        try writeCell(writer, strikeText(&strike_buffer, e), value_width);
        try writer.writeAll("\nTIME LEFT:  ");
        try writeCell(writer, banExpiryText(e, now), value_width);
        try writer.writeAll("\nCONFIRMATION: ");
        try writeCell(writer, confirmationText(e), value_width);
        try writer.writeAll("\n");
        if (details) try writeMatchedLine(writer, e.matches, columns);
    }
    try writeListTotal(writer, entries.len);
}

fn writeListTotal(writer: *std.Io.Writer, count: usize) !void {
    try writer.print("Total: {d} active {s}\n", .{ count, if (count == 1) "ban" else "bans" });
}

fn banExpiryText(entry: Ban, now: i64) []const u8 {
    if (entry.expired) return "expired";
    if (entry.permanent()) return "permanent";
    if (entry.expiryS()) |expiry| return formatRemaining(remainingFromExpiry(expiry, now));
    return "unknown";
}

fn strikeText(buffer: *[4]u8, entry: Ban) []const u8 {
    const strike = entry.strike orelse return "-";
    return std.fmt.bufPrint(buffer, "{d}", .{strike}) catch "-";
}

fn confirmationText(entry: Ban) []const u8 {
    const confirmed = entry.confirmed orelse return "unknown";
    return if (confirmed) "confirmed" else "pending";
}
