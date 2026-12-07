// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Decodes the record the daemon sends for one placement and renders its placed-by words, term and end for table output.
// Holds: Every daemon string in a rendered word passes through renderDiagnostic, and each result fits the buffer its caller passes.

const std = @import("std");
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const formatUtc = @import("shared.zig").formatUtc;

// Does:  The keys of one record that table output reads; JSON and plain output print the daemon's record whole.
pub const Record = struct {
    origin: ?[]const u8 = null,
    jail: ?[]const u8 = null,
    list: ?[]const u8 = null,
    uid: ?u32 = null,
    entry: ?[]const u8 = null,
    entries: ?u64 = null,
    strike: ?u8 = null,
    term_s: ?u64 = null,
    permanent: ?bool = null,
    placed_us: ?i64 = null,
    confirmed_us: ?i64 = null,
    end: ?[]const u8 = null,
    ended_us: ?i64 = null,
    match: ?[]const u8 = null,
};

// Why: The longest form is "operator (uid 4294967295) in jail " followed by a 96-byte rendered jail name.
pub const placed_by_max_bytes: usize = 160;

// Does:  Names who placed the record: a jail, an operator with the jail of a temporary ban, the configuration, a list or an import.
pub fn placedBy(buffer: *[placed_by_max_bytes]u8, record: Record) []const u8 {
    var name_buffer: [diagnostic_max_bytes]u8 = undefined;
    const origin = record.origin orelse return "-";
    if (std.mem.eql(u8, origin, "detection")) return std.fmt.bufPrint(buffer, "jail {s}", .{renderName(&name_buffer, record.jail)}) catch "-";
    if (std.mem.eql(u8, origin, "config")) return std.fmt.bufPrint(buffer, "configuration (banip, jail {s})", .{renderName(&name_buffer, record.jail)}) catch "-";
    if (std.mem.eql(u8, origin, "list")) return std.fmt.bufPrint(buffer, "list {s}", .{renderName(&name_buffer, record.list)}) catch "-";
    if (std.mem.eql(u8, origin, "import")) return "import";
    if (std.mem.eql(u8, origin, "manual")) {
        var stream: std.Io.Writer = .fixed(buffer);
        stream.writeAll("operator") catch return "-";
        if (record.uid) |uid| stream.print(" (uid {d})", .{uid}) catch return "-";
        if (record.jail) |jail| stream.print(" in jail {s}", .{renderDiagnostic(&name_buffer, jail)}) catch return "-";
        return stream.buffered();
    }
    return std.fmt.bufPrint(buffer, "{s}", .{renderDiagnostic(&name_buffer, origin)}) catch "-";
}

fn renderName(buffer: *[diagnostic_max_bytes]u8, name: ?[]const u8) []const u8 {
    return renderDiagnostic(buffer, name orelse return "-");
}

// Does:  The address or range the record holds; a list's own record, which holds no single entry, gives its count of entries.
pub fn entryText(buffer: *[diagnostic_max_bytes]u8, record: Record) []const u8 {
    if (record.entry) |entry| return renderDiagnostic(buffer, entry);
    const count = record.entries orelse return "-";
    return std.fmt.bufPrint(buffer, "{d} entries", .{count}) catch "-";
}

// Does:  The planned length as days, hours, minutes and seconds with zero units left out (1h, 1d, 1h30m), or "permanent".
pub fn termText(buffer: *[32]u8, record: Record) []const u8 {
    if (record.permanent == true) return "permanent";
    const seconds = record.term_s orelse return "-";
    if (seconds == 0) return "0s";
    var stream: std.Io.Writer = .fixed(buffer);
    const units = [_]struct { size: u64, suffix: u8 }{ .{ .size = 86_400, .suffix = 'd' }, .{ .size = 3_600, .suffix = 'h' }, .{ .size = 60, .suffix = 'm' }, .{ .size = 1, .suffix = 's' } };
    var left = seconds;
    for (units) |unit| {
        const count = left / unit.size;
        left %= unit.size;
        if (count != 0) stream.print("{d}{c}", .{ count, unit.suffix }) catch return "-";
    }
    return stream.buffered();
}

// Why: A ban that ended before the upgrade kept no end, so its end and end time are printed as not recorded.
fn endedBeforeUpgrade(record: Record) bool {
    const end = record.end orelse return false;
    return std.mem.eql(u8, end, "before_upgrade");
}

// Does:  Why the record ended, in the daemon's word; a word this client does not know is printed as sent.
pub fn endText(buffer: *[diagnostic_max_bytes]u8, record: Record) []const u8 {
    if (endedBeforeUpgrade(record)) return "not recorded";
    return renderDiagnostic(buffer, record.end orelse return "-");
}

pub fn endedText(buffer: *[32]u8, record: Record) []const u8 {
    if (endedBeforeUpgrade(record)) return "-";
    return formatUtc(buffer, record.ended_us);
}

pub fn strikeText(buffer: *[4]u8, record: Record) []const u8 {
    const strike = record.strike orelse return "-";
    return std.fmt.bufPrint(buffer, "{d}", .{strike}) catch "-";
}
