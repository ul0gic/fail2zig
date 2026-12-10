// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Decodes the record the daemon sends for one placement and renders its placed-by, cause, term and end words for table output.
// Holds: Every daemon string in a rendered word passes through renderDiagnostic, and each result fits the buffer its caller passes.

const std = @import("std");
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const formatUtc = @import("shared.zig").formatUtc;
const formatGrouped = @import("shared.zig").formatGrouped;

// Does:  The standing set that holds a standing record and when that set was last confirmed loaded; a list's has no name.
pub const SetState = struct {
    name: ?[]const u8 = null,
    confirmed: ?bool = null,
    confirmed_us: ?i64 = null,
};

pub const Promoted = struct {
    at_us: ?i64 = null,
    uid: ?u32 = null,
};

// Does:  A deadline the product changed: the upgrade's 7-day cut, a configured ban held at 7 days, or an import's cut.
pub const Adjusted = struct {
    reason: ?[]const u8 = null,
    at_us: ?i64 = null,
    original_deadline_us: ?i64 = null,
};

// Does:  The keys of one record that table output reads; JSON and plain output print the daemon's record whole.
pub const Record = struct {
    id: ?[]const u8 = null,
    state: ?[]const u8 = null,
    pending: ?bool = null,
    origin: ?[]const u8 = null,
    jail: ?[]const u8 = null,
    list: ?[]const u8 = null,
    uid: ?u32 = null,
    entry: ?[]const u8 = null,
    entries: ?u64 = null,
    sha256: ?[]const u8 = null,
    strike: ?u8 = null,
    held: ?[]const u8 = null,
    forgiven: ?bool = null,
    term_s: ?u64 = null,
    permanent: ?bool = null,
    placed_us: ?i64 = null,
    confirmed_us: ?i64 = null,
    deadline_us: ?i64 = null,
    set: ?SetState = null,
    promoted: ?Promoted = null,
    adjusted: ?Adjusted = null,
    end: ?[]const u8 = null,
    ended_us: ?i64 = null,
    match: ?[]const u8 = null,
};

pub fn isOrigin(record: Record, origin: []const u8) bool {
    return std.mem.eql(u8, record.origin orelse return false, origin);
}

pub fn isState(record: Record, state: []const u8) bool {
    return std.mem.eql(u8, record.state orelse return false, state);
}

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

// Why: The longest cause is "fourth strike, held as a 7-day ban: standing unavailable (cleared)"; a list's carries 12 rendered hex digits.
pub const cause_max_bytes: usize = 96;

// Does:  Why the record exists: its strike, an operator's ban, a configured entry, a list file's hash or an import.
pub fn causeText(buffer: *[cause_max_bytes]u8, record: Record) []const u8 {
    const origin = record.origin orelse return "-";
    var stream: std.Io.Writer = .fixed(buffer);
    if (std.mem.eql(u8, origin, "detection")) {
        const strike = record.strike orelse return "-";
        if (strike == 4) {
            stream.writeAll("fourth strike") catch return "-";
        } else {
            stream.print("strike {d}", .{strike}) catch return "-";
        }
        if (record.held) |held| {
            if (std.mem.eql(u8, held, "ceiling")) stream.writeAll(", held as a 7-day ban: standing is full") catch return "-";
            if (std.mem.eql(u8, held, "unavailable")) stream.writeAll(", held as a 7-day ban: standing unavailable") catch return "-";
        }
        if (record.forgiven == true) stream.writeAll(" (cleared)") catch return "-";
        return stream.buffered();
    }
    if (std.mem.eql(u8, origin, "manual")) return "operator's ban";
    if (std.mem.eql(u8, origin, "config")) return "configured entry";
    if (std.mem.eql(u8, origin, "import")) return "imported ban";
    if (std.mem.eql(u8, origin, "list")) {
        var digest_buffer: [diagnostic_max_bytes]u8 = undefined;
        const digest = record.sha256 orelse return "list file";
        // Why: Twelve hex digits name a list file to the eye; the full digest is in JSON and plain output.
        const shown = digest[0..@min(digest.len, 12)];
        return std.fmt.bufPrint(buffer, "list file sha256 {s}", .{renderDiagnostic(&digest_buffer, shown)}) catch "-";
    }
    return renderDiagnostic(buffer, origin);
}

pub const summary_max_bytes: usize = placed_by_max_bytes + cause_max_bytes;

// Does:  A standing record in a few words for a sentence: who placed it, the operator's uid when asked, a detection's strike, a promotion.
pub fn standingSummary(buffer: *[summary_max_bytes]u8, record: Record, with_uid: bool) []const u8 {
    var name_buffer: [diagnostic_max_bytes]u8 = undefined;
    var stream: std.Io.Writer = .fixed(buffer);
    const origin = record.origin orelse "";
    if (std.mem.eql(u8, origin, "detection")) {
        var cause_buffer: [cause_max_bytes]u8 = undefined;
        stream.print("jail {s}, {s}", .{ renderName(&name_buffer, record.jail), causeText(&cause_buffer, record) }) catch return "-";
    } else if (std.mem.eql(u8, origin, "manual")) {
        stream.writeAll("operator") catch return "-";
        if (with_uid) if (record.uid) |uid| stream.print(", uid {d}", .{uid}) catch return "-";
    } else if (std.mem.eql(u8, origin, "config")) {
        stream.writeAll("configuration") catch return "-";
    } else {
        var placed_by_buffer: [placed_by_max_bytes]u8 = undefined;
        stream.writeAll(placedBy(&placed_by_buffer, record)) catch return "-";
    }
    if (record.promoted != null) stream.writeAll(", promoted") catch return "-";
    return stream.buffered();
}

// Does:  The address or range the record holds; a list's own record, which holds no single entry, gives its count of entries.
pub fn entryText(buffer: *[diagnostic_max_bytes]u8, record: Record) []const u8 {
    if (record.entry) |entry| return renderDiagnostic(buffer, entry);
    const count = record.entries orelse return "-";
    var count_buffer: [32]u8 = undefined;
    return std.fmt.bufPrint(buffer, "{s} entries", .{formatGrouped(&count_buffer, count)}) catch "-";
}

// Does:  A length in seconds as days, hours, minutes and seconds with zero units left out (1h, 1d, 1h30m).
pub fn formatTerm(buffer: *[32]u8, seconds: u64) []const u8 {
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

// Does:  The planned length as formatTerm writes it, or "permanent".
pub fn termText(buffer: *[32]u8, record: Record) []const u8 {
    if (record.permanent == true) return "permanent";
    return formatTerm(buffer, record.term_s orelse return "-");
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

// Does:  Writes one "Still blocked by:" line for each record that still covers a target, then how many more there are.
pub fn writeStillBlocked(writer: *std.Io.Writer, remaining: []const Record, remaining_total: ?u64) !void {
    for (remaining) |item| {
        var placed_by_buffer: [placed_by_max_bytes]u8 = undefined;
        var entry_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.print("Still blocked by: {s}", .{placedBy(&placed_by_buffer, item)});
        if (item.entry != null) try writer.print(" ({s})", .{entryText(&entry_buffer, item)});
        try writer.writeAll(".\n");
    }
    const shown: u64 = remaining.len;
    const total = remaining_total orelse shown;
    if (total > shown) {
        var count_buffer: [32]u8 = undefined;
        try writer.print("and {s} more\n", .{formatGrouped(&count_buffer, total - shown)});
    }
}
