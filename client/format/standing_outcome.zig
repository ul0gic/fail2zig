// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes the table lines of a permanent ban, promote or release outcome: what changed, what still blocks, why it was refused.
// Holds: Each daemon string reaches the terminal through renderDiagnostic or writeEscaped; an outcome it cannot word is left to the caller.

const std = @import("std");
const Color = @import("shared.zig").Color;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const writeEscaped = @import("shared.zig").writeEscaped;
const formatGrouped = @import("shared.zig").formatGrouped;
const formatSpan = @import("shared.zig").formatSpan;
const formatUtcZone = @import("shared.zig").formatUtcZone;
const record = @import("record.zig");
const Record = record.Record;

pub const Kind = enum { ban_permanent, promote, release };

const Outcome = struct {
    outcome: []const u8 = "",
    reasons: []const []const u8 = &.{},
    warning: ?[]const u8 = null,
    refusal: ?[]const u8 = null,
    changed: ?bool = null,
    record: ?Record = null,
    released: []const Record = &.{},
    remaining: []const Record = &.{},
    remaining_total: ?u64 = null,
    covering: []const Record = &.{},
    strikes_cleared: ?bool = null,
    standing_entries: ?u64 = null,
    ceiling: ?u64 = null,
    ceiling_setting: ?[]const u8 = null,
};

// Does:  Writes the lines of an applied, partial, rejected or absent outcome; false when the reply is another outcome or does not parse.
pub fn writeStandingOutcome(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, kind: Kind, target: []const u8, color: Color, now_us: i64) !bool {
    const parsed = std.json.parseFromSlice(Outcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return false;
    defer parsed.deinit();
    const outcome = parsed.value;
    // Why: lookup takes one address, so its hint for a range names the range's network address, whose lookup shows the range.
    const lookup_address = target[0 .. std.mem.indexOfScalar(u8, target, '/') orelse target.len];
    if (std.mem.eql(u8, outcome.outcome, "applied")) {
        switch (kind) {
            .ban_permanent, .promote => try writeStandingApplied(writer, outcome, kind, target, now_us),
            .release => try writeReleased(writer, outcome, target),
        }
        try writeIgnoredWarning(writer, outcome, color);
        return true;
    }
    if (std.mem.eql(u8, outcome.outcome, "partial")) {
        switch (kind) {
            .ban_permanent => try writer.print("Recorded {s} as a standing entry; the kernel set update is not yet confirmed. Check: fail2zig lookup {s}\n", .{ target, lookup_address }),
            .promote => {
                try writer.print("The standing entry for {s} is recorded; its kernel set update is not yet confirmed. Its active ban blocks it until then, or until that ban's own end", .{target});
                var time_buffer: [36]u8 = undefined;
                if (outcome.record) |item| if (item.deadline_us) |deadline| try writer.print(", {s}", .{formatUtcZone(&time_buffer, deadline)});
                try writer.print(". Check: fail2zig lookup {s}\n", .{lookup_address});
            },
            .release => try writer.print("The release of {s} is recorded; its removal from the kernel set is not yet confirmed. Check: fail2zig lookup {s}\n", .{ target, lookup_address }),
        }
        try writeIgnoredWarning(writer, outcome, color);
        return true;
    }
    if (std.mem.eql(u8, outcome.outcome, "rejected") or std.mem.eql(u8, outcome.outcome, "absent")) return writeRefused(writer, outcome, kind, target, color);
    return false;
}

fn writeStandingApplied(writer: *std.Io.Writer, outcome: Outcome, kind: Kind, target: []const u8, now_us: i64) !void {
    if (outcome.changed == false) {
        try writer.print("{s} is already a standing entry", .{target});
        if (outcome.record) |item| {
            var summary_buffer: [record.summary_max_bytes]u8 = undefined;
            var time_buffer: [36]u8 = undefined;
            const since = if (item.promoted) |promoted| promoted.at_us orelse item.placed_us else item.placed_us;
            try writer.print(" ({s}, since {s})", .{ record.standingSummary(&summary_buffer, item, false), formatUtcZone(&time_buffer, since) });
        }
        try writer.writeAll(". Nothing changed.\n");
        return;
    }
    if (kind == .ban_permanent) {
        try writer.print("Banned {s} permanently. It stays banned until released: fail2zig release {s}\n", .{ target, target });
        return;
    }
    try writer.print("Promoted {s} to standing. It stays banned until released.\n", .{target});
    const item = outcome.record orelse return;
    var placed_by_buffer: [record.placed_by_max_bytes]u8 = undefined;
    try writer.print("Was: active ban by {s}", .{record.placedBy(&placed_by_buffer, item)});
    if (item.strike) |strike| try writer.print(", strike {d}", .{strike});
    var term_buffer: [32]u8 = undefined;
    if (item.term_s) |term| try writer.print(", {s} term", .{record.formatTerm(&term_buffer, term)});
    if (item.deadline_us) |deadline| if (deadline > now_us) {
        var left_buffer: [32]u8 = undefined;
        const left_s: u64 = @intCast(@divTrunc(deadline - now_us, std.time.us_per_s));
        try writer.print(", {s} left", .{formatSpan(&left_buffer, left_s)});
    };
    if (item.strike) |strike| try writer.print(". Strikes unchanged ({d}).\n", .{strike}) else try writer.writeAll(". Strikes unchanged.\n");
}

fn writeReleased(writer: *std.Io.Writer, outcome: Outcome, target: []const u8) !void {
    try writer.print("Released {s} from standing", .{target});
    for (outcome.released, 0..) |item, index| {
        var summary_buffer: [record.summary_max_bytes]u8 = undefined;
        try writer.writeAll(if (index == 0) " (" else "; ");
        try writer.writeAll(record.standingSummary(&summary_buffer, item, true));
    }
    if (outcome.released.len != 0) try writer.writeAll(")");
    try writer.writeAll(".");
    if (outcome.strikes_cleared == true) try writer.writeAll(" Strikes cleared.");
    try writer.writeAll("\n");
    if ((outcome.remaining_total orelse outcome.remaining.len) == 0) return writer.writeAll("Its new connections are accepted.\n");
    try record.writeStillBlocked(writer, outcome.remaining, outcome.remaining_total);
}

// Why: The daemon's warning names the target and the ignore source; the client adds what that means for a standing entry.
fn writeIgnoredWarning(writer: *std.Io.Writer, outcome: Outcome, color: Color) !void {
    const warning = outcome.warning orelse return;
    try color.on(writer, Color.yellow);
    try writer.writeAll("warning: ");
    try color.off(writer);
    try writeEscaped(writer, warning);
    try writer.writeAll("; the entry is recorded and its connections are accepted while it is ignored\n");
}

fn refusalPrefix(kind: Kind) []const u8 {
    return switch (kind) {
        .ban_permanent => "Not banned: ",
        .promote => "Not promoted: ",
        .release => "Not released: ",
    };
}

fn writeRefused(writer: *std.Io.Writer, outcome: Outcome, kind: Kind, target: []const u8, color: Color) !bool {
    const refusal = outcome.refusal orelse "";
    if (std.mem.eql(u8, refusal, "no_active_ban")) {
        try writer.print("{s} holds no active ban, so there is nothing to promote. For a new permanent ban: fail2zig ban {s} --permanent\n", .{ target, target });
        return true;
    }
    if (std.mem.eql(u8, refusal, "no_standing_entry")) {
        try writer.print("No standing entry equals {s}.\n", .{target});
        for (outcome.covering) |item| try writeCoveringHint(writer, item);
        return true;
    }
    const known = std.mem.eql(u8, refusal, "ceiling") or std.mem.eql(u8, refusal, "standing_unavailable") or std.mem.eql(u8, refusal, "config_owned");
    if (!known) {
        if (outcome.reasons.len == 0) return false;
        try writeEscaped(writer, outcome.reasons[0]);
        try writer.writeAll("\n");
        return true;
    }
    try color.on(writer, Color.red);
    try writer.writeAll(refusalPrefix(kind));
    try color.off(writer);
    if (std.mem.eql(u8, refusal, "ceiling")) {
        try writer.writeAll("standing is full");
        var held_buffer: [32]u8 = undefined;
        var ceiling_buffer: [32]u8 = undefined;
        if (outcome.standing_entries) |held| if (outcome.ceiling) |ceiling|
            try writer.print(", {s} of {s} entries held", .{ formatGrouped(&held_buffer, held), formatGrouped(&ceiling_buffer, ceiling) });
        try writer.writeAll(".\n");
        var setting_buffer: [diagnostic_max_bytes]u8 = undefined;
        if (outcome.ceiling_setting) |setting|
            try writer.print("Raise {s} in the configuration and reload to hold more.\n", .{renderDiagnostic(&setting_buffer, setting)});
    } else if (std.mem.eql(u8, refusal, "standing_unavailable")) {
        try writer.writeAll("standing bans need ipset on the iptables backend. Install ipset and restart fail2zig.\n");
    } else {
        try writer.writeAll("banned by config: edit banip\n");
    }
    // Why: The reply to a refused promotion names no deadline, so the line says the active ban runs on without giving its end.
    if (kind == .promote and (std.mem.eql(u8, refusal, "ceiling") or std.mem.eql(u8, refusal, "standing_unavailable")))
        try writer.writeAll("It stays an active ban until its term ends.\n");
    return true;
}

// Does:  Says what covers a release target without being releasable by it, and the command that ends it when there is one.
fn writeCoveringHint(writer: *std.Io.Writer, item: Record) !void {
    var entry_buffer: [diagnostic_max_bytes]u8 = undefined;
    var name_buffer: [diagnostic_max_bytes]u8 = undefined;
    const entry = record.entryText(&entry_buffer, item);
    if (record.isOrigin(item, "list")) {
        const name = renderDiagnostic(&name_buffer, item.list orelse "-");
        return writer.print(
            "It is covered by {s} in list {s}. A list's entry is not released one by one: add the address to ignoreip in [defaults] and reload, or remove the list with fail2zig blocklist remove {s}\n",
            .{ entry, name, name },
        );
    }
    if (record.isOrigin(item, "config")) return writer.print("It is banned by config ({s}): edit banip\n", .{entry});
    if (record.isState(item, "active")) {
        const jail = item.jail orelse return writer.print("It holds an active ban. To end that: fail2zig unban {s}\n", .{entry});
        const name = renderDiagnostic(&name_buffer, jail);
        return writer.print("It holds an active ban in jail {s}. To end that: fail2zig unban {s} --jail {s}\n", .{ name, entry, name });
    }
    var summary_buffer: [record.summary_max_bytes]u8 = undefined;
    const summary = record.standingSummary(&summary_buffer, item, false);
    if (record.isState(item, "standing")) return writer.print("It is covered by the standing entry {s} ({s}). To release that: fail2zig release {s}\n", .{ entry, summary, entry });
    return writer.print("It is covered by {s} ({s}).\n", .{ entry, summary });
}
