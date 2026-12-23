// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders a lookup reply: where the address stands, its strikes, what a ban covers, then one block per placement.
// Holds: A standing block says only that the ban is recorded and whether its set is confirmed, never that the kernel holds the address.

const std = @import("std");
const clock = @import("shared").clock;
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const Forwarding = @import("shared.zig").Forwarding;
const plainOpt = @import("shared.zig").plainOpt;
const plainValue = @import("shared.zig").plainValue;
const formatSpan = @import("shared.zig").formatSpan;
const formatUtcZone = @import("shared.zig").formatUtcZone;
const coverageLine = @import("shared.zig").coverageLine;
const record = @import("record.zig");
const Record = record.Record;

const LookupPayload = struct {
    address: ?[]const u8 = null,
    state: ?[]const u8 = null,
    coverage: ?[]const u8 = null,
    strike: ?struct { count: ?u8 = null, window_ends_us: ?i64 = null } = null,
    ignored: ?struct { source: ?[]const u8 = null } = null,
    placements: []const Record = &.{},
    placements_total: ?u64 = null,
};

pub fn formatLookup(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload_json: []const u8, fmt: OutputFormat, color: Color) !void {
    if (fmt == .json) {
        try writer.writeAll(payload_json);
        if (payload_json.len == 0 or payload_json[payload_json.len - 1] != '\n') try writer.writeAll("\n");
        return;
    }
    // Why: Blocks go out a label and a value at a time and stdout has no buffer, so without this each piece is its own write.
    var buffer: [4096]u8 = undefined;
    var forwarding = Forwarding.init(writer, &buffer);
    const out = &forwarding.interface;
    if (fmt == .plain) {
        const parsed = std.json.parseFromSlice(std.json.Value, allocator, payload_json, .{ .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse lookup payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try writeLookupPlain(out, parsed.value);
    } else {
        const parsed = std.json.parseFromSlice(LookupPayload, allocator, payload_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch |e| {
            try writer.print("error: could not parse lookup payload ({s})\n", .{@errorName(e)});
            return;
        };
        defer parsed.deinit();
        try writeLookupTable(out, parsed.value, color, clock.microTimestamp());
    }
    try out.flush();
}

fn writeLookupPlain(writer: *std.Io.Writer, value: std.json.Value) !void {
    if (value != .object) return error.UnexpectedPayload;
    const object = value.object;
    for ([_][]const u8{ "address", "state" }) |key| try plainValue(writer, key, object.get(key) orelse .null);
    if (object.get("coverage")) |covered| try plainValue(writer, "coverage", covered);
    const strike = object.get("strike") orelse .null;
    const strike_object = if (strike == .object) strike.object else null;
    for ([_][]const u8{ "count", "window_ends_us" }, [_][]const u8{ "strike.count", "strike.window_ends_us" }) |key, name|
        try plainValue(writer, name, if (strike_object) |members| members.get(key) orelse .null else .null);
    const ignored = object.get("ignored") orelse .null;
    if (ignored == .object) {
        try plainValue(writer, "ignored.source", ignored.object.get("source") orelse .null);
    } else {
        try plainOpt(writer, "ignored.source", null);
    }
    try plainValue(writer, "placements_total", object.get("placements_total") orelse .null);
    const placements = object.get("placements") orelse return;
    if (placements != .array) return;
    var key_buffer: [32]u8 = undefined;
    for (placements.array.items, 0..) |item, index| {
        const key = std.fmt.bufPrint(&key_buffer, "items.{d}", .{index}) catch return error.NameTooLong;
        try plainValue(writer, key, item);
    }
}

// Why: Every label is padded to the width of the longest, "Assurance:" and "Confirmed:", plus two spaces.
const label_width: usize = 12;
const indent = "  ";

fn writeLookupTable(writer: *std.Io.Writer, payload: LookupPayload, color: Color, now_us: i64) !void {
    try writeHeadline(writer, payload, color, now_us);
    if (payload.coverage) |value| {
        const line = coverageLine(value);
        try writer.print("{s}{s}\n", .{ line.label, line.text });
    }
    const total = payload.placements_total orelse payload.placements.len;
    var told_kernel = false;
    for (payload.placements, 1..) |item, number| {
        try writer.print("\nPlacement {d} of {d}: ", .{ number, total });
        var state_buffer: [diagnostic_max_bytes]u8 = undefined;
        try color.on(writer, Color.cyan);
        try writer.writeAll(renderDiagnostic(&state_buffer, item.state orelse "-"));
        try color.off(writer);
        try writer.writeAll("\n");
        try writeBlock(writer, item, color, now_us, &told_kernel);
    }
    if (total > payload.placements.len) try writer.print("\nShowing {d} of {d} placements.\n", .{ payload.placements.len, total });
    const accepted = payload.ignored != null and std.mem.eql(u8, payload.state orelse "", "standing");
    if (accepted) try writer.writeAll("\nIts connections are accepted while it is ignored; the entries above stay recorded.\n");
    try writeReleaseHint(writer, payload);
}

fn writeHeadline(writer: *std.Io.Writer, payload: LookupPayload, color: Color, now_us: i64) !void {
    var address_buffer: [diagnostic_max_bytes]u8 = undefined;
    try color.on(writer, Color.bold);
    try writer.writeAll(renderDiagnostic(&address_buffer, payload.address orelse "-"));
    try color.off(writer);
    try writer.writeAll(" is ");
    const strikes: u8 = if (payload.strike) |strike| strike.count orelse 0 else 0;
    const state = payload.state orelse "";
    if (std.mem.eql(u8, state, "standing")) {
        try styled(writer, color, Color.cyan, "STANDING");
        if (payload.ignored) |ignored| {
            var source_buffer: [diagnostic_max_bytes]u8 = undefined;
            try writer.writeAll(" but ");
            try styled(writer, color, Color.yellow, "ACCEPTED");
            return writer.print(": it is on the ignore list ({s}).\n", .{renderDiagnostic(&source_buffer, ignored.source orelse "-")});
        }
        if (allStandingPending(payload.placements)) {
            try writer.writeAll(", ");
            try styled(writer, color, Color.yellow, "PENDING");
            return writer.print(": recorded, not yet in its kernel set. Strikes: {d}.\n", .{strikes});
        }
        return writer.print(": banned until released. Strikes: {d}.\n", .{strikes});
    }
    if (std.mem.eql(u8, state, "active")) {
        try styled(writer, color, Color.cyan, "ACTIVE");
        if (latestActiveDeadline(payload.placements)) |deadline| if (deadline > now_us) {
            var span_buffer: [32]u8 = undefined;
            const left_s: u64 = @intCast(@divTrunc(deadline - now_us, std.time.us_per_s));
            return writer.print(": banned for {s} more. Strikes: {d}.\n", .{ formatSpan(&span_buffer, left_s), strikes });
        };
        return writer.print(". Strikes: {d}.\n", .{strikes});
    }
    if (std.mem.eql(u8, state, "not_banned")) {
        try styled(writer, color, Color.green, "NOT BANNED");
        const window_ends = if (payload.strike) |strike| strike.window_ends_us else null;
        if (strikes > 0) if (window_ends) |ends| {
            var time_buffer: [36]u8 = undefined;
            return writer.print(". Strikes: {d}; the count resets {s}.\n", .{ strikes, formatUtcZone(&time_buffer, ends) });
        };
        return writer.print(". Strikes: {d}.\n", .{strikes});
    }
    var state_buffer: [diagnostic_max_bytes]u8 = undefined;
    try writer.print("{s}. Strikes: {d}.\n", .{ renderDiagnostic(&state_buffer, state), strikes });
}

fn styled(writer: *std.Io.Writer, color: Color, code: []const u8, word: []const u8) !void {
    try color.on(writer, code);
    try writer.writeAll(word);
    try color.off(writer);
}

fn allStandingPending(placements: []const Record) bool {
    var standing: usize = 0;
    for (placements) |item| if (record.isState(item, "standing")) {
        if (item.pending != true) return false;
        standing += 1;
    };
    return standing != 0;
}

fn latestActiveDeadline(placements: []const Record) ?i64 {
    var latest: ?i64 = null;
    for (placements) |item| if (record.isState(item, "active")) if (item.deadline_us) |deadline| {
        latest = if (latest) |earlier| @max(earlier, deadline) else deadline;
    };
    return latest;
}

fn writeLabel(writer: *std.Io.Writer, color: Color, code: ?[]const u8, label: []const u8) !void {
    try writer.writeAll(indent);
    if (code) |style| try color.on(writer, style);
    try writer.writeAll(label);
    if (code != null) try color.off(writer);
    try writer.splatByteAll(' ', label_width -| label.len);
}

fn writeLine(writer: *std.Io.Writer, label: []const u8, value: []const u8) !void {
    try writeLabel(writer, .{ .enabled = false }, null, label);
    try writer.writeAll(value);
    try writer.writeAll("\n");
}

fn writeBlock(writer: *std.Io.Writer, item: Record, color: Color, now_us: i64, told_kernel: *bool) !void {
    var placed_by_buffer: [record.placed_by_max_bytes]u8 = undefined;
    var entry_buffer: [diagnostic_max_bytes]u8 = undefined;
    var cause_buffer: [record.cause_max_bytes]u8 = undefined;
    var time_buffer: [36]u8 = undefined;
    const standing = record.isState(item, "standing");
    try writeLine(writer, "Placed by:", record.placedBy(&placed_by_buffer, item));
    try writeLine(writer, "Entry:", record.entryText(&entry_buffer, item));
    try writeLine(writer, "Placed:", formatUtcZone(&time_buffer, item.placed_us));
    if (record.isState(item, "active")) {
        try writeLabel(writer, color, null, "Confirmed:");
        if (item.confirmed_us) |confirmed| {
            try writer.print("{s} in the kernel\n", .{formatUtcZone(&time_buffer, confirmed)});
        } else {
            try writer.writeAll("not yet\n");
        }
    }
    try writeLine(writer, "Cause:", record.causeText(&cause_buffer, item));
    if (item.promoted) |promoted| try writePromoted(writer, item, promoted);
    if (item.adjusted) |adjusted| try writeAdjusted(writer, color, adjusted);
    try writeLabel(writer, color, null, "Ends:");
    if (item.permanent == true or standing) {
        try writer.writeAll("never\n");
    } else {
        try writer.writeAll(formatUtcZone(&time_buffer, item.deadline_us));
        var term_buffer: [32]u8 = undefined;
        if (item.term_s) |term| try writer.print(" ({s} term)", .{record.formatTerm(&term_buffer, term)});
        try writer.writeAll("\n");
    }
    if (!standing) return;
    try writeAssurance(writer, item, color, now_us);
    if (!told_kernel.*) {
        try writer.splatByteAll(' ', indent.len + label_width);
        try writer.writeAll("A standing entry is not checked in the kernel one address at a time.\n");
        told_kernel.* = true;
    }
}

fn writePromoted(writer: *std.Io.Writer, item: Record, promoted: record.Promoted) !void {
    var time_buffer: [36]u8 = undefined;
    try writeLabel(writer, .{ .enabled = false }, null, "Promoted:");
    try writer.print("{s} by operator", .{formatUtcZone(&time_buffer, promoted.at_us)});
    if (promoted.uid) |uid| try writer.print(" (uid {d})", .{uid});
    var term_buffer: [32]u8 = undefined;
    if (item.term_s) |term| {
        try writer.print("; was a {s} ban", .{record.formatTerm(&term_buffer, term)});
        if (item.strike) |strike| try writer.print(", strike {d}", .{strike});
    } else if (item.strike) |strike| {
        try writer.print("; was strike {d}", .{strike});
    }
    try writer.writeAll("\n");
}

fn writeAdjusted(writer: *std.Io.Writer, color: Color, adjusted: record.Adjusted) !void {
    var at_buffer: [36]u8 = undefined;
    var due_buffer: [36]u8 = undefined;
    try writeLabel(writer, color, Color.yellow, "Adjusted:");
    const reason = adjusted.reason orelse "";
    if (std.mem.eql(u8, reason, "config")) {
        try writer.writeAll("held at 7 days: a configured ban lasts at most 7 days");
    } else if (std.mem.eql(u8, reason, "import") or std.mem.eql(u8, reason, "upgrade")) {
        try writer.print("cut to 7 days at the {s} of {s}", .{ reason, formatUtcZone(&at_buffer, adjusted.at_us) });
    } else {
        var reason_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.writeAll(renderDiagnostic(&reason_buffer, reason));
    }
    if (adjusted.original_deadline_us) |due| try writer.print("; was due {s}", .{formatUtcZone(&due_buffer, due)});
    try writer.writeAll("\n");
}

// Does:  States that the standing ban is recorded and whether its standing set is confirmed, pending or not confirmed.
fn writeAssurance(writer: *std.Io.Writer, item: Record, color: Color, now_us: i64) !void {
    var time_buffer: [36]u8 = undefined;
    try writeLabel(writer, color, null, "Assurance:");
    try writer.writeAll("standing ban recorded");
    if (item.pending == true) {
        try writer.writeAll("; ");
        try styled(writer, color, Color.yellow, "PENDING");
        try writer.writeAll(": not yet in its standing set");
        if (item.promoted != null) if (item.deadline_us) |deadline| {
            if (deadline > now_us) {
                try writer.print("; its active ban blocks it until {s}", .{formatUtcZone(&time_buffer, deadline)});
            } else {
                try writer.print("; its active ban ended {s}; it is not blocked until the set update succeeds", .{formatUtcZone(&time_buffer, deadline)});
            }
        };
        return writer.writeAll("\n");
    }
    const set = item.set orelse return writer.writeAll("\n");
    if (set.name) |name| {
        var name_buffer: [diagnostic_max_bytes]u8 = undefined;
        try writer.print("; standing set {s} ", .{renderDiagnostic(&name_buffer, name)});
    } else {
        try writer.writeAll("; the list's standing sets ");
    }
    if (set.confirmed == true) {
        try styled(writer, color, Color.green, "confirmed");
        if (set.confirmed_us) |at| try writer.print(" {s}", .{formatUtcZone(&time_buffer, at)});
        return writer.writeAll("\n");
    }
    try styled(writer, color, Color.yellow, "NOT CONFIRMED");
    try writer.writeAll(". See: fail2zig status\n");
}

// Does:  Names the placements a release of this address would end: standing, of a releasable origin, on exactly the address.
fn writeReleaseHint(writer: *std.Io.Writer, payload: LookupPayload) !void {
    const address = payload.address orelse return;
    var numbers: [64]usize = undefined;
    var count: usize = 0;
    for (payload.placements, 1..) |item, number| {
        if (!record.isState(item, "standing")) continue;
        if (!(record.isOrigin(item, "detection") or record.isOrigin(item, "manual") or record.isOrigin(item, "import"))) continue;
        if (!std.mem.eql(u8, item.entry orelse continue, address)) continue;
        if (count == numbers.len) break;
        numbers[count] = number;
        count += 1;
    }
    if (count == 0) return;
    try writer.writeAll(if (count == 1) "\nTo release placement " else "\nTo release placements ");
    for (numbers[0..count], 0..) |number, index| {
        if (index != 0) try writer.writeAll(if (index + 1 == count) " and " else ", ");
        try writer.print("{d}", .{number});
    }
    var address_buffer: [diagnostic_max_bytes]u8 = undefined;
    try writer.print(": fail2zig release {s}\n", .{renderDiagnostic(&address_buffer, address)});
}
