// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds the standing and records rows of the status table: entries against the ceiling, set state, pending work and retention.
// Holds: Every daemon string in a row passes through renderDiagnostic, and no row says an address was checked in the kernel.

const std = @import("std");
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const formatGrouped = @import("shared.zig").formatGrouped;
const formatUtcZone = @import("shared.zig").formatUtcZone;
const formatTerm = @import("record.zig").formatTerm;
const StatusPayload = @import("status_sources.zig").StatusPayload;
const StandingStatus = @import("status_sources.zig").StandingStatus;
const StandingSet = @import("status_sources.zig").StandingSet;
const RecordsStatus = @import("status_sources.zig").RecordsStatus;

// Why: The widest value names six sets each with a reload percent, or carries a grouped count and a time; the cell clips anything past it.
const value_max_bytes: usize = 256;

// Does:  Hands sink.row(label, value) each standing and records row in table order; details adds one row for each standing set.
// Holds: Each label ends in a space, because the status rows pad a label only up to their label column and longer labels carry their own.
pub fn standingRows(s: StatusPayload, details: bool, sink: anytype) !void {
    var value_buffer: [value_max_bytes]u8 = undefined;
    var count_buffer: [32]u8 = undefined;
    if (s.standing) |standing| {
        try sink.row("Standing: ", standingValue(&value_buffer, standing));
        const sets = standing.sets orelse &.{};
        if (standing.available != false and sets.len != 0) {
            try sink.row("Standing sets: ", setsValue(&value_buffer, sets));
            if (details) for (sets) |set| {
                var name_buffer: [diagnostic_max_bytes]u8 = undefined;
                var label_buffer: [diagnostic_max_bytes + 16]u8 = undefined;
                const label = std.fmt.bufPrint(&label_buffer, "Standing set {s}: ", .{renderDiagnostic(&name_buffer, set.name orelse "-")}) catch "Standing set: ";
                try sink.row(label, setDetail(&value_buffer, set));
            };
        }
        if (standing.pending) |pending| if (pending > 0) {
            const value = std.fmt.bufPrint(&value_buffer, "{s} recorded, not yet in their kernel sets", .{formatGrouped(&count_buffer, pending)}) catch "-";
            try sink.row("Standing pending: ", value);
        };
        if (standing.promotions_waiting) |waiting| if (waiting > 0) {
            const why = if (standing.available == false) "standing unavailable" else "standing is full";
            const value = std.fmt.bufPrint(&value_buffer, "{s} ({s})", .{ formatGrouped(&count_buffer, waiting), why }) catch "-";
            try sink.row("Promotions waiting: ", value);
        };
        if (standing.load) |load| {
            var name_buffer: [diagnostic_max_bytes]u8 = undefined;
            const removing = std.mem.eql(u8, load.state orelse "", "removing");
            const name = renderDiagnostic(&name_buffer, load.name orelse "-");
            const value = if (load.percent) |percent|
                std.fmt.bufPrint(&value_buffer, "{s} {d}%", .{ name, percent }) catch "-"
            else
                std.fmt.bufPrint(&value_buffer, "{s}", .{name}) catch "-";
            try sink.row(if (removing) "Removing list: " else "Loading list: ", value);
        }
    }
    if (s.records) |records| if (recordsValue(&value_buffer, records)) |value| try sink.row("Records: ", value);
}

fn standingValue(buffer: []u8, standing: StandingStatus) []const u8 {
    if (standing.available == false) {
        const cause = standing.unavailable_cause orelse return "unavailable";
        if (std.mem.eql(u8, cause, "ipset_missing")) return "unavailable (the iptables backend needs ipset; install it and restart)";
        var cause_buffer: [diagnostic_max_bytes]u8 = undefined;
        return std.fmt.bufPrint(buffer, "unavailable ({s})", .{renderDiagnostic(&cause_buffer, cause)}) catch "unavailable";
    }
    var held_buffer: [32]u8 = undefined;
    var ceiling_buffer: [32]u8 = undefined;
    const held = formatGrouped(&held_buffer, standing.entries orelse return "unknown");
    const ceiling = standing.ceiling orelse return std.fmt.bufPrint(buffer, "{s}", .{held}) catch "unknown";
    return std.fmt.bufPrint(buffer, "{s} of {s}", .{ held, formatGrouped(&ceiling_buffer, ceiling) }) catch "unknown";
}

// Does:  All sets confirmed with the oldest confirmation, or how many are not confirmed and which of them are reloading.
fn setsValue(buffer: []u8, sets: []const StandingSet) []const u8 {
    var unconfirmed: usize = 0;
    var oldest: ?i64 = null;
    for (sets) |set| {
        if (set.confirmed != true) unconfirmed += 1;
        if (set.confirmed_us) |at| oldest = if (oldest) |earlier| @min(earlier, at) else at;
    }
    var stream: std.Io.Writer = .fixed(buffer);
    if (unconfirmed == 0) {
        stream.print("{d} confirmed", .{sets.len}) catch return "-";
        var time_buffer: [36]u8 = undefined;
        if (oldest) |at| stream.print(", oldest {s}", .{formatUtcZone(&time_buffer, at)}) catch return stream.buffered();
        return stream.buffered();
    }
    stream.print("{d} of {d} NOT CONFIRMED", .{ unconfirmed, sets.len }) catch return "-";
    for (sets) |set| if (set.reload) |reload| {
        var name_buffer: [diagnostic_max_bytes]u8 = undefined;
        stream.print("; reloading {s}", .{renderDiagnostic(&name_buffer, set.name orelse "-")}) catch return stream.buffered();
        if (reload.percent) |percent| stream.print(" {d}%", .{percent}) catch return stream.buffered();
    };
    return stream.buffered();
}

fn setDetail(buffer: []u8, set: StandingSet) []const u8 {
    var count_buffer: [32]u8 = undefined;
    var time_buffer: [36]u8 = undefined;
    var stream: std.Io.Writer = .fixed(buffer);
    if (set.entries) |entries| {
        stream.print("{s} entries", .{formatGrouped(&count_buffer, entries)}) catch return "-";
    } else {
        stream.writeAll("entries unknown") catch return "-";
    }
    if (set.confirmed == true) {
        stream.writeAll(", confirmed") catch return stream.buffered();
        if (set.confirmed_us) |at| stream.print(" {s}", .{formatUtcZone(&time_buffer, at)}) catch return stream.buffered();
    } else {
        stream.writeAll(", NOT CONFIRMED") catch return stream.buffered();
    }
    if (set.reload) |reload| {
        if (reload.percent) |percent| {
            stream.print(" (reloading {d}%)", .{percent}) catch return stream.buffered();
        } else {
            stream.writeAll(" (reloading)") catch return stream.buffered();
        }
    }
    return stream.buffered();
}

// Does:  How long closed records are kept and the shorter span held when the state file is full, or that the span held is unknown.
fn recordsValue(buffer: []u8, records: RecordsStatus) ?[]const u8 {
    const asked = records.retention_asked_s orelse return null;
    var asked_buffer: [32]u8 = undefined;
    const held = records.retention_held_s orelse
        return std.fmt.bufPrint(buffer, "{s} asked, held unknown (no current reading of the state file)", .{formatTerm(&asked_buffer, asked)}) catch null;
    var held_buffer: [32]u8 = undefined;
    if (held >= asked) return std.fmt.bufPrint(buffer, "kept {s}", .{formatTerm(&asked_buffer, asked)}) catch null;
    return std.fmt.bufPrint(
        buffer,
        "{s} asked, {s} held (the state file is full; the oldest closed records are removed first)",
        .{ formatTerm(&asked_buffer, asked), formatTerm(&held_buffer, held) },
    ) catch null;
}
