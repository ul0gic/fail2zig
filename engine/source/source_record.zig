// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines framed source records and reports committed oversized records.
// Holds: A Record only borrows its slices; nothing here owns or frees memory, so a caller that keeps a record copies it first.

pub const JournalField = struct { name: []const u8, value: []const u8 };

pub const Record = struct {
    kind: enum { data, checkpoint } = .data,
    source: []const u8,
    source_path: ?[]const u8 = null,
    occurrence: []const u8,
    cursor: []const u8,
    message: []const u8,
    oversized_bytes: ?u64 = null,
    raw_hash: [32]u8,
    timestamp_us: ?u64 = null,
    receipt_time: ?@import("../time/time.zig").Timestamp = null,
    journal_fields: ?[]const JournalField = null,
    journal_monotonic_us: ?u64 = null,
    file_incarnation: ?[16]u8 = null,
    byte_start: ?u64 = null,
    byte_end: ?u64 = null,
};

pub fn fileCheckpointId(buffer: *[128]u8, incarnation: [16]u8, offset: u64) ![]const u8 {
    return @import("std").fmt.bufPrint(buffer, "file:baseline:{x}:{d}", .{ &incarnation, offset });
}

pub fn warnOversized(record: Record, jail: []const u8, now_ms: u64, last_notice_ms: *?u64) void {
    const bytes = record.oversized_bytes orelse return;
    const std = @import("std");
    if (last_notice_ms.*) |last| if (now_ms -| last < std.time.ms_per_min) return;
    last_notice_ms.* = now_ms;
    const escaped = @import("shared").types.fmtEscapes;
    std.log.warn("native: jail={f} source={f} rejected oversized record bytes={d}", .{
        escaped(jail), escaped(record.source_path orelse record.source), bytes,
    });
}

pub const AckCallback = *const fn (Record, ?*anyopaque) anyerror!void;
pub const Health = enum {
    waiting,
    healthy,
    missing,
    permission_denied,
    read_failed,
    resume_lost,
    record_too_long,
    malformed_record,
    commit_failed,
    child_failed,
    clock_failed,
};
