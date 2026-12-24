// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders the record reads (history, records, activity, offenders, candidates, lookup, standing) and the continuity page.
// Holds: Every cursor these reads hand out is decoded and range-checked before use, and a malformed one is refused as BadCursor.

const std = @import("std");
const shared = @import("shared");
const daemon = @import("daemon.zig");
const durable = @import("../store/store.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const files = @import("../source/durable_file_source.zig");
const query_v1 = @import("../net/query_v1.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const reads = durable.Store.record_reads;
const Record = reads.Record;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const redacted_text = Coordinator.redacted_text;
        pub fn continuityRender(ctx: ?*anyopaque, arena: std.mem.Allocator, cursor: ?u64, limit: u16, redact: bool, out: *query_v1.JsonStream) anyerror!void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const reader = if (self.history_reader) |*value| value else return error.HistoryUnavailable;
            const events = try arena.alloc(files.LossEvent, limit);
            const count = try reader.continuityEvents(null, cursor, events, arena);
            try out.objectField("items");
            try out.beginArray();
            for (events[0..count]) |event| {
                try out.beginObject();
                try out.objectField("sequence");
                try out.write(event.sequence);
                try out.objectField("jail");
                try out.write(event.jail);
                try out.objectField("path");
                try out.write(if (redact) redacted_text else event.path);
                try out.objectField("wall_us");
                try out.write(event.wall_us);
                try out.objectField("reason");
                try out.write(@tagName(event.reason));
                try out.objectField("inode");
                try out.write(event.inode);
                try out.objectField("committed_offset");
                try out.write(event.committed_offset);
                try out.objectField("observed_size");
                try out.write(event.observed_size);
                try out.endObject();
            }
            try out.endArray();
            try out.objectField("next_cursor");
            if (count == limit and count != 0) {
                var buffer: [20]u8 = undefined;
                try out.write(try std.fmt.bufPrint(&buffer, "{d}", .{events[count - 1].sequence}));
            } else try out.write(null);
        }

        pub fn recordsRender(ctx: ?*anyopaque, arena: std.mem.Allocator, query: query_v1.Query, out: *query_v1.JsonStream) anyerror!void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const reader = if (self.history_reader) |*value| value else return error.HistoryUnavailable;
            const now_us = self.clock.wallUs();
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.history) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            var buffer: [query_v1.max_cursor_bytes]u8 = undefined;
            switch (query.kind) {
                .history => {
                    var before: ?i64 = null;
                    if (query.cursor) |text| {
                        var numbers: [1]i64 = undefined;
                        try decodeCursor(text, 'H', &numbers);
                        if (numbers[0] < 1) return error.BadCursor;
                        before = numbers[0];
                    }
                    const host: ?reads.Scope = if (query.address) |text| reads.Scope.fromEntry(shared.types.IgnoreEntry.parse(text) catch return error.BadCursor) else null;
                    const records = try arena.alloc(Record, query.limit);
                    const page = try reader.historyPage(query.jail, host, before, if (query.details) arena else null, records) orelse return error.InvalidatedCursor;
                    try out.objectField("items");
                    try out.beginArray();
                    for (records[0..page.count]) |record| try writeRecord(out, record, record.match, query.details);
                    try out.endArray();
                    try out.objectField("next_cursor");
                    if (page.next) |seq| try out.write(try encodeCursor(&buffer, 'H', &.{seq})) else try out.write(null);
                },
                .records => {
                    var cursor: ?reads.ExportCursor = null;
                    if (query.cursor) |text| {
                        var n: [5]i64 = undefined;
                        try decodeCursor(text, 'R', &n);
                        for (n) |value| if (value < 0) return error.BadCursor;
                        if (n[0] < 1 or n[0] > 3 or (n[0] == 3 and n[3] < n[1])) return error.BadCursor;
                        cursor = .{ .part = @intCast(n[0]), .seq0 = n[1], .id0 = n[2], .seq1 = n[3], .pos = n[4] };
                    }
                    // Why: With no end given the range ends now, and a start after that leaves the range empty rather than inverted.
                    const until_us = @max(query.until_us orelse now_us, query.since_us);
                    const records = try arena.alloc(Record, query.limit);
                    const page = try reader.exportPage(cursor, query.since_us, until_us, records);
                    try out.objectField("records_since_us");
                    try out.write(page.records_since_us);
                    try out.objectField("incomplete");
                    try out.write(page.incomplete);
                    try out.objectField("items");
                    try out.beginArray();
                    for (records[0..page.count]) |record| try writeRecord(out, record, null, false);
                    try out.endArray();
                    try out.objectField("next_cursor");
                    if (page.next) |next| {
                        try out.write(try encodeCursor(&buffer, 'R', &.{ next.part, next.seq0, next.id0, next.seq1, next.pos }));
                    } else try out.write(null);
                },
                .activity => {
                    // Why: Hour rows also name jails of earlier configurations; a jail past twice the limit counts in the unnamed entry.
                    const jails = try arena.alloc(reads.JailActivity, 2 * daemon.max_jails + 1);
                    const result = try reader.activity(now_us, jails);
                    try out.objectField("records_since_us");
                    try out.write(result.records_since_us);
                    try out.objectField("windows");
                    try out.beginArray();
                    for (result.windows) |window| {
                        try out.beginObject();
                        try out.objectField("seconds");
                        try out.write(window.seconds);
                        try out.objectField("placed");
                        try out.write(window.bans.placed);
                        try out.objectField("covered_s");
                        try out.write(window.covered_s);
                        try out.objectField("previous");
                        try out.write(if (window.previous_covered) @as(?i64, window.bans.previous) else null);
                        try out.objectField("confirmed");
                        try out.write(window.confirmed);
                        try out.objectField("confirm_ms");
                        try out.write(window.confirm_ms);
                        try out.objectField("slowest_ms");
                        try out.write(window.slowest_ms);
                        try out.endObject();
                    }
                    try out.endArray();
                    try out.objectField("jails");
                    try out.beginArray();
                    for (jails[0..result.jails]) |*entry| {
                        try out.beginObject();
                        try out.objectField("jail");
                        try out.write(if (entry.jail) |*name| @as(?[]const u8, name.slice()) else null);
                        try out.objectField("windows");
                        try out.beginArray();
                        for (result.windows, entry.spans) |window, span| {
                            try out.beginObject();
                            try out.objectField("seconds");
                            try out.write(window.seconds);
                            try out.objectField("placed");
                            try out.write(span.placed);
                            try out.objectField("previous");
                            try out.write(if (window.previous_covered) @as(?i64, span.previous) else null);
                            try out.endObject();
                        }
                        try out.endArray();
                        try out.endObject();
                    }
                    try out.endArray();
                },
                .activity_offenders, .activity_candidates => {
                    const list: reads.RepeatList = if (query.kind == .activity_offenders) .offenders else .candidates;
                    const tag: u8 = if (list == .offenders) 'O' else 'C';
                    var cursor: ?reads.RepeatCursor = null;
                    if (query.cursor) |text| {
                        var n: [2]i64 = undefined;
                        try decodeCursor(text, tag, &n);
                        if (n[0] < 1 or n[0] > 2 or n[1] < 0) return error.BadCursor;
                        cursor = .{ .part = @intCast(n[0]), .pos = n[1] };
                    }
                    const items = try arena.alloc(reads.Repeat, query.limit);
                    const page = try reader.repeatPage(list, cursor, now_us, items);
                    try out.objectField("items");
                    try out.beginArray();
                    for (items[0..page.count]) |item| try writeRepeat(out, item, list);
                    try out.endArray();
                    try out.objectField("next_cursor");
                    if (page.next) |next| try out.write(try encodeCursor(&buffer, tag, &.{ next.part, next.pos })) else try out.write(null);
                },
                .lookup => {
                    const host = reads.Scope.fromEntry(shared.types.IgnoreEntry.parse(query.address orelse return error.BadCursor) catch return error.BadCursor);
                    const records = try arena.alloc(Record, limits.lookup_placements);
                    const found = try reader.lookup(host, now_us, records);
                    var entry: [48]u8 = undefined;
                    try out.objectField("address");
                    try out.write(try entryText(host, &entry));
                    try out.objectField("state");
                    try out.write(@tagName(found.state));
                    const covered = covered: {
                        self.mutex.lockUncancelable(shared.runtime.io());
                        defer self.mutex.unlock(shared.runtime.io());
                        break :covered self.coverage(self.knowledge(Coordinator.monotonic(self)));
                    };
                    if (covered) |value| {
                        try out.objectField("coverage");
                        try out.write(@tagName(value));
                    }
                    try out.objectField("strike");
                    try out.beginObject();
                    try out.objectField("count");
                    try out.write(found.strike);
                    try out.objectField("window_ends_us");
                    try out.write(found.window_ends_us);
                    try out.endObject();
                    try out.objectField("ignored");
                    if (self.globalIgnored(host)) |source| {
                        try out.beginObject();
                        try out.objectField("source");
                        try out.write(if (source == .self) "self" else "config");
                        try out.endObject();
                    } else try out.write(null);
                    try out.objectField("placements");
                    try out.beginArray();
                    for (records[0..found.count]) |record| try writeRecord(out, record, null, false);
                    try out.endArray();
                    try out.objectField("placements_total");
                    try out.write(found.total);
                },
                .standing => {
                    var after: i64 = 0;
                    if (query.cursor) |text| {
                        var numbers: [1]i64 = undefined;
                        try decodeCursor(text, 'S', &numbers);
                        if (numbers[0] < 0) return error.BadCursor;
                        after = numbers[0];
                    }
                    const origin: ?placement.Origin = if (query.origin) |word| switch (word) {
                        .detection => .detection,
                        .manual => .operator,
                        .config => .config,
                        .import => .import,
                        .list => .list,
                    } else null;
                    const records = try arena.alloc(Record, query.limit);
                    const page = try reader.standingPage(origin, after, records);
                    const entries, const ceiling = held: {
                        self.mutex.lockUncancelable(shared.runtime.io());
                        defer self.mutex.unlock(shared.runtime.io());
                        break :held .{ self.published_pool.standing_entries, self.live_cfg.global.standing_ceiling };
                    };
                    try out.objectField("entries");
                    try out.write(entries);
                    try out.objectField("ceiling");
                    try out.write(ceiling);
                    try out.objectField("sets");
                    try query_v1.writeStandingSets(out, self.standingView());
                    try out.objectField("items");
                    try out.beginArray();
                    for (records[0..page.count]) |record| try writeRecord(out, record, null, false);
                    try out.endArray();
                    try out.objectField("next_cursor");
                    if (page.next) |id| try out.write(try encodeCursor(&buffer, 'S', &.{id})) else try out.write(null);
                },
                else => return error.BadCursor,
            }
        }
    };
}

// Does:  Writes one record object with the keys of the record contract, the matched text only when details were asked for.
pub fn writeRecord(out: *query_v1.JsonStream, record: Record, match: ?[]const u8, details: bool) !void {
    try out.beginObject();
    var number: [20]u8 = undefined;
    try out.objectField("id");
    try out.write(try std.fmt.bufPrint(&number, "{d}", .{record.id}));
    try out.objectField("state");
    try out.write(@tagName(record.state));
    try out.objectField("pending");
    try out.write(record.pending);
    try out.objectField("origin");
    try out.write(if (record.origin == .operator) "manual" else @tagName(record.origin));
    try out.objectField("jail");
    try out.write(if (record.placer_kind == .jail) if (record.placer) |*name| name.slice() else null else null);
    try out.objectField("list");
    try out.write(if (record.placer_kind == .list) if (record.placer) |*name| name.slice() else null else null);
    try out.objectField("uid");
    try out.write(record.uid);
    try out.objectField("entry");
    var entry: [48]u8 = undefined;
    try out.write(if (record.scope) |scope| try entryText(scope, &entry) else null);
    try out.objectField("entries");
    try out.write(if (record.origin == .list) record.entries else null);
    try out.objectField("sha256");
    if (record.digest) |digest| try out.write(&std.fmt.bytesToHex(digest, .lower)) else try out.write(null);
    try out.objectField("strike");
    try out.write(if (record.strike == 0) null else record.strike);
    try out.objectField("held");
    try out.write(@as(?[]const u8, if (record.flags.held_ceiling) "ceiling" else if (record.flags.held_unavailable) "unavailable" else null));
    try out.objectField("forgiven");
    try out.write(record.flags.forgiven);
    try out.objectField("term_s");
    try out.write(if (record.deadline_us) |deadline| @divFloor(deadline - record.placed_us, 1_000_000) else null);
    try out.objectField("permanent");
    // Why: A promoted ban keeps the deadline of the active ban it was, yet is permanent from its promotion on.
    try out.write(record.deadline_us == null or record.flags.promoted_by_operator);
    try out.objectField("placed_us");
    try out.write(record.placed_us);
    try out.objectField("confirmed_us");
    try out.write(record.confirmed_us);
    try out.objectField("deadline_us");
    try out.write(record.deadline_us);
    try out.objectField("set");
    if (record.set) |set| {
        try out.beginObject();
        try out.objectField("name");
        try out.write(if (set.name) |name| @tagName(name) else null);
        try out.objectField("confirmed");
        try out.write(set.confirmed);
        try out.objectField("confirmed_us");
        try out.write(set.confirmed_us);
        try out.endObject();
    } else try out.write(null);
    try out.objectField("promoted");
    if (record.flags.promoted_by_operator) {
        try out.beginObject();
        try out.objectField("at_us");
        try out.write(record.promoted_us);
        try out.objectField("uid");
        try out.write(record.uid);
        try out.endObject();
    } else try out.write(null);
    try out.objectField("adjusted");
    if (record.flags.cut) {
        try out.beginObject();
        try out.objectField("reason");
        try out.write(switch (record.origin) {
            .import => "import",
            .config => "config",
            else => "upgrade",
        });
        try out.objectField("at_us");
        try out.write(record.placed_us);
        try out.objectField("original_deadline_us");
        try out.write(record.cut_from_us);
        try out.endObject();
    } else try out.write(null);
    try out.objectField("end");
    try out.write(if (record.end) |end| endWord(end) else null);
    try out.objectField("ended_us");
    try out.write(record.ended_us);
    try out.objectField("removed_us");
    try out.write(record.removed_us);
    try out.objectField("seq");
    try out.write(record.seq);
    if (details) {
        try out.objectField("match");
        try out.write(match);
    }
    try out.endObject();
}

fn writeRepeat(out: *query_v1.JsonStream, item: reads.Repeat, list: reads.RepeatList) !void {
    var entry: [48]u8 = undefined;
    try out.beginObject();
    try out.objectField("address");
    try out.write(try entryText(item.scope, &entry));
    try out.objectField("strike");
    try out.write(item.strike);
    try out.objectField("state");
    try out.write(if (item.live) "active" else "not_banned");
    try out.objectField("jail");
    try out.write(if (item.jail) |*name| name.slice() else null);
    switch (list) {
        .offenders => {
            try out.objectField("last_ended_us");
            try out.write(item.last_ended_us);
            try out.objectField("window_ends_us");
            try out.write(if (item.last_ended_us) |ended| ended + @as(i64, limits.strike_window_s) * 1_000_000 else null);
        },
        .candidates => {
            try out.objectField("deadline_us");
            try out.write(item.deadline_us);
            try out.objectField("cause");
            try out.write(@tagName(item.cause));
        },
    }
    try out.endObject();
}

// Why: Stored end reasons 4, 5, 6 and 8 carry different words on the wire than their names.
fn endWord(end: placement.EndReason) []const u8 {
    return switch (end) {
        .replaced => "list_replaced",
        .removed => "list_removed",
        .abandoned => "load_abandoned",
        .jail_retired => "jail_removed",
        else => @tagName(end),
    };
}

// Does:  Writes a scope in canonical form: the address for a host, the network and its prefix length for a range.
pub fn entryText(scope: reads.Scope, buffer: *[48]u8) ![]const u8 {
    const address: shared.IpAddress = switch (scope.set) {
        .ipv4_host, .ipv4_range => .{ .ipv4 = std.mem.readInt(u32, scope.addr[0..4], .big) },
        .ipv6_host, .ipv6_range => .{ .ipv6 = std.mem.readInt(u128, &scope.addr, .big) },
    };
    return switch (scope.set) {
        .ipv4_host, .ipv6_host => std.fmt.bufPrint(buffer, "{f}", .{address}),
        .ipv4_range, .ipv6_range => std.fmt.bufPrint(buffer, "{f}/{d}", .{ address, scope.prefix }),
    };
}

// Does:  Encodes an opaque cursor: base64url of the tag and its numbers joined by colons.
pub fn encodeCursor(buffer: *[query_v1.max_cursor_bytes]u8, tag: u8, numbers: []const i64) ![]const u8 {
    // Why: 96 raw bytes encode to exactly max_cursor_bytes of unpadded base64url.
    var raw: [96]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&raw);
    try stream.writeByte(tag);
    for (numbers) |value| try stream.print(":{d}", .{value});
    return std.base64.url_safe_no_pad.Encoder.encode(buffer, stream.buffered());
}

pub fn decodeCursor(text: []const u8, tag: u8, numbers: []i64) error{BadCursor}!void {
    var raw: [query_v1.max_cursor_bytes]u8 = undefined;
    const len = std.base64.url_safe_no_pad.Decoder.calcSizeForSlice(text) catch return error.BadCursor;
    if (len > raw.len) return error.BadCursor;
    std.base64.url_safe_no_pad.Decoder.decode(raw[0..len], text) catch return error.BadCursor;
    var parts = std.mem.splitScalar(u8, raw[0..len], ':');
    const head = parts.next() orelse return error.BadCursor;
    if (head.len != 1 or head[0] != tag) return error.BadCursor;
    for (numbers) |*value| value.* = std.fmt.parseInt(i64, parts.next() orelse return error.BadCursor, 10) catch return error.BadCursor;
    if (parts.next() != null) return error.BadCursor;
}
