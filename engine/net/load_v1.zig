// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Parses a load_v1 chunk frame into its load id, chunk number and entries, and renders the chunk's reply and refusals.
// Holds: A chunk holds at most chunk_entries entries, each parsed strictly to a scope or kept as not an entry, before the worker sees it.

const std = @import("std");
const shared = @import("shared");
const ban_scope = @import("../ban/scope.zig");
const limits = @import("../ban/limits.zig");
const Scope = ban_scope.Scope;

// Does:  One parsed chunk; an entry is null when parseStrict refused its text or its host bits are set.
pub const Chunk = struct {
    load_id: i64,
    chunk: u64,
    count: usize,
    entries: [limits.chunk_entries]?Scope,

    pub fn scopes(self: *const Chunk) []const ?Scope {
        return self.entries[0..self.count];
    }
};

const Body = struct {
    schema_version: u32,
    load_id: i64,
    chunk: u64,
    entries: []const []const u8,
};

// Does:  Parses a chunk body into out; returns the 400 message when the frame is malformed or holds too many entries.
pub fn parse(a: std.mem.Allocator, body: []const u8, out: *Chunk) ?[]const u8 {
    const parsed = std.json.parseFromSlice(Body, a, body, .{ .ignore_unknown_fields = false }) catch return "malformed load_v1 chunk";
    defer parsed.deinit();
    const value = parsed.value;
    if (value.schema_version != 1) return "unsupported schema_version";
    if (value.entries.len > limits.chunk_entries) return std.fmt.comptimePrint("a chunk holds at most {d} entries", .{limits.chunk_entries});
    out.load_id = value.load_id;
    out.chunk = value.chunk;
    out.count = value.entries.len;
    for (value.entries, out.entries[0..value.entries.len]) |text, *entry| {
        // Why: Every parse failure, host bits set included, is one refusal that names the entry's index, so the cause is not kept.
        const strict = shared.types.IgnoreEntry.parseStrict(text) catch {
            entry.* = null;
            continue;
        };
        entry.* = Scope.fromEntry(strict);
    }
    return null;
}

// Does:  The reply to a chunk applied now or answered again: the entries received so far.
pub fn received(a: std.mem.Allocator, load_id: i64, chunk: u64, total: u64) !shared.Response {
    const payload = try std.fmt.allocPrint(a, "{{\"schema_version\":1,\"load_id\":{d},\"chunk\":{d},\"received\":{d}}}", .{ load_id, chunk, total });
    return .{ .ok = .{ .payload = payload } };
}

pub const Outcome = enum { rejected, absent };

// Does:  A refused chunk's reply: outcome, refusal word when the case has one, the sentence in reasons, and the entry's index when named.
pub fn refused(a: std.mem.Allocator, load_id: i64, chunk: u64, outcome: Outcome, word: ?[]const u8, sentence: []const u8, index: ?usize) !shared.Response {
    var bytes: std.Io.Writer.Allocating = .init(a);
    errdefer bytes.deinit();
    const w = &bytes.writer;
    try w.print("{{\"schema_version\":1,\"load_id\":{d},\"chunk\":{d},\"outcome\":\"{s}\"", .{ load_id, chunk, @tagName(outcome) });
    if (word) |value| try w.print(",\"refusal\":\"{s}\"", .{value});
    try w.writeAll(",\"reasons\":[");
    try std.json.Stringify.encodeJsonString(sentence, .{}, w);
    try w.writeAll("]");
    if (index) |value| try w.print(",\"index\":{d}", .{value});
    try w.writeAll("}");
    const code: u16 = switch (outcome) {
        .rejected => 409,
        .absent => 404,
    };
    return .{ .err = .{ .code = code, .message = try bytes.toOwnedSlice() } };
}
