// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Validates an oversized journal JSON object across reads and hashes its wire bytes for the rejection receipt.
// Holds: The complete object must parse and contain exactly one bounded top-level cursor before the source can advance.

const std = @import("std");
const transport = @import("journal_transport.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const cursor_key = "__CURSOR";

pub const Summary = struct {
    cursor_bytes: [transport.max_cursor_bytes]u8,
    cursor_len: usize,
    raw_hash: [32]u8,
    oversized_bytes: u64,

    pub fn cursor(self: *const Summary) []const u8 {
        return self.cursor_bytes[0..self.cursor_len];
    }
};

pub const Decoder = struct {
    const Phase = enum { start, key, value, cursor, closed, finished };
    phase: Phase = .start,
    matched_key_bytes: usize = 0,
    cursor_bytes: [transport.max_cursor_bytes]u8 = @splat(0),
    cursor_len: usize = 0,
    saw_cursor: bool = false,
    total: u64 = 0,
    hash: Sha256 = Sha256.init(.{}),
    scanner: ?std.json.Scanner = null,
    stack_space: [256]u8 = undefined,
    stack_allocator: std.heap.FixedBufferAllocator = undefined,

    pub fn init() Decoder {
        return .{};
    }

    // Holds: The decoder stays at the same address from its first feed until finish because the scanner borrows its nesting stack.
    pub fn feed(self: *Decoder, chunk: []const u8, final: bool) !void {
        if (self.phase == .finished) return error.MalformedJournalRecord;
        if (self.scanner == null) {
            self.stack_allocator = .init(&self.stack_space);
            self.scanner = .initStreaming(self.stack_allocator.allocator());
        }
        const scanner = &self.scanner.?;
        self.total = std.math.add(u64, self.total, chunk.len) catch return error.JournalOutputLimit;
        self.hash.update(chunk);
        scanner.feedInput(chunk);
        if (final) scanner.endInput();
        while (true) {
            const token = scanner.next() catch |err| switch (err) {
                error.BufferUnderrun => {
                    if (final) return error.MalformedJournalRecord;
                    return;
                },
                error.OutOfMemory => return error.JournalParseLimit,
                else => return error.MalformedJournalRecord,
            };
            try self.receive(token, scanner.stackHeight());
            if (token == .end_of_document) return;
        }
    }

    fn receive(self: *Decoder, token: std.json.Token, depth: usize) !void {
        switch (self.phase) {
            .start => {
                if (token != .object_begin) return error.MalformedJournalRecord;
                self.phase = .key;
            },
            .key, .cursor => {
                if (self.phase == .key and token == .object_end) {
                    if (!self.saw_cursor) return error.MissingJournalCursor;
                    self.phase = .closed;
                    return;
                }
                const part: []const u8 = switch (token) {
                    .string, .partial_string => |s| s,
                    .partial_string_escaped_1 => |*s| s,
                    .partial_string_escaped_2 => |*s| s,
                    .partial_string_escaped_3 => |*s| s,
                    .partial_string_escaped_4 => |*s| s,
                    else => return error.MalformedJournalRecord,
                };
                if (self.phase == .cursor) {
                    if (part.len > self.cursor_bytes.len - self.cursor_len or std.mem.indexOfScalar(u8, part, 0) != null) {
                        return error.InvalidJournalCursor;
                    }
                    @memcpy(self.cursor_bytes[self.cursor_len..][0..part.len], part);
                    self.cursor_len += part.len;
                    if (token == .string) {
                        if (self.cursor_len == 0) return error.InvalidJournalCursor;
                        self.saw_cursor = true;
                        self.phase = .key;
                    }
                } else {
                    if (self.matched_key_bytes <= cursor_key.len) {
                        const rest = cursor_key[self.matched_key_bytes..];
                        self.matched_key_bytes = if (std.mem.startsWith(u8, rest, part)) self.matched_key_bytes + part.len else cursor_key.len + 1;
                    }
                    if (token == .string) {
                        const is_cursor = self.matched_key_bytes == cursor_key.len;
                        if (is_cursor and self.saw_cursor) return error.MalformedJournalRecord;
                        self.phase = if (is_cursor) .cursor else .value;
                        self.matched_key_bytes = 0;
                    }
                }
            },
            .value => if (depth == 1) switch (token) {
                .string, .number, .true, .false, .null, .object_end, .array_end => self.phase = .key,
                else => {},
            },
            .closed => {
                if (token != .end_of_document) return error.MalformedJournalRecord;
                self.phase = .finished;
            },
            .finished => return error.MalformedJournalRecord,
        }
    }

    pub fn finish(self: *const Decoder) !Summary {
        if (self.phase != .finished or !self.saw_cursor) return error.IncompleteJournalRecord;
        var hash = self.hash;
        var digest: [32]u8 = undefined;
        hash.final(&digest);
        return .{ .cursor_bytes = self.cursor_bytes, .cursor_len = self.cursor_len, .raw_hash = digest, .oversized_bytes = self.total };
    }
};
