// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads a block list file as a stream of strict entries with their line numbers, counts by family and kind, and its SHA-256.
// Holds: A read holds one 64 KiB block and one line whatever the file's size, never passes its byte limit and ends at the first bad line.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const IgnoreEntry = shared.types.IgnoreEntry;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const max_line_bytes = 4096;
// Why: A list file may hold this many bytes for each entry the standing ceiling allows; the daemon reports the ceiling.
pub const bytes_per_entry: u64 = 64;
// Why: A bad line is shown cut to the 64 bytes the longest entry text can need, so a huge line cannot flood the terminal.
const shown_bytes = 64;
const block_bytes = 64 * 1024;
// Why: A UTF-8 encoder may write U+FEFF first; it is skipped before the grammar applies (RFC 3629 section 6).
const byte_order_mark = "\xEF\xBB\xBF";

pub const Form = enum { lines, json };

pub const Counts = struct {
    hosts_v4: u64 = 0,
    nets_v4: u64 = 0,
    hosts_v6: u64 = 0,
    nets_v6: u64 = 0,

    pub fn total(self: Counts) u64 {
        return self.hosts_v4 + self.nets_v4 + self.hosts_v6 + self.nets_v6;
    }

    fn add(self: *Counts, entry: IgnoreEntry) void {
        const field = switch (entry.family) {
            .v4 => if (entry.prefix == 32) &self.hosts_v4 else &self.nets_v4,
            .v6 => if (entry.prefix == 128) &self.hosts_v6 else &self.nets_v6,
        };
        field.* += 1;
    }
};

pub const Summary = struct {
    form: Form,
    counts: Counts,
    lines: u64,
    bytes: u64,
    sha256: [Sha256.digest_length]u8,
};

pub const BadLine = struct {
    line: u64,
    kind: Kind,
    form: Form = .lines,
    text_buffer: [shown_bytes]u8 = undefined,
    text_len: usize = 0,
    // Does:  The network the entry names with its host bits cleared, set for a host-bits refusal only.
    network: ?IgnoreEntry = null,

    pub const Kind = enum { not_entry, host_bits, too_long, json_shape };

    pub fn text(self: *const BadLine) []const u8 {
        return self.text_buffer[0..self.text_len];
    }

    fn init(line: u64, kind: Kind, shown: []const u8) BadLine {
        var bad: BadLine = .{ .line = line, .kind = kind, .text_len = @min(shown.len, shown_bytes) };
        @memcpy(bad.text_buffer[0..bad.text_len], shown[0..bad.text_len]);
        return bad;
    }
};

pub const Outcome = union(enum) {
    done: Summary,
    bad_line: BadLine,
    // Does:  The file passed the byte limit: the larger of its size when opened and the bytes read before the read stopped.
    too_large: u64,
    header_on_json,
    read_failed: std.Io.File.ReadPositionalError,
};

pub const Options = struct {
    max_bytes: u64,
    header: bool,
};

pub const OpenError = std.posix.OpenError || sys.FStatError || error{NotRegularFile};

pub const ListFile = struct {
    file: std.Io.File,
    // Does:  The size fstat reported when the file was opened.
    size: u64,

    // Holds: Only a regular file is returned, checked on the descriptor both readings use; "-" names standard input and is refused.
    pub fn open(path: []const u8) OpenError!ListFile {
        if (std.mem.eql(u8, path, "-")) return error.NotRegularFile;
        // Why: O_NONBLOCK keeps a FIFO from blocking the open (open(2)); the type is then checked on that descriptor.
        const fd = try sys.open(path, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true }, 0);
        errdefer sys.close(fd);
        const stat = try sys.fstat(fd);
        if (!std.posix.S.ISREG(stat.mode)) return error.NotRegularFile;
        return .{ .file = .{ .handle = fd, .flags = .{ .nonblocking = true } }, .size = @intCast(@max(stat.size, 0)) };
    }

    pub fn close(self: ListFile) void {
        self.file.close(shared.runtime.io());
    }

    // Does:  Reads the file from its first byte, handing each entry and its line to visitor.entry; an error from visitor ends the read.
    pub fn read(self: ListFile, options: Options, visitor: anytype) !Outcome {
        if (self.size > options.max_bytes) return .{ .too_large = self.size };
        const io = shared.runtime.io();
        var scan: Scan = .{ .options = options };
        var block: [block_bytes]u8 = undefined;
        var offset: u64 = 0;
        while (true) {
            const n = self.file.readPositionalAll(io, &block, offset) catch |err| return .{ .read_failed = err };
            offset += n;
            if (offset > options.max_bytes) return .{ .too_large = @max(self.size, offset) };
            scan.hasher.update(block[0..n]);
            var bytes: []const u8 = block[0..n];
            if (scan.at_start) {
                scan.at_start = false;
                if (std.mem.startsWith(u8, bytes, byte_order_mark)) bytes = bytes[byte_order_mark.len..];
            }
            if (n != 0) scan.last_byte = block[n - 1];
            if (try scan.feed(bytes, visitor)) |stopped| return scan.stamp(stopped);
            if (n < block.len) break;
        }
        const lines = scan.line - 1 + @intFromBool(offset != 0 and scan.last_byte != '\n');
        if (try scan.finish(visitor)) |stopped| return scan.stamp(stopped);
        var summary: Summary = .{
            .form = scan.form orelse .lines,
            .counts = scan.counts,
            .lines = lines,
            .bytes = offset,
            .sha256 = undefined,
        };
        scan.hasher.final(&summary.sha256);
        return .{ .done = summary };
    }
};

const JsonState = enum { value_or_end, value, string, after_value, after_array };

// Does:  The grammar's state between blocks: the line being gathered, or where a JSON array stands, and the counts so far.
const Scan = struct {
    options: Options,
    hasher: Sha256 = .init(.{}),
    counts: Counts = .{},
    at_start: bool = true,
    last_byte: u8 = '\n',
    // Does:  The number of the line the next byte belongs to, from 1.
    line: u64 = 1,
    form: ?Form = null,
    buffer: [max_line_bytes + 1]u8 = undefined,
    len: usize = 0,
    json: JsonState = .value_or_end,
    escaped: bool = false,

    fn feed(self: *Scan, input: []const u8, visitor: anytype) !?Outcome {
        var bytes = input;
        if (self.form == null) {
            const first = std.mem.indexOfNone(u8, bytes, " \t\r\n") orelse return self.feedLines(bytes, visitor);
            if (bytes[first] == '[') {
                if (self.options.header) return .header_on_json;
                self.form = .json;
                self.line += std.mem.count(u8, bytes[0..first], "\n");
                self.len = 0;
                bytes = bytes[first + 1 ..];
            } else self.form = .lines;
        }
        return switch (self.form.?) {
            .lines => self.feedLines(bytes, visitor),
            .json => self.feedJson(bytes, visitor),
        };
    }

    fn feedLines(self: *Scan, input: []const u8, visitor: anytype) !?Outcome {
        var bytes = input;
        while (bytes.len != 0) {
            const end = std.mem.indexOfScalar(u8, bytes, '\n');
            const segment = bytes[0 .. end orelse bytes.len];
            if (self.len + segment.len > self.buffer.len) return .{ .bad_line = .init(self.line, .too_long, "") };
            @memcpy(self.buffer[self.len..][0..segment.len], segment);
            self.len += segment.len;
            const newline = end orelse return null;
            if (try self.endLine(visitor)) |stopped| return stopped;
            bytes = bytes[newline + 1 ..];
        }
        return null;
    }

    fn endLine(self: *Scan, visitor: anytype) !?Outcome {
        var content = self.buffer[0..self.len];
        if (std.mem.endsWith(u8, content, "\r")) content = content[0 .. content.len - 1];
        const line = self.line;
        self.line += 1;
        self.len = 0;
        if (content.len > max_line_bytes) return .{ .bad_line = .init(line, .too_long, "") };
        if (line == 1 and self.options.header) return null;
        return self.lineEntry(content, line, visitor);
    }

    // Does:  Applies the line grammar: skip blank and comment lines; else one entry, bare or quoted, then nothing, a comment or a comma.
    fn lineEntry(self: *Scan, content: []const u8, line: u64, visitor: anytype) !?Outcome {
        const text = std.mem.trimStart(u8, content, " \t");
        if (text.len == 0 or text[0] == '#' or text[0] == ';') return null;
        var token: []const u8 = undefined;
        var rest: []const u8 = undefined;
        if (text[0] == '"') {
            const close = std.mem.indexOfScalarPos(u8, text, 1, '"') orelse return .{ .bad_line = .init(line, .not_entry, content) };
            token = text[1..close];
            rest = text[close + 1 ..];
        } else {
            const end = std.mem.indexOfAny(u8, text, " \t,") orelse text.len;
            token = text[0..end];
            rest = text[end..];
        }
        if (rest.len != 0 and rest[0] != ',') {
            const after = std.mem.trimStart(u8, rest, " \t");
            if (after.len == rest.len or (after.len != 0 and after[0] != '#' and after[0] != ';')) return .{ .bad_line = .init(line, .not_entry, content) };
        }
        return self.entry(token, content, line, visitor);
    }

    // Holds: An entry reaches the visitor only as parseStrict accepted it: host bits set is a bad line, never a widened network.
    fn entry(self: *Scan, token: []const u8, shown: []const u8, line: u64, visitor: anytype) !?Outcome {
        const parsed = IgnoreEntry.parseStrict(token) catch |err| switch (err) {
            error.HostBitsSet => {
                var bad: BadLine = .init(line, .host_bits, token);
                bad.network = IgnoreEntry.parse(token) catch null;
                return .{ .bad_line = bad };
            },
            error.InvalidAddress, error.InvalidPrefix => return .{ .bad_line = .init(line, .not_entry, shown) },
        };
        self.counts.add(parsed);
        try visitor.entry(parsed, line);
        return null;
    }

    // Why: JSON allows space, tab, line feed and carriage return between tokens (RFC 8259 section 2).
    fn isJsonSpace(byte: u8) bool {
        return byte == ' ' or byte == '\t' or byte == '\n' or byte == '\r';
    }

    // Does:  Walks one array of strings a byte at a time; a string gathers in the line buffer, anything else is a shape error.
    fn feedJson(self: *Scan, bytes: []const u8, visitor: anytype) !?Outcome {
        for (bytes) |byte| {
            if (self.json == .string) {
                // Why: A string holds no raw control character (RFC 8259 section 7), so a line feed never falls inside one.
                if (byte < 0x20) return self.shapeError();
                if (self.escaped) {
                    self.escaped = false;
                } else if (byte == '"') {
                    self.json = .after_value;
                    const token = self.buffer[0..self.len];
                    if (try self.entry(token, token, self.line, visitor)) |stopped| return stopped;
                    continue;
                } else if (byte == '\\') self.escaped = true;
                if (self.len < self.buffer.len) {
                    self.buffer[self.len] = byte;
                    self.len += 1;
                }
                continue;
            }
            if (isJsonSpace(byte)) {
                if (byte == '\n') self.line += 1;
                continue;
            }
            self.json = switch (self.json) {
                .value_or_end => if (byte == '"') .string else if (byte == ']') .after_array else return self.shapeError(),
                .value => if (byte == '"') .string else return self.shapeError(),
                .after_value => if (byte == ',') .value else if (byte == ']') .after_array else return self.shapeError(),
                .after_array, .string => return self.shapeError(),
            };
            self.len = 0;
        }
        return null;
    }

    fn stamp(self: *const Scan, outcome: Outcome) Outcome {
        var stopped = outcome;
        if (stopped == .bad_line) stopped.bad_line.form = self.form orelse .lines;
        return stopped;
    }

    fn shapeError(self: *const Scan) ?Outcome {
        return .{ .bad_line = .init(self.line, .json_shape, "") };
    }

    fn finish(self: *Scan, visitor: anytype) !?Outcome {
        const form = self.form orelse return null;
        switch (form) {
            .lines => if (self.len != 0) return self.endLine(visitor),
            .json => if (self.json != .after_array) return self.shapeError(),
        }
        return null;
    }
};
