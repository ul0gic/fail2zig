// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the address, jail name and ignore-entry types with their text parsers and formatters, plus ban state and origin tags.
// Holds: Parsing folds IPv4-mapped IPv6 to IPv4 and never keeps ignore-entry bits past the prefix, so one network has one value.

const std = @import("std");
const duration = @import("duration.zig");

pub const Timestamp = i64;
pub const Duration = u64;
// Does:  The longest an active ban lasts, in seconds: seven days, shared so the client refuses a longer one from the same number.
pub const max_active_term_s = 604_800;
pub const list_name_bytes = 32;

pub const BanState = enum(u8) {
    monitoring = 0,
    banned = 1,
    expired = 2,
};

pub const IpAddress = union(enum) {
    ipv4: u32,
    ipv6: u128,

    pub const Error = error{Invalid};

    pub fn parse(s: []const u8) Error!IpAddress {
        if (parseIpv4(s)) |v| return .{ .ipv4 = v };
        if (parseIpv6(s)) |v| return fromIpv6Bits(v);
        return error.Invalid;
    }

    pub fn fromIpv6Bits(v: u128) Error!IpAddress {
        const mapped_prefix: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
        const mapped_mask: u128 = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000;
        // Why: An IPv4-mapped address (RFC 4291 section 2.5.5.2) names an IPv4 host, so it is stored as that IPv4 address.
        if ((v & mapped_mask) == mapped_prefix) {
            return .{ .ipv4 = @truncate(v) };
        }
        const compat_mask: u128 = 0xffff_ffff_ffff_ffff_ffff_ffff_0000_0000;
        // Why: The deprecated IPv4-compatible form (RFC 4291 section 2.5.5.1) is refused; only :: and ::1 share its prefix.
        if ((v & compat_mask) == 0) {
            const low32: u32 = @truncate(v);
            if (low32 != 0 and low32 != 1) {
                return error.Invalid;
            }
        }
        return .{ .ipv6 = v };
    }

    pub fn eql(a: IpAddress, b: IpAddress) bool {
        return std.meta.eql(a, b);
    }

    pub fn isUnenforceable(self: IpAddress) bool {
        switch (self) {
            .ipv4 => |v| {
                if ((v & 0xff00_0000) == 0x0000_0000) return true;
                if ((v & 0xff00_0000) == 0x7f00_0000) return true;
                return false;
            },
            .ipv6 => |v| {
                return v == 0 or v == 1;
            },
        }
    }

    pub fn format(self: IpAddress, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (self) {
            .ipv4 => |v| try writer.print("{}.{}.{}.{}", .{
                (v >> 24) & 0xff,
                (v >> 16) & 0xff,
                (v >> 8) & 0xff,
                v & 0xff,
            }),
            .ipv6 => |v| try formatIpv6(v, writer),
        }
    }

    fn parseIpv4(s: []const u8) ?u32 {
        if (s.len < 7 or s.len > 15) return null;

        var result: u32 = 0;
        var octets: u8 = 0;
        var current: u32 = 0;
        var digits: u8 = 0;

        for (s) |c| {
            switch (c) {
                '0'...'9' => {
                    current = current * 10 + @as(u32, c - '0');
                    digits += 1;
                    if (digits > 3 or current > 255) return null;
                },
                '.' => {
                    if (digits == 0 or octets >= 3) return null;
                    result = (result << 8) | current;
                    octets += 1;
                    current = 0;
                    digits = 0;
                },
                else => return null,
            }
        }
        if (digits == 0 or octets != 3) return null;
        return (result << 8) | current;
    }

    // Does:  Parses IPv6 text by the daemon's own fixed rules, so a library change cannot alter which address a log line names.
    pub fn parseIpv6(s: []const u8) ?u128 {
        const parsed = parseIpv6Scoped(s) orelse return null;
        return std.mem.readInt(u128, &parsed.bytes, .big);
    }

    // Does:  Parses a literal IPv4 or IPv6 address, with an optional numeric `%scope`, into the library's address type.
    // Holds: Accepts and rejects exactly what Zig 0.14.1 std.net.Address.parseIp did, so a saved configuration keeps loading.
    pub fn parseSocketAddress(text: []const u8, port: u16) ?std.Io.net.IpAddress {
        if (parseMappedIpv4(text)) |bytes| return .{ .ip4 = .{ .bytes = bytes, .port = port } };
        const parsed = parseIpv6Scoped(text) orelse return null;
        return .{ .ip6 = .{ .bytes = parsed.bytes, .port = port, .interface = .{ .index = parsed.scope } } };
    }

    const ScopedIpv6 = struct { bytes: [16]u8, scope: u32 };

    // Holds: Accepts and rejects exactly the texts Zig 0.14.1 std.net.Ip6Address.parse did and yields the same sixteen bytes.
    fn parseIpv6Scoped(buf: []const u8) ?ScopedIpv6 {
        var out: [16]u8 = undefined;
        var ip_slice: []u8 = out[0..];
        var tail: [16]u8 = undefined;
        var scope: u32 = 0;
        var x: u16 = 0;
        var saw_any_digits = false;
        var index: u8 = 0;
        var scope_id = false;
        var abbrv = false;
        for (buf, 0..) |c, i| {
            if (scope_id) {
                if (c < '0' or c > '9') return null;
                const scaled = @mulWithOverflow(scope, 10);
                if (scaled[1] != 0) return null;
                const summed = @addWithOverflow(scaled[0], c - '0');
                if (summed[1] != 0) return null;
                scope = summed[0];
            } else if (c == ':') {
                if (!saw_any_digits) {
                    if (abbrv) return null;
                    if (i != 0) abbrv = true;
                    @memset(ip_slice[index..], 0);
                    ip_slice = tail[0..];
                    index = 0;
                    continue;
                }
                if (index == 14) return null;
                ip_slice[index] = @truncate(x >> 8);
                index += 1;
                ip_slice[index] = @truncate(x);
                index += 1;
                x = 0;
                saw_any_digits = false;
            } else if (c == '%') {
                if (!saw_any_digits) return null;
                scope_id = true;
                saw_any_digits = false;
            } else if (c == '.') {
                if (!abbrv or ip_slice[0] != 0xff or ip_slice[1] != 0xff) return null;
                const start_index = std.mem.lastIndexOfScalar(u8, buf[0..i], ':').? + 1;
                const mapped = parseMappedIpv4(buf[start_index..]) orelse return null;
                out[10] = 0xff;
                out[11] = 0xff;
                out[12..16].* = mapped;
                return .{ .bytes = out, .scope = scope };
            } else {
                const digit = std.fmt.charToDigit(c, 16) catch return null;
                const scaled = @mulWithOverflow(x, 16);
                if (scaled[1] != 0) return null;
                const summed = @addWithOverflow(scaled[0], digit);
                if (summed[1] != 0) return null;
                x = summed[0];
                saw_any_digits = true;
            }
        }
        if (!saw_any_digits and !abbrv) return null;
        if (!abbrv and index < 14) return null;
        if (index == 14) {
            ip_slice[14] = @truncate(x >> 8);
            ip_slice[15] = @truncate(x);
            return .{ .bytes = out, .scope = scope };
        }
        ip_slice[index] = @truncate(x >> 8);
        index += 1;
        ip_slice[index] = @truncate(x);
        index += 1;
        @memcpy(out[16 - index ..][0..index], ip_slice[0..index]);
        return .{ .bytes = out, .scope = scope };
    }

    // Holds: Dotted IPv4 text follows the 0.14.1 rules: four decimal octets, no leading zero, nothing after.
    fn parseMappedIpv4(buf: []const u8) ?[4]u8 {
        var out: [4]u8 = undefined;
        var x: u8 = 0;
        var index: u8 = 0;
        var saw_any_digits = false;
        var has_zero_prefix = false;
        for (buf) |c| {
            if (c == '.') {
                if (!saw_any_digits or index == 3) return null;
                out[index] = x;
                index += 1;
                x = 0;
                saw_any_digits = false;
                has_zero_prefix = false;
            } else if (c >= '0' and c <= '9') {
                if (c == '0' and !saw_any_digits) {
                    has_zero_prefix = true;
                } else if (has_zero_prefix) {
                    return null;
                }
                saw_any_digits = true;
                x = std.math.mul(u8, x, 10) catch return null;
                x = std.math.add(u8, x, c - '0') catch return null;
            } else {
                return null;
            }
        }
        if (index == 3 and saw_any_digits) {
            out[index] = x;
            return out;
        }
        return null;
    }

    fn formatIpv6(v: u128, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        var groups: [8]u16 = undefined;
        inline for (0..8) |i| {
            const shift: u7 = @intCast((7 - i) * 16);
            groups[i] = @truncate(v >> shift);
        }

        // Why: Only the first longest run of two or more zero groups becomes "::" (RFC 5952 section 4.2).
        var best_start: isize = -1;
        var best_len: usize = 0;
        var i: usize = 0;
        while (i < 8) {
            if (groups[i] == 0) {
                var j = i;
                while (j < 8 and groups[j] == 0) : (j += 1) {}
                const run = j - i;
                if (run >= 2 and run > best_len) {
                    best_start = @intCast(i);
                    best_len = run;
                }
                i = j;
            } else {
                i += 1;
            }
        }

        if (best_start < 0) {
            for (groups, 0..) |g, idx| {
                if (idx > 0) try writer.writeAll(":");
                try writer.print("{x}", .{g});
            }
            return;
        }

        const bs: usize = @intCast(best_start);
        const be: usize = bs + best_len;

        for (0..bs) |idx| {
            if (idx > 0) try writer.writeAll(":");
            try writer.print("{x}", .{groups[idx]});
        }
        try writer.writeAll("::");
        for (be..8) |idx| {
            if (idx > be) try writer.writeAll(":");
            try writer.print("{x}", .{groups[idx]});
        }
    }
};

pub const IgnoreEntry = struct {
    family: Family,
    address: [16]u8,
    prefix: u8,

    pub const Family = enum(u8) { v4 = 4, v6 = 6 };
    pub const max_text_bytes: usize = 64;

    pub fn parse(text: []const u8) error{ InvalidAddress, InvalidPrefix }!IgnoreEntry {
        return (try parseParts(text)).entry;
    }

    // Does:  Parses what parse accepts but refuses an entry whose bits past the prefix are set instead of clearing them.
    pub fn parseStrict(text: []const u8) error{ InvalidAddress, InvalidPrefix, HostBitsSet }!IgnoreEntry {
        const parts = try parseParts(text);
        if (parts.host_bits_set) return error.HostBitsSet;
        return parts.entry;
    }

    const Parts = struct { entry: IgnoreEntry, host_bits_set: bool };

    fn parseParts(text: []const u8) error{ InvalidAddress, InvalidPrefix }!Parts {
        if (text.len == 0 or text.len > max_text_bytes) return error.InvalidAddress;
        const slash = std.mem.indexOfScalar(u8, text, '/');
        const ip = IpAddress.parse(text[0 .. slash orelse text.len]) catch return error.InvalidAddress;
        const requested: ?u8 = if (slash) |index|
            std.fmt.parseInt(u8, text[index + 1 ..], 10) catch return error.InvalidPrefix
        else
            null;
        var address: [16]u8 = @splat(0);
        switch (ip) {
            .ipv4 => |bits| {
                const prefix = requested orelse 32;
                if (prefix > 32) return error.InvalidPrefix;
                const masked = bits & prefixMask(u32, prefix);
                std.mem.writeInt(u32, address[0..4], masked, .big);
                return .{ .entry = .{ .family = .v4, .address = address, .prefix = prefix }, .host_bits_set = masked != bits };
            },
            .ipv6 => |bits| {
                const prefix = requested orelse 128;
                if (prefix > 128) return error.InvalidPrefix;
                const masked = bits & prefixMask(u128, prefix);
                std.mem.writeInt(u128, &address, masked, .big);
                return .{ .entry = .{ .family = .v6, .address = address, .prefix = prefix }, .host_bits_set = masked != bits };
            },
        }
    }

    pub fn network(self: IgnoreEntry) IpAddress {
        return switch (self.family) {
            .v4 => .{ .ipv4 = std.mem.readInt(u32, self.address[0..4], .big) },
            .v6 => .{ .ipv6 = std.mem.readInt(u128, &self.address, .big) },
        };
    }

    pub fn canonical(self: IgnoreEntry, buf: *[64]u8) []const u8 {
        const full_prefix: u8 = if (self.family == .v4) 32 else 128;
        const printed = if (self.prefix == full_prefix)
            std.fmt.bufPrint(buf, "{f}", .{self.network()})
        else
            std.fmt.bufPrint(buf, "{f}/{d}", .{ self.network(), self.prefix });
        // Why: The longest text is a 39-byte IPv6 address plus "/128", so the 64-byte buffer cannot overflow.
        return printed catch unreachable;
    }

    pub fn contains(self: IgnoreEntry, ip: IpAddress) bool {
        return switch (ip) {
            .ipv4 => |bits| self.family == .v4 and (bits & prefixMask(u32, self.prefix)) == std.mem.readInt(u32, self.address[0..4], .big),
            .ipv6 => |bits| self.family == .v6 and (bits & prefixMask(u128, self.prefix)) == std.mem.readInt(u128, &self.address, .big),
        };
    }

    pub fn order(a: IgnoreEntry, b: IgnoreEntry) std.math.Order {
        const family = std.math.order(@backingInt(a.family), @backingInt(b.family));
        if (family != .eq) return family;
        const address = std.mem.order(u8, &a.address, &b.address);
        if (address != .eq) return address;
        return std.math.order(a.prefix, b.prefix);
    }

    fn prefixMask(comptime T: type, prefix: u8) T {
        if (prefix == 0) return 0;
        return ~@as(T, 0) << @intCast(@bitSizeOf(T) - prefix);
    }
};

// Why: The numeric values are stored in the state database's effect owner rows, so they are never renumbered.
pub const Origin = enum(u8) {
    detection = 1,
    manual = 2,
    config = 3,
    // Why: The value matches the import origin of a placement, so the two tags never disagree on one number.
    import = 5,
};

pub const TimedEntry = struct {
    entry: IgnoreEntry,
    duration_s: ?u64,

    pub const max_duration_s: u64 = 100 * 366 * 86_400;

    pub fn parse(text: []const u8, default_duration_s: ?u64) error{ InvalidAddress, InvalidPrefix, InvalidDuration }!TimedEntry {
        const address = addressText(text);
        const entry = try IgnoreEntry.parse(address);
        const rest = std.mem.trim(u8, text[address.len..], &std.ascii.whitespace);
        if (rest.len == 0) return .{ .entry = entry, .duration_s = default_duration_s };
        if (std.mem.indexOfAny(u8, rest, &std.ascii.whitespace) != null) return error.InvalidDuration;
        const parsed = duration.parse(rest, false) catch return error.InvalidDuration;
        const seconds = parsed.nativeSeconds() catch return error.InvalidDuration;
        if (seconds < 1 or seconds > max_duration_s) return error.InvalidDuration;
        return .{ .entry = entry, .duration_s = seconds };
    }

    pub fn addressText(text: []const u8) []const u8 {
        return text[0 .. std.mem.indexOfAny(u8, text, &std.ascii.whitespace) orelse text.len];
    }
};

pub const JailId = struct {
    bytes: [max_len]u8 = @splat(0),
    len: u8 = 0,

    pub const max_len: usize = 64;
    pub const Error = error{ JailIdTooLong, JailIdEmpty };

    pub fn fromSlice(s: []const u8) Error!JailId {
        if (s.len == 0) return error.JailIdEmpty;
        if (s.len > max_len) return error.JailIdTooLong;
        var j: JailId = .{};
        @memcpy(j.bytes[0..s.len], s);
        j.len = @intCast(s.len);
        return j;
    }

    pub fn slice(self: *const JailId) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn eql(a: JailId, b: JailId) bool {
        if (a.len != b.len) return false;
        return std.mem.eql(u8, a.bytes[0..a.len], b.bytes[0..b.len]);
    }

    pub fn format(self: JailId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll(self.bytes[0..self.len]);
    }
};

// Does:  Bytes printed with `{f}` as the inside of a quoted string: escapes control and non-ASCII bytes as \xNN and one kind of quote.
pub const EscapedBytes = struct {
    bytes: []const u8,
    single_quoted: bool,

    // Holds: Output is byte-identical to Zig 0.14.1 std.zig.fmtEscapes, `{}` when single_quoted is false and `{'}` when true.
    pub fn format(self: EscapedBytes, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const hex = "0123456789abcdef";
        for (self.bytes) |byte| switch (byte) {
            '\n' => try writer.writeAll("\\n"),
            '\r' => try writer.writeAll("\\r"),
            '\t' => try writer.writeAll("\\t"),
            '\\' => try writer.writeAll("\\\\"),
            '"' => if (self.single_quoted) try writer.writeByte('"') else try writer.writeAll("\\\""),
            '\'' => if (self.single_quoted) try writer.writeAll("\\'") else try writer.writeByte('\''),
            ' ', '!', '#'...'&', '('...'[', ']'...'~' => try writer.writeByte(byte),
            else => try writer.writeAll(&.{ '\\', 'x', hex[byte >> 4], hex[byte & 0x0f] }),
        };
    }
};

pub fn fmtEscapes(bytes: []const u8) EscapedBytes {
    return .{ .bytes = bytes, .single_quoted = false };
}

pub fn fmtEscapesSingleQuote(bytes: []const u8) EscapedBytes {
    return .{ .bytes = bytes, .single_quoted = true };
}
