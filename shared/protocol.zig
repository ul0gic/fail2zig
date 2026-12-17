// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Encodes and decodes the length-framed command and response messages exchanged over the daemon's Unix socket.
// Holds: Every length read from the wire is checked against its limit before the bytes it counts are read or allocated.

const std = @import("std");
const types = @import("types.zig");

pub const IpAddress = types.IpAddress;
pub const JailId = types.JailId;
pub const Duration = types.Duration;

// Holds: Commands absent from the map still use reply schema 1. Request versions are independent.
pub const admin_schemas = .{
    .jails = @as(u32, 2),
    .list = @as(u32, 2),
    .ignore_add = @as(u32, 2),
};

pub const max_payload_size: u32 = 1 << 20;
pub const max_success_payload = max_payload_size - responseBodySize(.{ .ok = .{ .payload = "" } });
pub const max_request_body: u32 = 16 * 1024;
pub const request_id_bytes = 32;
// Why: No other reply uses 429, so a client tells a connection refused for want of a slot from a refused request by the code alone.
pub const busy_code: u16 = 429;
pub const busy_message = "daemon busy: all control connections in use; retry";

// Why: Each value is the tag byte on the wire and ipc_auth.classifyTag authorizes by that number, so a value is never renumbered.
pub const CommandId = enum(u8) {
    status = 0,
    ban = 1,
    unban = 2,
    list = 3,
    list_jails = 4,
    reload = 5,
    version = 6,
    query_v1 = 7,
    admin_v1 = 8,
    reload_v1 = 9,
    diag_v1 = 10,
    load_v1 = 11,
};

pub const Command = union(CommandId) {
    status: void,
    ban: Ban,
    unban: Unban,
    list: List,
    list_jails: void,
    reload: void,
    version: void,
    query_v1: Body,
    admin_v1: Request,
    reload_v1: Request,
    diag_v1: Body,
    load_v1: Body,

    pub const Body = struct {
        len: u32 = 0,
        bytes: [max_request_body]u8 = undefined,
        pub fn slice(self: *const Body) []const u8 {
            return self.bytes[0..self.len];
        }
        pub fn init(text: []const u8) !Body {
            if (text.len > max_request_body) return error.PayloadTooLarge;
            var out = Body{ .len = @intCast(text.len) };
            @memcpy(out.bytes[0..text.len], text);
            return out;
        }
    };
    pub const Request = struct {
        request_id: [request_id_bytes]u8,
        body: Body,
    };

    pub const Ban = struct {
        ip: IpAddress,
        jail: JailId,
        duration: ?Duration,
    };

    pub const Unban = struct {
        ip: IpAddress,
        jail: ?JailId,
    };

    pub const List = struct {
        jail: ?JailId,
    };
};

pub const ResponseTag = enum(u8) {
    ok = 0,
    err = 1,
};

pub const Response = union(ResponseTag) {
    ok: Ok,
    err: Err,

    pub const Ok = struct { payload: []const u8 };
    pub const Err = struct { code: u16, message: []const u8 };

    pub fn exitClassForCode(code: u16) @import("exit.zig").ExitClass {
        return switch (code) {
            507 => .partial,
            508 => .uncertain,
            else => .rejected,
        };
    }

    pub fn deinit(self: Response, allocator: std.mem.Allocator) void {
        switch (self) {
            .ok => |o| allocator.free(o.payload),
            .err => |e| allocator.free(e.message),
        }
    }
};

pub const DeserializeError = error{
    EndOfStream,
    InvalidCommandId,
    InvalidResponseTag,
    InvalidOptionalMarker,
    InvalidIpTag,
    PayloadTooLarge,
    JailIdEmpty,
    JailIdTooLong,
    OutOfMemory,
    WouldBlock,
    ReadFailed,
    RequestBodyTooLarge,
    InvalidRequestId,
};

pub fn serializeCommand(cmd: Command, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    const body_size = commandBodySize(cmd);
    try writer.writeInt(u32, body_size, .little);
    try writeCommandBody(cmd, writer);
}

pub fn deserializeCommand(reader: *std.Io.Reader) DeserializeError!Command {
    const size = readU32(reader) catch |e| return mapReadErr(e);
    if (size > max_payload_size) return error.PayloadTooLarge;
    return readCommandBody(reader);
}

fn commandBodySize(cmd: Command) u32 {
    const body: u32 = switch (cmd) {
        .status, .list_jails, .reload, .version => 0,
        .query_v1, .diag_v1, .load_v1 => |q| 4 + q.len,
        .admin_v1, .reload_v1 => |r| request_id_bytes + 4 + r.body.len,
        .ban => |b| ipSize(b.ip) + jailIdSize(b.jail) + optDurationSize(b.duration),
        .unban => |u| ipSize(u.ip) + optJailIdSize(u.jail),
        .list => |l| optJailIdSize(l.jail),
    };
    return 1 + body;
}

fn writeCommandBody(cmd: Command, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeByte(@backingInt(std.meta.activeTag(cmd)));
    switch (cmd) {
        .status, .list_jails, .reload, .version => {},
        .query_v1, .diag_v1, .load_v1 => |q| {
            try writer.writeInt(u32, q.len, .little);
            try writer.writeAll(q.slice());
        },
        .admin_v1, .reload_v1 => |r| {
            try writer.writeAll(&r.request_id);
            try writer.writeInt(u32, r.body.len, .little);
            try writer.writeAll(r.body.slice());
        },
        .ban => |b| {
            try writeIp(b.ip, writer);
            try writeJailId(b.jail, writer);
            try writeOptionalDuration(b.duration, writer);
        },
        .unban => |u| {
            try writeIp(u.ip, writer);
            try writeOptionalJailId(u.jail, writer);
        },
        .list => |l| try writeOptionalJailId(l.jail, writer),
    }
}

fn readCommandBody(reader: *std.Io.Reader) DeserializeError!Command {
    const tag_byte = readByte(reader) catch |e| return mapReadErr(e);
    const id = std.enums.fromInt(CommandId, tag_byte) orelse return error.InvalidCommandId;
    return switch (id) {
        .status => .{ .status = {} },
        .list_jails => .{ .list_jails = {} },
        .reload => .{ .reload = {} },
        .version => .{ .version = {} },
        .query_v1 => .{ .query_v1 = try readBody(reader) },
        .admin_v1 => .{ .admin_v1 = try readRequest(reader) },
        .reload_v1 => .{ .reload_v1 = try readRequest(reader) },
        .diag_v1 => .{ .diag_v1 = try readBody(reader) },
        .load_v1 => .{ .load_v1 = try readBody(reader) },
        .ban => blk: {
            const ip = try readIp(reader);
            const jail = try readJailId(reader);
            const dur = try readOptionalDuration(reader);
            break :blk .{ .ban = .{ .ip = ip, .jail = jail, .duration = dur } };
        },
        .unban => blk: {
            const ip = try readIp(reader);
            const jail = try readOptionalJailId(reader);
            break :blk .{ .unban = .{ .ip = ip, .jail = jail } };
        },
        .list => blk: {
            const jail = try readOptionalJailId(reader);
            break :blk .{ .list = .{ .jail = jail } };
        },
    };
}

pub fn serializeResponse(resp: Response, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    const body_size = responseBodySize(resp);
    try writer.writeInt(u32, body_size, .little);
    try writeResponseBody(resp, writer);
}

pub fn deserializeResponse(reader: *std.Io.Reader, allocator: std.mem.Allocator) DeserializeError!Response {
    const size = readU32(reader) catch |e| return mapReadErr(e);
    if (size > max_payload_size) return error.PayloadTooLarge;

    const tag_byte = readByte(reader) catch |e| return mapReadErr(e);
    const tag = std.enums.fromInt(ResponseTag, tag_byte) orelse return error.InvalidResponseTag;
    switch (tag) {
        .ok => {
            const plen = readU32(reader) catch |e| return mapReadErr(e);
            if (plen > max_payload_size) return error.PayloadTooLarge;
            const buf = try allocator.alloc(u8, plen);
            errdefer allocator.free(buf);
            readNoEof(reader, buf) catch |e| return mapReadErr(e);
            return .{ .ok = .{ .payload = buf } };
        },
        .err => {
            const code = readU16(reader) catch |e| return mapReadErr(e);
            const mlen = readU32(reader) catch |e| return mapReadErr(e);
            if (mlen > max_payload_size) return error.PayloadTooLarge;
            const buf = try allocator.alloc(u8, mlen);
            errdefer allocator.free(buf);
            readNoEof(reader, buf) catch |e| return mapReadErr(e);
            return .{ .err = .{ .code = code, .message = buf } };
        },
    }
}

fn responseBodySize(resp: Response) u32 {
    const body: u32 = switch (resp) {
        .ok => |o| 4 + @as(u32, @intCast(o.payload.len)),
        .err => |e| 2 + 4 + @as(u32, @intCast(e.message.len)),
    };
    return 1 + body;
}

fn writeResponseBody(resp: Response, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeByte(@backingInt(std.meta.activeTag(resp)));
    switch (resp) {
        .ok => |o| {
            try writer.writeInt(u32, @intCast(o.payload.len), .little);
            try writer.writeAll(o.payload);
        },
        .err => |e| {
            try writer.writeInt(u16, e.code, .little);
            try writer.writeInt(u32, @intCast(e.message.len), .little);
            try writer.writeAll(e.message);
        },
    }
}

fn ipSize(ip: IpAddress) u32 {
    return switch (ip) {
        .ipv4 => 1 + 4,
        .ipv6 => 1 + 16,
    };
}

fn jailIdSize(j: JailId) u32 {
    return 1 + @as(u32, j.len);
}

fn optJailIdSize(j: ?JailId) u32 {
    return if (j) |jj| 1 + jailIdSize(jj) else 1;
}

fn optDurationSize(d: ?Duration) u32 {
    return if (d != null) 1 + 8 else 1;
}

// Why: Addresses travel big-endian (network byte order) while every length and integer field is little-endian.
fn writeIp(ip: IpAddress, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    switch (ip) {
        .ipv4 => |v| {
            try writer.writeByte(4);
            try writer.writeInt(u32, v, .big);
        },
        .ipv6 => |v| {
            try writer.writeByte(6);
            try writer.writeInt(u128, v, .big);
        },
    }
}

fn readIp(reader: *std.Io.Reader) DeserializeError!IpAddress {
    const tag = readByte(reader) catch |e| return mapReadErr(e);
    return switch (tag) {
        4 => .{ .ipv4 = readU32Big(reader) catch |e| return mapReadErr(e) },
        6 => .{ .ipv6 = readU128Big(reader) catch |e| return mapReadErr(e) },
        else => error.InvalidIpTag,
    };
}

fn writeJailId(jail: JailId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeByte(jail.len);
    try writer.writeAll(jail.slice());
}

fn readJailId(reader: *std.Io.Reader) DeserializeError!JailId {
    const len = readByte(reader) catch |e| return mapReadErr(e);
    if (len == 0) return error.JailIdEmpty;
    if (len > JailId.max_len) return error.JailIdTooLong;
    var jail: JailId = .{};
    readNoEof(reader, jail.bytes[0..len]) catch |e| return mapReadErr(e);
    jail.len = len;
    return jail;
}

fn writeOptionalJailId(opt: ?JailId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    if (opt) |jail| {
        try writer.writeByte(1);
        try writeJailId(jail, writer);
    } else {
        try writer.writeByte(0);
    }
}

fn readOptionalJailId(reader: *std.Io.Reader) DeserializeError!?JailId {
    const marker = readByte(reader) catch |e| return mapReadErr(e);
    return switch (marker) {
        0 => null,
        1 => try readJailId(reader),
        else => error.InvalidOptionalMarker,
    };
}

fn writeOptionalDuration(opt: ?Duration, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    if (opt) |d| {
        try writer.writeByte(1);
        try writer.writeInt(u64, d, .little);
    } else {
        try writer.writeByte(0);
    }
}

fn readOptionalDuration(reader: *std.Io.Reader) DeserializeError!?Duration {
    const marker = readByte(reader) catch |e| return mapReadErr(e);
    return switch (marker) {
        0 => null,
        1 => readU64(reader) catch |e| return mapReadErr(e),
        else => error.InvalidOptionalMarker,
    };
}

fn readBody(reader: *std.Io.Reader) DeserializeError!Command.Body {
    const len = readU32(reader) catch |e| return mapReadErr(e);
    if (len > max_request_body) return error.RequestBodyTooLarge;
    var body = Command.Body{ .len = len };
    readNoEof(reader, body.bytes[0..len]) catch |e| return mapReadErr(e);
    return body;
}
fn readRequest(reader: *std.Io.Reader) DeserializeError!Command.Request {
    var request: Command.Request = .{ .request_id = undefined, .body = .{} };
    readNoEof(reader, &request.request_id) catch |e| return mapReadErr(e);
    if (std.mem.allEqual(u8, &request.request_id, 0)) return error.InvalidRequestId;
    request.body = try readBody(reader);
    return request;
}
fn readByte(reader: *std.Io.Reader) !u8 {
    return try reader.takeByte();
}

fn readU16(reader: *std.Io.Reader) !u16 {
    return try reader.takeInt(u16, .little);
}

fn readU32(reader: *std.Io.Reader) !u32 {
    return try reader.takeInt(u32, .little);
}

fn readU64(reader: *std.Io.Reader) !u64 {
    return try reader.takeInt(u64, .little);
}

fn readU32Big(reader: *std.Io.Reader) !u32 {
    return try reader.takeInt(u32, .big);
}

fn readU128Big(reader: *std.Io.Reader) !u128 {
    return try reader.takeInt(u128, .big);
}

fn readNoEof(reader: *std.Io.Reader, buf: []u8) !void {
    try reader.readSliceAll(buf);
}

fn mapReadErr(err: anyerror) DeserializeError {
    return switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.OutOfMemory => error.OutOfMemory,
        error.WouldBlock => error.WouldBlock,
        error.JailIdEmpty => error.JailIdEmpty,
        error.JailIdTooLong => error.JailIdTooLong,
        error.InvalidOptionalMarker => error.InvalidOptionalMarker,
        error.InvalidIpTag => error.InvalidIpTag,
        else => error.ReadFailed,
    };
}
