// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Encodes and decodes the length-framed command and response messages exchanged over the daemon's Unix socket.
// Holds: Every length read from the wire is checked against its limit before the bytes it counts are read or allocated.

const std = @import("std");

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

// Why: Each value is the wire tag that ipc_auth.classifyTag authorizes by, so none is renumbered; retired 1, 2, 3 and 5 are never reused.
pub const CommandId = enum(u8) {
    status = 0,
    list_jails = 4,
    version = 6,
    query_v1 = 7,
    admin_v1 = 8,
    reload_v1 = 9,
    diag_v1 = 10,
    load_v1 = 11,
};

pub const Command = union(CommandId) {
    status: void,
    list_jails: void,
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
    PayloadTooLarge,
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
        .status, .list_jails, .version => 0,
        .query_v1, .diag_v1, .load_v1 => |q| 4 + q.len,
        .admin_v1, .reload_v1 => |r| request_id_bytes + 4 + r.body.len,
    };
    return 1 + body;
}

fn writeCommandBody(cmd: Command, writer: *std.Io.Writer) std.Io.Writer.Error!void {
    try writer.writeByte(@backingInt(std.meta.activeTag(cmd)));
    switch (cmd) {
        .status, .list_jails, .version => {},
        .query_v1, .diag_v1, .load_v1 => |q| {
            try writer.writeInt(u32, q.len, .little);
            try writer.writeAll(q.slice());
        },
        .admin_v1, .reload_v1 => |r| {
            try writer.writeAll(&r.request_id);
            try writer.writeInt(u32, r.body.len, .little);
            try writer.writeAll(r.body.slice());
        },
    }
}

fn readCommandBody(reader: *std.Io.Reader) DeserializeError!Command {
    const tag_byte = readByte(reader) catch |e| return mapReadErr(e);
    const id = std.enums.fromInt(CommandId, tag_byte) orelse return error.InvalidCommandId;
    return switch (id) {
        .status => .{ .status = {} },
        .list_jails => .{ .list_jails = {} },
        .version => .{ .version = {} },
        .query_v1 => .{ .query_v1 = try readBody(reader) },
        .admin_v1 => .{ .admin_v1 = try readRequest(reader) },
        .reload_v1 => .{ .reload_v1 = try readRequest(reader) },
        .diag_v1 => .{ .diag_v1 = try readBody(reader) },
        .load_v1 => .{ .load_v1 = try readBody(reader) },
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

fn readNoEof(reader: *std.Io.Reader, buf: []u8) !void {
    try reader.readSliceAll(buf);
}

fn mapReadErr(err: anyerror) DeserializeError {
    return switch (err) {
        error.EndOfStream => error.EndOfStream,
        error.OutOfMemory => error.OutOfMemory,
        error.WouldBlock => error.WouldBlock,
        else => error.ReadFailed,
    };
}
