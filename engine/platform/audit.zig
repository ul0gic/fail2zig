// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Formats an administrative command's audit record as a key=value text line or as structured log fields.
// Holds: A value holding a space, quote, backslash or control byte is quoted and escaped, so it cannot forge another pair or line.

const std = @import("std");
const logger = @import("logger.zig");
const base_field_count = 6;

pub const AuditEvent = struct {
    command: []const u8,
    target: []const u8,
    jail: ?[]const u8,
    peer_uid: u32,
    outcome: []const u8,
    request: ?[]const u8 = null,

    pub fn format(self: AuditEvent, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.writeAll("audit: command=");
        try writeValue(writer, self.command);
        try writer.writeAll(" target=");
        try writeValue(writer, self.target);
        try writer.writeAll(" jail=");
        try writeValue(writer, self.jail orelse "-");
        try writer.print(" uid={d} outcome=", .{self.peer_uid});
        try writeValue(writer, self.outcome);
        if (self.request) |request| {
            try writer.writeAll(" request=");
            try writeValue(writer, request);
        }
    }

    pub fn logFields(self: AuditEvent) [base_field_count]logger.Field {
        return .{
            logger.Field.str("command", self.command),
            logger.Field.str("target", self.target),
            logger.Field.str("jail", self.jail orelse "-"),
            logger.Field.uint("uid", self.peer_uid),
            logger.Field.str("outcome", self.outcome),
            logger.Field.str("request", self.request orelse "-"),
        };
    }
};

pub fn write(event: AuditEvent) void {
    std.log.scoped(.audit).info("{f}", .{event});
}

pub fn writeWithFields(event: AuditEvent, fields: anytype) void {
    const ExtraFields = @TypeOf(fields);
    const field_count = base_field_count + @typeInfo(ExtraFields).array.len;
    const Record = struct {
        event: AuditEvent,
        fields: ExtraFields,

        pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void {
            try self.event.format(writer);
            for (self.fields) |field| {
                try writer.print(" {s}=", .{field.key});
                switch (field.value) {
                    .string => |value| try writeValue(writer, value),
                    inline else => |value| try writer.print("{any}", .{value}),
                }
            }
        }

        pub fn logFields(self: @This()) [field_count]logger.Field {
            return self.event.logFields() ++ self.fields;
        }
    };
    std.log.scoped(.audit).info("{f}", .{Record{ .event = event, .fields = fields }});
}

fn needsQuote(value: []const u8) bool {
    if (value.len == 0) return true;
    for (value) |c| {
        if (c <= ' ' or c == '"' or c == '\\' or c == 0x7f) return true;
    }
    return false;
}

fn writeValue(writer: *std.Io.Writer, value: []const u8) std.Io.Writer.Error!void {
    if (!needsQuote(value)) return writer.writeAll(value);
    try writer.writeByte('"');
    for (value) |c| switch (c) {
        '"' => try writer.writeAll("\\\""),
        '\\' => try writer.writeAll("\\\\"),
        ' ' => try writer.writeByte(' '),
        0x00...0x1f, 0x7f => try writer.print("\\x{x:0>2}", .{c}),
        else => try writer.writeByte(c),
    };
    try writer.writeByte('"');
}
