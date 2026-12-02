// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders an error code and message as JSON, a plain line or a coloured table line, and the unknown-jail error.
// Holds: The message is a JSON-encoded string in JSON output and passes through writeEscaped or renderDiagnostic in plain and table output.

const std = @import("std");
const OutputFormat = @import("shared.zig").OutputFormat;
const Color = @import("shared.zig").Color;
const diagnostic_max_bytes = @import("shared.zig").diagnostic_max_bytes;
const renderDiagnostic = @import("shared.zig").renderDiagnostic;
const writeEscaped = @import("shared.zig").writeEscaped;

pub fn formatError(
    writer: *std.Io.Writer,
    code: u16,
    message: []const u8,
    fmt: OutputFormat,
    color: Color,
) !void {
    return writeError(writer, code, message, fmt, color, true);
}

fn writeError(
    writer: *std.Io.Writer,
    code: u16,
    message: []const u8,
    fmt: OutputFormat,
    color: Color,
    comptime escape: bool,
) !void {
    switch (fmt) {
        .json => {
            var diagnostic: [diagnostic_max_bytes]u8 = undefined;
            // Why: JSON text is UTF-8 (RFC 8259 section 8.1) and the encoder passes bytes above 0x7F through unchecked.
            const text = if (std.unicode.utf8ValidateSlice(message)) message else renderDiagnostic(&diagnostic, message);
            try writer.print("{{\"error\":{{\"code\":{d},\"message\":", .{code});
            try std.json.Stringify.encodeJsonString(text, .{}, writer);
            try writer.writeAll("}}\n");
        },
        .plain => {
            try writer.print("error\t{d}\t", .{code});
            if (escape) try writeEscaped(writer, message) else try writer.writeAll(message);
            try writer.writeAll("\n");
        },
        .table => {
            try color.on(writer, Color.red);
            try writer.writeAll("error: ");
            try color.off(writer);
            if (escape) try writeEscaped(writer, message) else try writer.writeAll(message);
            try writer.print(" (code {d})\n", .{code});
        },
    }
}

pub fn formatUnknownJail(
    writer: *std.Io.Writer,
    jail: []const u8,
    fmt: OutputFormat,
    color: Color,
) !void {
    var name_buffer: [diagnostic_max_bytes]u8 = undefined;
    var message_buffer: [diagnostic_max_bytes + 32]u8 = undefined;
    const message = try std.fmt.bufPrint(&message_buffer, "jail '{s}' is not configured", .{renderDiagnostic(&name_buffer, jail)});
    return writeError(writer, 404, message, fmt, color, false);
}
