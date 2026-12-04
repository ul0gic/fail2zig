// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Lists the built-in patterns for nginx basic-auth failures, request and connection limiting, and bot path probes.
// Holds: An error-log event takes one complete client field following its module message.

const std = @import("std");
const types = @import("types.zig");
const parser = @import("../detect/parser.zig");
const access = @import("access.zig");

pub const PatternDef = types.PatternDef;

pub const http_auth_patterns = [_]PatternDef{
    .{ .name = "no-user-password", .match = errorMatcher(.no_credentials) },
    .{ .name = "user-not-found", .match = errorMatcher(.unknown_user) },
    .{ .name = "password-mismatch", .match = errorMatcher(.password_mismatch) },
};

pub const limit_req_patterns = [_]PatternDef{
    .{ .name = "limit-req-zone", .match = errorMatcher(.requests) },
    .{ .name = "limit-conn-zone", .match = errorMatcher(.connections) },
};

pub const botsearch_patterns = [_]PatternDef{
    .{
        .name = "wp-login",
        .match = access.pathMatcher("/wp-login", true),
    },
    .{
        .name = "xmlrpc",
        .match = access.pathMatcher("/xmlrpc", true),
    },
    .{
        .name = "phpmyadmin",
        .match = access.pathMatcher("/phpmyadmin", true),
    },
    .{
        .name = "env-file",
        .match = access.pathMatcher("/.env", true),
    },
    .{
        .name = "git-folder",
        .match = access.pathMatcher("/.git", true),
    },
};

const Event = enum { no_credentials, unknown_user, password_mismatch, requests, connections };
const Level = enum { emerg, alert, crit, @"error", warn, notice, info, debug };
const Envelope = struct { message: []const u8, missing_bytes: usize };

fn textBody(line: []const u8) ?[]const u8 {
    var record = line;
    if (std.mem.startsWith(u8, record, "<")) {
        const end = std.mem.indexOfScalar(u8, record[0..@min(5, record.len)], '>') orelse return null;
        const digits = record[1..end];
        if (!parser.decimal(digits)) return null;
        const priority = std.fmt.parseInt(u8, digits, 10) catch return null;
        if (priority > 191) return null;
        record = record[end + 1 ..];
        if (record.len < 16 or record[15] != ' ') return null;
        const stamp = parser.extractTimestamp(record[0..15]) orelse return null;
        if (stamp.len != 15) return null;
    }
    const body = parser.serviceBody(record);
    if (body.ptr == record.ptr) return body;
    // Why: The nginx syslog nohostname option leaves only its tag between the outer timestamp and native message.
    const space = std.mem.indexOfScalar(u8, body, ' ') orelse return body;
    if (space < 2 or body[space - 1] != ':') return body;
    for (body[0 .. space - 1]) |c| if (!std.ascii.isAlphanumeric(c) and c != '_' and c != '-') return body;
    return body[space + 1 ..];
}

fn envelope(line: []const u8) ?Envelope {
    var text = line;
    var missing_bytes: usize = 0;
    if (text.len >= 20 and text[4] == '/' and text[7] == '/' and text[10] == ' ' and text[19] == ' ') {
        var date = text[0..19].*;
        date[4] = '-';
        date[7] = '-';
        if (parser.extractTimestamp(&date) == null) return null;
        text = text[20..];
    } else {
        missing_bytes += "YYYY/MM/DD HH:MM:SS ".len;
    }
    if (!std.mem.startsWith(u8, text, "[")) return null;
    const close = std.mem.indexOf(u8, text, "] ") orelse return null;
    if (std.meta.stringToEnum(Level, text[1..close]) == null) return null;
    text = text[close + 2 ..];
    if (text.len == 0) return null;
    if (!std.ascii.isDigit(text[0])) {
        // Why: An abbreviated record can omit the PID, hexadecimal thread ID and connection number.
        missing_bytes += "18446744073709551615#ffffffffffffffff: *18446744073709551615 ".len;
        return .{ .message = text, .missing_bytes = missing_bytes };
    }
    const hash = std.mem.indexOfScalar(u8, text, '#') orelse return null;
    if (!parser.decimal(text[0..hash])) return null;
    const thread = text[hash + 1 ..];
    const star = std.mem.indexOf(u8, thread, ": *") orelse return null;
    if (star == 0) return null;
    for (thread[0..star]) |c| if (!std.ascii.isHex(c)) return null;
    const conn = thread[star + 3 ..];
    const space = std.mem.indexOfScalar(u8, conn, ' ') orelse return null;
    if (!parser.decimal(conn[0..space])) return null;
    return .{ .message = conn[space + 1 ..], .missing_bytes = missing_bytes };
}

fn quotedZone(text: []const u8) bool {
    return text.len >= 2 and text[0] == '"' and text[text.len - 1] == '"';
}

fn authFilename(user: []const u8) ?[]const u8 {
    inline for (.{ "\" was not found in \"", "\": was not found in \"" }) |sep| {
        if (std.mem.indexOf(u8, user, sep)) |at| {
            if (std.mem.indexOfScalar(u8, user[0..at], ':') == null) return user[at + sep.len ..];
        }
    }
    return null;
}

fn eventText(comptime event: Event, msg: []const u8) bool {
    switch (event) {
        .no_credentials => return std.mem.eql(u8, msg, "no user/password was provided for basic authentication"),
        .unknown_user, .password_mismatch => {
            if (!std.mem.startsWith(u8, msg, "user \"")) return false;
            const user = msg["user \"".len..];
            if (event == .password_mismatch) {
                const end = "\": password mismatch";
                return std.mem.endsWith(u8, user, end) and std.mem.indexOfScalar(u8, user[0 .. user.len - end.len], ':') == null;
            }
            const file = authFilename(user) orelse return false;
            return std.mem.endsWith(u8, file, "\"");
        },
        .connections => {
            const prefix = "limiting connections by zone ";
            return std.mem.startsWith(u8, msg, prefix) and quotedZone(msg[prefix.len..]);
        },
        .requests => {
            const prefix = "limiting requests, excess: ";
            if (!std.mem.startsWith(u8, msg, prefix)) return false;
            const rest = msg[prefix.len..];
            const separator = " by zone ";
            const at = std.mem.indexOf(u8, rest, separator) orelse return false;
            const number = rest[0..at];
            const dot = std.mem.indexOfScalar(u8, number, '.') orelse number.len;
            return parser.decimal(number[0..dot]) and (dot == number.len or parser.decimal(number[dot + 1 ..])) and
                quotedZone(rest[at + separator.len ..]);
        },
    }
}

const client_marker = ", client: ";

fn validAction(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| if (!std.ascii.isAlphanumeric(c) and c != ' ' and c != '-' and c != '/') return false;
    return true;
}

fn peerTail(text: []const u8) bool {
    return text.len == 0 or std.mem.startsWith(u8, text, ", server: ") or
        std.mem.startsWith(u8, text, ", request: \"") or std.mem.startsWith(u8, text, ", host: \"");
}

fn moduleMessage(comptime event: Event, msg: []const u8) bool {
    if (eventText(event, msg)) return true;
    const action = std.mem.lastIndexOf(u8, msg, " while ") orelse return false;
    return validAction(msg[action + " while ".len ..]) and eventText(event, msg[0..action]);
}

const FilenameField = struct { field: []const u8, known_ending: bool };

fn nextFilenameField(text: []const u8) ?FilenameField {
    var rest = text;
    while (std.mem.indexOf(u8, rest, client_marker)) |at| {
        const before = rest[0..at];
        rest = rest[at + client_marker.len ..];
        if (std.mem.endsWith(u8, before, "\"")) return .{ .field = rest, .known_ending = true };
        const action = "\" while ";
        if (std.mem.lastIndexOf(u8, before, action)) |start| {
            return .{ .field = rest, .known_ending = validAction(before[start + action.len ..]) };
        }
    }
    return null;
}

fn errorMatcher(comptime event: Event) parser.MatchFn {
    return &struct {
        fn match(line: []const u8) ?parser.ParseResult {
            const body = textBody(line) orelse return null;
            const entry = envelope(body) orelse return null;
            const at = std.mem.indexOf(u8, entry.message, client_marker) orelse return null;
            const msg = entry.message[0..at];
            const file = if ((event == .unknown_user or event == .password_mismatch) and std.mem.startsWith(u8, msg, "user \""))
                authFilename(msg["user \"".len..])
            else
                null;
            var field = entry.message[at + client_marker.len ..];
            if (!moduleMessage(event, msg)) {
                if (event != .unknown_user or moduleMessage(.password_mismatch, msg)) return null;
                const path = file orelse return null;
                // Why: nginx logs this only after opening the named file, so a marker inside the name is the operator's, not a client's.
                const first = nextFilenameField(entry.message[msg.len - path.len ..]) orelse return null;
                if (!first.known_ending) return null;
                field = first.field;
            }
            const peer = parser.bindPeer(field, "", ",") orelse return null;
            // Why: The nginx Development Guide bounds error messages to 2048 bytes including the native line ending.
            const possibly_truncated = body.len +| entry.missing_bytes >= 2048 - 2;
            if (possibly_truncated and (file != null or peer.after.len == 0)) return null;
            // Why: Request, host and referrer text after the client field is client-controlled, so it is never searched for another peer.
            if (!peerTail(peer.after)) return null;
            return .{ .ip = peer.ip };
        }
    }.match;
}
