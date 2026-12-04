// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Lists the built-in patterns for Apache authentication failures, bad bots and oversized or invalid requests.
// Holds: Error-log events use the client field in the Apache header, before the message or any request data.

const std = @import("std");
const types = @import("types.zig");
const parser = @import("../detect/parser.zig");
const access = @import("access.zig");

pub const PatternDef = types.PatternDef;

pub const auth_patterns = [_]PatternDef{
    .{ .name = "auth-failure", .match = errorMatcher(.auth_failure) },
    .{ .name = "user-not-found", .match = errorMatcher(.user_not_found) },
    .{ .name = "password-mismatch", .match = errorMatcher(.password_mismatch) },
};

pub const badbots_patterns = [_]PatternDef{
    .{
        .name = "ahrefs",
        .match = access.agentMatcher("AhrefsBot"),
    },
    .{
        .name = "semrush",
        .match = access.agentMatcher("SemrushBot"),
    },
    .{
        .name = "mj12",
        .match = access.agentMatcher("MJ12bot"),
    },
    .{
        .name = "dot",
        .match = access.agentMatcher("DotBot"),
    },
    .{
        .name = "wp-login-404",
        .match = access.pathMatcher("/wp-login", false),
    },
    .{
        .name = "xmlrpc-404",
        .match = access.pathMatcher("/xmlrpc", false),
    },
};

pub const overflows_patterns = [_]PatternDef{
    .{ .name = "invalid-uri", .match = errorMatcher(.invalid_uri) },
    .{ .name = "request-line-too-long", .match = errorMatcher(.long_uri) },
    .{ .name = "request-header-too-long", .match = errorMatcher(.headers) },
};

const Event = enum { auth_failure, user_not_found, password_mismatch, invalid_uri, long_uri, headers };
const Level = enum { emerg, alert, crit, @"error", warn, notice, info, debug, trace1, trace2, trace3, trace4, trace5, trace6, trace7, trace8 };

fn takeHeaderField(text: *[]const u8) ?[]const u8 {
    if (!std.mem.startsWith(u8, text.*, "[")) return null;
    const end = std.mem.indexOf(u8, text.*, "] ") orelse return null;
    const value = text.*[1..end];
    text.* = text.*[end + 2 ..];
    return value;
}

fn ctime(text: []const u8) bool {
    if (text.len < 24 or text[3] != ' ' or text[text.len - 5] != ' ' or !parser.decimal(text[text.len - 4 ..])) return false;
    const weekday = enum { Mon, Tue, Wed, Thu, Fri, Sat, Sun };
    if (std.meta.stringToEnum(weekday, text[0..3]) == null) return false;
    const stamp = parser.extractTimestamp(text[4..19]) orelse return false;
    if (stamp.len != 15) return false;
    const fraction = text[19 .. text.len - 5];
    return fraction.len == 0 or (fraction[0] == '.' and parser.decimal(fraction[1..]));
}

fn processField(text: []const u8) bool {
    if (!std.mem.startsWith(u8, text, "pid ")) return false;
    const split = std.mem.indexOf(u8, text, ":tid ") orelse return parser.decimal(text[4..]);
    return parser.decimal(text[4..split]) and parser.decimal(text[split + 5 ..]);
}

fn matchEvent(comptime event: Event, msg: []const u8) bool {
    switch (event) {
        .auth_failure, .password_mismatch, .user_not_found => {
            const id = switch (event) {
                .auth_failure => "AH01617: ",
                .user_not_found => "AH01618: ",
                .password_mismatch => if (std.mem.startsWith(u8, msg, "AH01794: ")) "AH01794: " else "AH01792: ",
                else => unreachable,
            };
            const user = if (std.mem.startsWith(u8, msg, id)) msg[id.len..] else msg;
            if (!std.mem.startsWith(u8, user, "user ")) return false;
            return switch (event) {
                .auth_failure => if (std.mem.indexOfScalar(u8, user, ':')) |colon|
                    std.mem.startsWith(u8, user[colon..], ": authentication failure")
                else
                    false,
                .password_mismatch => std.mem.indexOf(u8, user[5..], ": password mismatch") != null,
                .user_not_found => std.mem.indexOf(u8, user[5..], " not found:") != null or std.mem.endsWith(u8, user, " not found"),
                else => unreachable,
            };
        },
        .invalid_uri => return std.mem.startsWith(u8, msg, "Invalid URI in request ") or
            std.mem.startsWith(u8, msg, "AH00126: Invalid URI in request ") or
            std.mem.startsWith(u8, msg, "AH00566: request failed: invalid characters in URI"),
        .long_uri => return std.mem.startsWith(u8, msg, "request failed: URI too long") or
            std.mem.startsWith(u8, msg, "AH00565: request failed: URI too long"),
        .headers => {
            inline for (.{
                "request failed: error reading the headers",
                "AH00560: Request header exceeds LimitRequestFieldSize after merging:",
                "AH00561: Request header exceeds LimitRequestFieldSize:",
                "AH00562: Request header exceeds LimitRequestFieldSize after folding:",
                "AH00563: Number of request headers exceeds LimitRequestFields",
                "AH00564: Request header field is missing ':' separator:",
                "AH00567: request failed: error reading the headers",
            }) |prefix| if (std.mem.startsWith(u8, msg, prefix)) return true;
            return false;
        },
    }
}

fn errorMatcher(comptime event: Event) parser.MatchFn {
    return &struct {
        fn match(line: []const u8) ?parser.ParseResult {
            var text = parser.serviceBody(line);
            var mode: parser.ApacheAddress = .either;
            if (!std.mem.startsWith(u8, text, "[client ")) {
                var level = takeHeaderField(&text) orelse return null;
                if (ctime(level)) {
                    if (level.len == 24) mode = .without_port;
                    level = takeHeaderField(&text) orelse return null;
                }
                if (std.mem.indexOfScalar(u8, level, ':')) |colon| {
                    if (colon == 0) return null;
                    for (level[0..colon]) |c| if (!std.ascii.isAlphanumeric(c) and c != '_') return null;
                    level = level[colon + 1 ..];
                    mode = .with_port;
                }
                if (std.meta.stringToEnum(Level, level) == null) return null;
                if (std.mem.startsWith(u8, text, "[pid ")) {
                    if (!processField(takeHeaderField(&text) orelse return null)) return null;
                    mode = .with_port;
                }
            }
            if (!std.mem.startsWith(u8, text, "[client ")) return null;
            const close = std.mem.indexOf(u8, text, "] ") orelse return null;
            const msg = text[close + 2 ..];
            if (!matchEvent(event, msg)) return null;
            // Why: Apache ErrorLogFormat %a includes the port in 2.4, whose message IDs also identify abbreviated records.
            if (std.mem.startsWith(u8, msg, "AH")) mode = .with_port;
            const peer = parser.bindApachePeer(text[0 .. close + 1], mode) orelse return null;
            if (peer.after.len != 1) return null;
            return .{ .ip = peer.ip };
        }
    }.match;
}
