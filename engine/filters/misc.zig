// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Matches BIND query refusals and FTP and database login failures.
// Holds: Each matcher binds an address only inside the corresponding service's connection or login fields.

const std = @import("std");
const types = @import("types.zig");
const parser = @import("../detect/parser.zig");

pub const PatternDef = types.PatternDef;

fn take(text: *[]const u8, literal: []const u8) bool {
    if (!std.mem.startsWith(u8, text.*, literal)) return false;
    text.* = text.*[literal.len..];
    return true;
}

fn through(text: *[]const u8, separator: []const u8) ?[]const u8 {
    const split = std.mem.indexOf(u8, text.*, separator) orelse return null;
    const field = text.*[0..split];
    text.* = text.*[split + separator.len ..];
    return field;
}

fn hostToken(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |c| {
        if (!std.ascii.isAlphanumeric(c) and std.mem.indexOfScalar(u8, ".:_-%", c) == null) return false;
    }
    return true;
}

fn namedBody(line: []const u8) []const u8 {
    var body = parser.serviceBody(line);
    if (body.len > 20 and body[2] == '-' and body[6] == '-' and body[11] == ' ' and
        parser.decimal(body[0..2]) and parser.decimal(body[7..11]))
    {
        const Month = enum { Jan, Feb, Mar, Apr, May, Jun, Jul, Aug, Sep, Oct, Nov, Dec };
        if (std.meta.stringToEnum(Month, body[3..6]) == null) return body;
        var rest = body[12..];
        const clock = through(&rest, " ") orelse return body;
        if (clock.len < 8 or clock[2] != ':' or clock[5] != ':' or
            !parser.decimal(clock[0..2]) or !parser.decimal(clock[3..5]) or !parser.decimal(clock[6..8])) return body;
        if (clock.len > 8 and (clock[8] != '.' or !parser.decimal(clock[9..]))) return body;
        body = rest;
    }
    _ = take(&body, "security: ") or take(&body, "query-errors: ");
    _ = take(&body, "info: ") or take(&body, "notice: ") or take(&body, "warning: ") or take(&body, "error: ");
    return body;
}

fn dnsToken(text: []const u8) bool {
    var pos: usize = 0;
    while (pos < text.len) : (pos += 1) {
        if (text[pos] == '\\') {
            pos += 1;
            if (pos == text.len) return false;
        } else if (text[pos] <= ' ') return false;
    }
    return text.len != 0;
}

fn namedRefusal(body: []const u8) bool {
    if (std.mem.eql(u8, body, "REFUSED")) return true;
    var rest = body;
    if (!take(&rest, "query failed (REFUSED) for ")) return false;
    const question = through(&rest, " at ") orelse return dnsToken(rest);
    const colon = std.mem.lastIndexOfScalar(u8, rest, ':') orelse return false;
    return dnsToken(question) and dnsToken(rest[0..colon]) and parser.decimal(rest[colon + 1 ..]);
}

fn namedPattern(comptime refused: bool) parser.MatchFn {
    return &struct {
        fn match(line: []const u8) ?parser.ParseResult {
            var body = namedBody(line);
            if (!take(&body, "client ")) return null;
            if (take(&body, "@0x")) {
                const object = through(&body, " ") orelse return null;
                if (object.len == 0) return null;
                for (object) |c| if (!std.ascii.isHex(c)) return null;
            }
            const peer = parser.bindPeer(body, "", "#") orelse return null;
            body = peer.after;
            if (!take(&body, "#")) return null;
            const end = std.mem.indexOfAny(u8, body, ": ") orelse return null;
            if (!parser.decimal(body[0..end])) return null;
            _ = std.fmt.parseInt(u16, body[0..end], 10) catch return null;
            body = body[end..];
            if (take(&body, " (")) {
                const owner = through(&body, "): ") orelse return null;
                if (!dnsToken(owner) or std.mem.indexOf(u8, body, "): ") != null) return null;
            } else if (!take(&body, ": ")) return null;
            if (take(&body, "view ")) {
                if (!dnsToken(through(&body, ": ") orelse return null)) return null;
            }
            if (refused) {
                if (!namedRefusal(body)) return null;
            } else {
                if (!take(&body, "query ")) return null;
                _ = take(&body, "(cache) ");
                if (take(&body, "'")) {
                    const quote = std.mem.lastIndexOfScalar(u8, body, '\'') orelse return null;
                    if (!dnsToken(body[0..quote])) return null;
                    body = body[quote + 1 ..];
                    if (!take(&body, " ")) return null;
                }
                if (!take(&body, "denied")) return null;
                if (body.len != 0 and !(take(&body, " (") and std.mem.endsWith(u8, body, " did not match)"))) return null;
            }
            return .{ .ip = peer.ip };
        }
    }.match;
}

pub const named_refused_patterns = [_]PatternDef{
    .{
        .name = "query-denied",
        .match = namedPattern(false),
    },
    .{
        .name = "query-refused",
        .match = namedPattern(true),
    },
};

pub const vsftpd_patterns = [_]PatternDef{
    .{
        .name = "fail-login",
        .match = vsftpdLogin,
    },
};

fn vsftpdLogin(line: []const u8) ?parser.ParseResult {
    var body = parser.serviceBody(line);
    const Weekday = enum { Sun, Mon, Tue, Wed, Thu, Fri, Sat };
    if (body.len >= 25 and body[3] == ' ' and std.meta.stringToEnum(Weekday, body[0..3]) != null) {
        const time = parser.extractTimestamp(body[4..19]) orelse return null;
        if (time.len != 15 or body[19] != ' ' or !parser.decimal(body[20..24]) or body[24] != ' ') return null;
        body = body[25..];
    }
    if (take(&body, "[pid ")) {
        const pid = through(&body, "] ") orelse return null;
        if (!parser.decimal(pid)) return null;
    }
    if (take(&body, "[")) _ = through(&body, "] ") orelse return null;
    if (!take(&body, "FAIL LOGIN: Client \"")) return null;
    const peer = parser.bindPeer(body, "", "\"") orelse return null;
    if (!std.mem.eql(u8, peer.after, "\"")) return null;
    return .{ .ip = peer.ip };
}

const ProftpdEvent = enum { no_user, login_failed, root };

// Why: ProFTPD writes `(Login failed)` for unlisted SSH keys and login service faults too, so only these reasons count.
const failed_logins = [_][]const u8{
    "Incorrect password",
    "No such user found",
    "Password expired",
    "Account disabled",
    "Max authentication service attempts reached",
    "maximum USER length exceeded",
    "Limit access denies login",
    "Limit configuration denies login",
    "User in ",
    "User not authorized for login",
    "Not a UserAlias",
};

fn proftpdPattern(comptime event: ProftpdEvent) parser.MatchFn {
    return &struct {
        fn match(line: []const u8) ?parser.ParseResult {
            var body = parser.serviceBody(line);
            if (body.len > 20 and body[19] == ',' and parser.extractTimestamp(body[0..19]) != null) {
                body = body[20..];
                if (!parser.decimal(through(&body, " ") orelse return null)) return null;
            }
            var server = through(&body, " ") orelse return null;
            if (take(&body, "proftpd[")) {
                if (!hostToken(server) or !parser.decimal(through(&body, "] ") orelse return null)) return null;
                server = through(&body, " ") orelse return null;
            }
            if (!hostToken(server) or !take(&body, "(")) return null;
            const connection = through(&body, "])") orelse return null;
            const peer = parser.bindPeer(connection, "[", "") orelse return null;
            if (!hostToken(peer.before) or !(take(&body, ": ") or take(&body, " - "))) return null;
            if (parser.bindPeer(peer.before, "", "")) |display| {
                if (!display.ip.eql(peer.ip)) return null;
            }
            switch (event) {
                .no_user => {
                    if (take(&body, "no such user '")) {
                        if (!std.mem.endsWith(u8, body, "'")) return null;
                    } else {
                        if (!take(&body, "USER ")) return null;
                        _ = through(&body, ": no such user found from ") orelse return null;
                        const remote = through(&body, "] to ") orelse return null;
                        const repeated = parser.bindPeer(remote, " [", "") orelse return null;
                        if (!hostToken(repeated.before) or !peer.ip.eql(repeated.ip) or !hostToken(body)) return null;
                    }
                },
                .login_failed => {
                    if (!take(&body, "USER ")) return null;
                    const colon = std.mem.lastIndexOf(u8, body, ": ") orelse return null;
                    if (!std.mem.endsWith(u8, body[0..colon], " (Login failed)")) return null;
                    for (failed_logins) |reason| {
                        if (std.mem.startsWith(u8, body[colon + 2 ..], reason)) break;
                    } else return null;
                },
                .root => if (!std.mem.eql(u8, body, "SECURITY VIOLATION: Root login attempted") and
                    !std.mem.eql(u8, body, "SECURITY VIOLATION: Root login attempted.")) return null,
            }
            return .{ .ip = peer.ip };
        }
    }.match;
}

pub const proftpd_patterns = [_]PatternDef{
    .{
        .name = "no-such-user",
        .match = proftpdPattern(.no_user),
    },
    .{
        .name = "login-failed",
        .match = proftpdPattern(.login_failed),
    },
    .{
        .name = "security-violation",
        .match = proftpdPattern(.root),
    },
};

const MysqlDenial = enum { legacy, account, password, locked, blocked };

fn mysqlBlocked(text: []const u8) bool {
    var rest = text;
    if (!take(&rest, ". Account is blocked for ")) return false;
    const days = through(&rest, " day(s) (") orelse return false;
    const remaining = through(&rest, " day(s) remaining) due to ") orelse return false;
    const attempts = through(&rest, " consecutive failed logins. Use FLUSH PRIVILEGES or ALTER USER to reset.") orelse return false;
    return rest.len == 0 and parser.decimal(attempts) and (parser.decimal(days) or std.mem.eql(u8, days, "unlimited")) and
        (parser.decimal(remaining) or std.mem.eql(u8, remaining, "unlimited"));
}

fn mysqlBody(line: []const u8) []const u8 {
    if (line.len > 19 and line[11] == ' ' and line[19] == ' ') {
        // Why: MariaDB pads a single-digit hour with a space, and extractTimestamp accepts only two digits.
        var stamp = line[0..19].*;
        stamp[11] = '0';
        if (parser.extractTimestamp(&stamp) != null) return line[20..];
    }
    return parser.serviceBody(line);
}

fn mysqlDenied(comptime coded: bool) parser.MatchFn {
    return &struct {
        fn match(line: []const u8) ?parser.ParseResult {
            var body = mysqlBody(line);
            if (body.len != 0 and std.ascii.isDigit(body[0])) {
                const thread = through(&body, " ") orelse return null;
                if (!parser.decimal(thread)) return null;
            }
            _ = take(&body, "[Warning] ") or take(&body, "[Note] ") or take(&body, "[ERROR] ");
            const denial: MysqlDenial = if (!coded) .legacy else if (take(&body, "[MY-010925] [Server] "))
                .account
            else if (take(&body, "[MY-010926] [Server] "))
                .password
            else if (take(&body, "[MY-010927] [Server] "))
                .locked
            else if (take(&body, "[MY-013525] [Server] "))
                .blocked
            else
                return null;
            if (!take(&body, "Access denied for user '")) return null;
            const peer = parser.bindPeer(body, "'@'", "'") orelse return null;
            body = peer.after;
            if (!take(&body, "'")) return null;
            const password = std.mem.eql(u8, body, " (using password: YES)") or std.mem.eql(u8, body, " (using password: NO)");
            const matches = switch (denial) {
                .legacy => body.len == 0 or password,
                .account => body.len == 0,
                .password => password,
                .locked => std.mem.eql(u8, body, ". Account is locked."),
                .blocked => mysqlBlocked(body),
            };
            if (!matches) return null;
            return .{ .ip = peer.ip };
        }
    }.match;
}

pub const mysqld_auth_patterns = [_]PatternDef{
    .{
        .name = "access-denied",
        .match = mysqlDenied(true),
    },
    .{
        .name = "access-denied-at",
        .match = mysqlDenied(false),
    },
};
