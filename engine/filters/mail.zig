// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Matches Postfix, Dovecot and Courier mail server failures.
// Holds: Each match binds the peer within the producer's address field for that event.

const std = @import("std");
const types = @import("types.zig");
const parser = @import("../detect/parser.zig");

pub const PatternDef = types.PatternDef;

pub const postfix_patterns = [_]PatternDef{
    .{ .name = "rcpt-reject", .match = postfixMatcher("NOQUEUE: reject: RCPT from ", .reject) },
    .{ .name = "sasl-auth-failed", .match = postfixMatcher("warning: ", .sasl) },
    .{ .name = "lost-connection-auth", .match = postfixMatcher("lost connection after AUTH from ", .lost) },
};

pub const dovecot_patterns = [_]PatternDef{
    .{ .name = "imap-auth-failed", .match = dovecotLogin("imap-login: ") },
    .{ .name = "pop3-auth-failed", .match = dovecotLogin("pop3-login: ") },
    .{ .name = "pam-auth-failed", .match = dovecotPam },
};

pub const courier_patterns = [_]PatternDef{
    .{ .name = "login-failed", .match = courierLogin("LOGIN FAILED, ") },
    .{ .name = "auth-failed", .match = courierLogin("imaplogin: FAILED, ") },
    .{ .name = "smtp-auth-failed", .match = courierSmtp },
};

fn after(text: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, text, prefix)) text[prefix.len..] else null;
}

const Service = enum { postfix, postfix_reject, dovecot, courier };

fn body(line: []const u8, service: Service) []const u8 {
    const text = parser.serviceBody(line);
    const boundary = std.mem.indexOfScalar(u8, text, ' ') orelse return text;
    if (boundary == 0 or text[boundary - 1] != ':') return text;
    var tag = text[0 .. boundary - 1];
    if (std.mem.indexOfScalar(u8, tag, '[')) |open| {
        if (tag[tag.len - 1] != ']' or !parser.decimal(tag[open + 1 .. tag.len - 1])) return text;
        tag = tag[0..open];
    }
    const known = switch (service) {
        .postfix, .postfix_reject => std.mem.endsWith(u8, tag, "/smtpd") or std.mem.eql(u8, tag, "smtpd") or
            (service == .postfix_reject and (std.mem.endsWith(u8, tag, "/postscreen") or std.mem.eql(u8, tag, "postscreen"))),
        .dovecot => std.mem.eql(u8, tag, "dovecot"),
        .courier => for ([_][]const u8{ "imapd", "imapd-ssl", "pop3d", "pop3d-ssl", "courieresmtpd", "authdaemond" }) |name| {
            if (std.mem.eql(u8, name, tag)) break true;
        } else false,
    };
    return if (known) text[boundary + 1 ..] else text;
}

const PostfixEvent = enum { reject, sasl, lost };

fn queueId(id: []const u8) bool {
    if (std.mem.eql(u8, id, "NOQUEUE")) return true;
    // Why: Postfix postconf(5) specifies the short hexadecimal and long vowel-free alphabets under enable_long_queue_ids.
    if (id.len < 6) return false;
    for (id) |c| {
        if (!std.ascii.isDigit(c) and !(c >= 'A' and c <= 'F')) break;
    } else return true;
    if (id.len < 12 or std.mem.indexOfScalarPos(u8, id[0 .. id.len - 1], 10, 'z') == null) return false;
    for (id) |c| {
        if (!std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "AEIOUaeiou", c) != null) return false;
    }
    return true;
}

fn postfixMatcher(comptime prefix: []const u8, comptime event: PostfixEvent) parser.MatchFn {
    return struct {
        fn match(line: []const u8) ?parser.ParseResult {
            var log = body(line, if (event == .reject) .postfix_reject else .postfix);
            if (event == .lost) {
                // Why: Postfix 3.10 prefixes abnormal disconnects with their queue ID or NOQUEUE.
                if (std.mem.indexOf(u8, log, ": ")) |separator| {
                    if (!queueId(log[0..separator])) return null;
                    log = log[separator + 2 ..];
                }
            }
            const text = after(log, prefix) orelse return null;
            const close = std.mem.indexOfScalar(u8, text, ']') orelse return null;
            const peer = parser.bindPeer(text[0 .. close + 1], "[", "]") orelse return null;
            if (peer.before.len == 0 and event != .reject) return null;
            for (peer.before) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '.' and c != '_') return null;
            }

            var tail = text[close + 1 ..];
            if (tail.len > 1 and tail[0] == ':' and std.ascii.isDigit(tail[1])) {
                var end: usize = 2;
                while (end < tail.len and std.ascii.isDigit(tail[end])) : (end += 1) {}
                if (peer.before.len == 0) {
                    _ = std.fmt.parseInt(u16, tail[1..end], 10) catch return null;
                    const reply = after(tail[end..], ": ") orelse return null;
                    if (reply.len < 4 or (reply[0] != '4' and reply[0] != '5') or
                        !parser.decimal(reply[1..3]) or reply[3] != ' ') return null;
                }
                tail = tail[end..];
            } else if (peer.before.len == 0) return null;
            switch (event) {
                .lost => if (tail.len != 0) return null,
                .reject => if (!std.mem.startsWith(u8, tail, ": ")) return null,
                .sasl => {
                    const sasl = after(tail, ": SASL ") orelse return null;
                    const space = std.mem.indexOfScalar(u8, sasl, ' ') orelse return null;
                    if (space == 0) return null;
                    const detail = after(sasl[space..], " authentication failed") orelse return null;
                    if (detail.len != 0 and detail[0] != ':') return null;
                },
            }
            return .{ .ip = peer.ip };
        }
    }.match;
}

fn dovecotLogin(comptime process: []const u8) parser.MatchFn {
    return struct {
        fn match(line: []const u8) ?parser.ParseResult {
            const tagged = after(body(line, .dovecot), process) orelse return null;
            const log = after(tagged, "Info: ") orelse tagged;
            const event = after(log, "Disconnected") orelse after(log, "Aborted login") orelse after(log, "Login aborted") orelse return null;
            const end = std.mem.indexOf(u8, event, "): ") orelse return null;
            const reason = event[0..end];
            const failure = std.mem.indexOf(u8, reason, " (auth failed") orelse return null;
            if (failure != 0 and !std.mem.startsWith(u8, reason, ": ")) return null;
            if (std.mem.indexOfAny(u8, reason[0..failure], "<>=") != null) return null;
            const details = reason[failure + " (auth failed".len ..];
            if (details.len != 0 and !std.mem.startsWith(u8, details, ", ") and !std.mem.startsWith(u8, details, ") (")) return null;

            const peer = parser.bindPeer(event[end + "): ".len ..], "rip=", ",") orelse return null;
            if (!loginElements(peer.before)) return null;
            return .{ .ip = peer.ip };
        }
    }.match;
}

fn loginElements(before: []const u8) bool {
    var fields = before;
    while (fields.len != 0) {
        if (after(fields, "user=<") orelse after(fields, "orig=<") orelse after(fields, "session=<")) |value| {
            const close = std.mem.indexOfScalar(u8, value, '>') orelse return false;
            fields = after(value[close + 1 ..], ", ") orelse return false;
        } else {
            const comma = std.mem.indexOf(u8, fields, ", ") orelse return false;
            const field = fields[0..comma];
            if (field.len == 0 or std.mem.indexOfAny(u8, field, " <>") != null) return false;
            fields = fields[comma + 2 ..];
        }
    }
    return true;
}

fn afterDecimal(text: []const u8, separator: []const u8) ?[]const u8 {
    const end = std.mem.indexOf(u8, text, separator) orelse return null;
    return if (parser.decimal(text[0..end])) text[end + separator.len ..] else null;
}

fn dovecotPam(line: []const u8) ?parser.ParseResult {
    const worker = after(body(line, .dovecot), "auth-worker(") orelse return null;
    const pid = std.mem.indexOf(u8, worker, "): ") orelse return null;
    if (!parser.decimal(worker[0..pid]) and !std.mem.eql(u8, worker[0..pid], "default")) return null;
    const log = worker[pid + 3 ..];
    var message = after(log, "Info: ") orelse after(log, "Error: ") orelse log;
    if (after(message, "conn unix:auth-worker (pid=")) |context| {
        const uid = afterDecimal(context, ",uid=") orelse return null;
        const request = afterDecimal(uid, "): auth-worker<") orelse return null;
        message = afterDecimal(request, ">: ") orelse return null;
    }
    const args = after(message, "pam(") orelse return null;
    const close = std.mem.indexOfScalar(u8, args, ')') orelse return null;
    const error_message = after(args[close..], "): pam_authenticate() failed") orelse return null;
    if (error_message.len != 0 and !std.mem.startsWith(u8, error_message, ": ")) return null;
    if (std.mem.indexOf(u8, error_message, "): ") != null) return null;

    var tuple = args[0..close];
    if (std.mem.indexOf(u8, tuple, ",<")) |session| {
        if (tuple[tuple.len - 1] != '>' or std.mem.indexOfAny(u8, tuple[session + 2 .. tuple.len - 1], ",<>") != null) return null;
        tuple = tuple[0..session];
    }
    const peer = parser.bindPeer(tuple, ",", "") orelse return null;
    return .{ .ip = peer.ip };
}

fn courierLogin(comptime prefix: []const u8) parser.MatchFn {
    return struct {
        fn match(line: []const u8) ?parser.ParseResult {
            const raw = body(line, .courier);
            const message = if (std.mem.eql(u8, prefix, "LOGIN FAILED, ")) after(raw, "imaplogin: ") orelse raw else raw;
            const fields = after(message, prefix) orelse return null;
            const peer = parser.bindPeer(fields, "ip=[", "]") orelse return null;
            if (peer.before.len != 0) {
                const comma = std.mem.indexOf(u8, peer.before, ", ") orelse return null;
                if (comma + 2 != peer.before.len) return null;
                const field = peer.before[0..comma];
                if (after(field, "method=")) |method| {
                    if (!std.mem.eql(u8, prefix, "LOGIN FAILED, ") or method.len == 0) return null;
                    for (method) |c| {
                        if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return null;
                    }
                } else if (!std.mem.startsWith(u8, field, "user=")) return null;
            }
            if (!std.mem.eql(u8, peer.after, "]")) {
                const port = after(peer.after, "], port=[") orelse return null;
                if (port.len == 0 or port[port.len - 1] != ']' or !parser.decimal(port[0 .. port.len - 1])) return null;
            }
            return .{ .ip = peer.ip };
        }
    }.match;
}

fn courierSmtp(line: []const u8) ?parser.ParseResult {
    const fields = after(body(line, .courier), "error,relay=") orelse return null;
    const peer = parser.bindPeer(fields, "", ",") orelse return null;
    var tail = peer.after;
    tail = after(tail, ",") orelse return null;
    if (after(tail, "port=")) |with_port| {
        tail = afterDecimal(with_port, ",") orelse return null;
    }
    const command = after(tail, "msg=\"535 Authentication failed.\"") orelse return null;
    if (command.len != 0 and !std.mem.startsWith(u8, command, ",cmd: ")) return null;
    return .{ .ip = peer.ip };
}
