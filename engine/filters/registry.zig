// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Maps runnable service names to built-in matchers and recognizes the retired repeat-offender filter for diagnostics.
// Holds: Every name is unique, lowercase and free of `_`, so a lookup that reads `_` as `-` resolves to at most one entry.

const types = @import("types.zig");
const sshd = @import("sshd.zig");
const nginx = @import("nginx.zig");
const apache = @import("apache.zig");
const mail = @import("mail.zig");
const misc = @import("misc.zig");
const portsentry = @import("portsentry.zig");

const retired_name = "recidive";
pub const retired_reason = retired_name ++ " was replaced by the strike system";
pub const retired_blocker = "retired-filter:" ++ retired_name;

pub fn isRetired(name: []const u8) bool {
    return namesEqual(retired_name, name);
}

pub const Entry = struct {
    name: []const u8,
    patterns: []const types.PatternDef,
    // Does:  True when the matcher must get the full line with its timestamp, not the syslog message body alone.
    whole_record: bool = false,
};

const entries = [_]Entry{
    .{ .name = "apache-auth", .patterns = &apache.auth_patterns },
    .{ .name = "apache-badbots", .patterns = &apache.badbots_patterns },
    .{ .name = "apache-overflows", .patterns = &apache.overflows_patterns },
    .{ .name = "courier", .patterns = &mail.courier_patterns },
    .{ .name = "dovecot", .patterns = &mail.dovecot_patterns },
    .{ .name = "mysqld-auth", .patterns = &misc.mysqld_auth_patterns },
    .{ .name = "named-refused", .patterns = &misc.named_refused_patterns },
    .{ .name = "nginx-botsearch", .patterns = &nginx.botsearch_patterns },
    .{ .name = "nginx-http-auth", .patterns = &nginx.http_auth_patterns },
    .{ .name = "nginx-limit-req", .patterns = &nginx.limit_req_patterns },
    .{ .name = "postfix", .patterns = &mail.postfix_patterns },
    .{ .name = "portsentry", .patterns = &portsentry.patterns, .whole_record = true },
    .{ .name = "proftpd", .patterns = &misc.proftpd_patterns },
    .{ .name = "sshd", .patterns = &sshd.patterns },
    .{ .name = "vsftpd", .patterns = &misc.vsftpd_patterns },
};

pub fn get(name: []const u8) ?Entry {
    for (entries) |entry| {
        if (namesEqual(entry.name, name)) return entry;
    }
    return null;
}

// Does:  Compares names with `_` read as `-`, so nginx_http_auth selects nginx-http-auth.
fn namesEqual(canonical: []const u8, query: []const u8) bool {
    if (canonical.len != query.len) return false;
    for (canonical, query) |a, b| {
        const na: u8 = if (a == '_') '-' else a;
        const nb: u8 = if (b == '_') '-' else b;
        if (na != nb) return false;
    }
    return true;
}
