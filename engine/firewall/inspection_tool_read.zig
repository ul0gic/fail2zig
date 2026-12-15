// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Parses iptables and ipset output into this installation's entries and builds the arguments of its fixed scoped rules.
// Holds: An iptables chain reads as owned only with its marked RETURN rule and one marked jump that is the first INPUT rule.

const std = @import("std");
const shared = @import("shared");
const mem = @import("std").mem;
const Scope = @import("../ban/scope.zig").Scope;
const Entry = @import("inspection.zig").Entry;
const Error = @import("inspection.zig").Error;
const Inspector = @import("inspection.zig").Inspector;
const ScopedRuleMetadata = @import("inspection.zig").ScopedRuleMetadata;
const reservedName = @import("inspection.zig").reservedName;
const scoped_comment_bytes = @import("inspection.zig").scoped_comment_bytes;
const scoped_comment_prefix = @import("inspection.zig").scoped_comment_prefix;
const Builder = @import("inspection_builder.zig").Builder;
const ScopedGroup = @import("inspection_builder.zig").ScopedGroup;
const collectScopedGroup = @import("inspection_builder.zig").collectScopedGroup;
const finishScopedGroups = @import("inspection_builder.zig").finishScopedGroups;
const standing = @import("standing.zig");

const tool_standing_objects: u32 = standing.set_bits | standing.ruleBits(null) | standing.chainBit(false) | standing.chainBit(true);

pub fn scanSavedTables(output: []const u8) Error!void {
    if (output.len != 0 and output[output.len - 1] != '\n') return error.Incomplete;
    var lines = mem.tokenizeScalar(u8, output, '\n');
    var in_table = false;
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        if (line[0] == '*') {
            if (in_table or line.len < 2) return error.Incomplete;
            in_table = true;
        } else if (mem.eql(u8, line, "COMMIT")) {
            if (!in_table) return error.Incomplete;
            in_table = false;
        } else if (line[0] == ':') {
            if (!in_table) return error.Incomplete;
            const end = mem.indexOfScalar(u8, line, ' ') orelse return error.Incomplete;
            if (reservedName(line[1..end])) return error.ForeignState;
        } else if (mem.startsWith(u8, line, "-A ")) {
            if (!in_table) return error.Incomplete;
            const tokens = try Tokens.parse(line);
            for (tokens.values[0..tokens.count]) |token| if (reservedName(token)) return error.ForeignState;
        } else return error.UnknownState;
    }
    if (in_table) return error.Incomplete;
}

pub const Tokens = struct {
    values: [32][]const u8 = undefined,
    count: usize = 0,
    pub fn parse(line: []const u8) Error!Tokens {
        var out: Tokens = .{};
        var at: usize = 0;
        while (at < line.len) {
            if (line[at] == ' ' or line[at] == '\t') {
                at += 1;
                continue;
            }
            if (out.count == out.values.len) return error.LimitExceeded;
            const quoted = line[at] == '"';
            if (quoted) at += 1;
            const begin = at;
            while (at < line.len and (if (quoted) line[at] != '"' else line[at] != ' ' and line[at] != '\t')) : (at += 1) {
                if (line[at] == '\\' or line[at] < 32 or (!quoted and line[at] == '"')) return error.UnknownState;
            }
            out.values[out.count] = line[begin..at];
            out.count += 1;
            if (quoted) {
                if (at == line.len) return error.Incomplete;
                at += 1;
                if (at < line.len and line[at] != ' ' and line[at] != '\t') return error.UnknownState;
            }
        }
        return out;
    }
    fn is(self: Tokens, expected: []const []const u8) bool {
        if (self.count != expected.len) return false;
        for (expected, self.values[0..self.count]) |a, b| if (!mem.eql(u8, a, b)) return false;
        return true;
    }
};

fn hostAddress(text: []const u8, v6: bool) Error!shared.IpAddress {
    var host = text;
    if (mem.indexOfScalar(u8, text, '/')) |slash| {
        if (!mem.eql(u8, text[slash..], if (v6) "/128" else "/32")) return error.UnsupportedScope;
        host = text[0..slash];
    }
    const address = shared.IpAddress.parse(host) catch return error.UnknownState;
    if ((address == .ipv6) != v6) return error.UnknownState;
    return address;
}

fn scopedSubjectText(scope: Scope, buf: *[64]u8) Error![]const u8 {
    return std.fmt.bufPrint(buf, "{f}/{}", .{ scope.address(), scope.prefix }) catch error.LimitExceeded;
}

pub const FixedScopedOperation = enum { insert, delete };

pub fn buildFixedScopedArgv(
    argv: *[24][]const u8,
    subject_buf: *[64]u8,
    comment_buf: *[scoped_comment_bytes]u8,
    binary: []const u8,
    chain: []const u8,
    metadata: ScopedRuleMetadata,
    operation: FixedScopedOperation,
) Error![]const []const u8 {
    const comment = try metadata.encodeComment();
    comment_buf.* = comment;
    const subject = try scopedSubjectText(metadata.scope, subject_buf);
    var count: usize = 0;
    const append = struct {
        fn value(values: *[24][]const u8, at: *usize, text: []const u8) Error!void {
            if (at.* == values.len) return error.LimitExceeded;
            values[at.*] = text;
            at.* += 1;
        }
    }.value;
    try append(argv, &count, binary);
    try append(argv, &count, "-w");
    try append(argv, &count, "1");
    try append(argv, &count, if (operation == .insert) "-I" else "-D");
    try append(argv, &count, chain);
    if (operation == .insert) try append(argv, &count, "1");
    try append(argv, &count, "-s");
    try append(argv, &count, subject);
    try append(argv, &count, "-m");
    try append(argv, &count, "comment");
    try append(argv, &count, "--comment");
    try append(argv, &count, comment_buf);
    try append(argv, &count, "-j");
    try append(argv, &count, "DROP");
    return argv[0..count];
}

pub fn fixedScopedMetadata(tokens: Tokens, chain: []const u8, v6: bool) Error!?ScopedRuleMetadata {
    if (tokens.count < 10 or !mem.eql(u8, tokens.values[tokens.count - 6], "-m") or
        !mem.eql(u8, tokens.values[tokens.count - 5], "comment") or
        !mem.eql(u8, tokens.values[tokens.count - 4], "--comment") or
        !mem.startsWith(u8, tokens.values[tokens.count - 3], scoped_comment_prefix) or
        !mem.eql(u8, tokens.values[tokens.count - 2], "-j") or
        !mem.eql(u8, tokens.values[tokens.count - 1], "DROP")) return null;
    const metadata = try ScopedRuleMetadata.decodeComment(tokens.values[tokens.count - 3]);
    if (metadata.scope.ipv4() == v6) return error.ForeignState;
    var argv: [24][]const u8 = undefined;
    var subject_buf: [64]u8 = undefined;
    var comment_buf: [scoped_comment_bytes]u8 = undefined;
    // Why: Only the arguments after the chain are compared, so this binary path never reaches the comparison.
    const expected = try buildFixedScopedArgv(&argv, &subject_buf, &comment_buf, if (v6) "/usr/sbin/ip6tables" else "/usr/sbin/iptables", chain, metadata, .delete);
    if (tokens.count != expected.len - 3 or !mem.eql(u8, tokens.values[0], "-A") or !mem.eql(u8, tokens.values[1], chain)) return error.ForeignState;
    for (tokens.values[2..tokens.count], expected[5..]) |actual, wanted| if (!mem.eql(u8, actual, wanted)) return error.ForeignState;
    return metadata;
}

pub const FixedScopedVariants = struct {
    const max_variants = 8;
    const Variant = struct { deadline_us: ?i64, count: u16 };
    variants: [max_variants]Variant = undefined,
    len: usize = 0,
    pub fn note(self: *FixedScopedVariants, deadline_us: ?i64) void {
        for (self.variants[0..self.len]) |*variant| if (variant.deadline_us == deadline_us) {
            variant.count +|= 1;
            return;
        };
        if (self.len == max_variants) return;
        self.variants[self.len] = .{ .deadline_us = deadline_us, .count = 1 };
        self.len += 1;
    }
    pub fn count(self: *const FixedScopedVariants, deadline_us: ?i64) u16 {
        for (self.variants[0..self.len]) |variant| if (variant.deadline_us == deadline_us) return variant.count;
        return 0;
    }
};

pub fn parseIptables(builder: *Builder, output: []const u8, v6: bool, standing_seen: *u32) Error!bool {
    if (output.len == 0 or output[output.len - 1] != '\n') return error.Incomplete;
    var name_buf: [28]u8 = undefined;
    const name = builder.inspector.installation.name(&name_buf);
    var chain_buf: [28]u8 = undefined;
    const standing_chain = standing.toolChain(name, &chain_buf);
    var next_rule: usize = 0;
    var marker_buf: [44]u8 = undefined;
    const marker = builder.inspector.installation.marker(&marker_buf);
    var chain = false;
    var mark = false;
    var jump_count: usize = 0;
    var rules: usize = 0;
    var policy_seen = [_]bool{ false, false, false };
    var lookup = false;
    var input_rules: usize = 0;
    var scoped = std.array_list.Managed(ScopedGroup).init(builder.inspector.allocator);
    defer scoped.deinit();
    var lines = mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        rules += 1;
        if (rules > builder.limits.max_messages) return error.LimitExceeded;
        const t = try Tokens.parse(line);
        if (t.count < 2) return error.UnknownState;
        if (mem.eql(u8, t.values[0], "-P")) {
            if (t.count != 3) return error.UnknownState;
            const index: usize = if (mem.eql(u8, t.values[1], "INPUT")) 0 else if (mem.eql(u8, t.values[1], "FORWARD")) 1 else if (mem.eql(u8, t.values[1], "OUTPUT")) 2 else return error.UnknownState;
            if (policy_seen[index] or (!mem.eql(u8, t.values[2], "ACCEPT") and !mem.eql(u8, t.values[2], "DROP"))) return error.UnknownState;
            policy_seen[index] = true;
            continue;
        }
        if (mem.eql(u8, t.values[0], "-N")) {
            if (t.count != 2) return error.UnknownState;
            if (mem.eql(u8, t.values[1], standing_chain)) {
                if (standing_seen.* & standing.chainBit(v6) != 0) return error.UnknownState;
                standing_seen.* |= standing.chainBit(v6);
                continue;
            }
            if (mem.eql(u8, t.values[1], name)) {
                if (chain) return error.UnknownState;
                chain = true;
            }
            continue;
        }
        if (!mem.eql(u8, t.values[0], "-A")) return error.UnknownState;
        if (mem.eql(u8, t.values[1], "INPUT")) input_rules += 1;
        if (mem.eql(u8, t.values[1], standing_chain)) {
            if (standing_seen.* & standing.chainBit(v6) == 0) return error.ForeignState;
            next_rule = try nextStandingRule(t, name, standing_chain, v6, next_rule);
            standing_seen.* |= standing.ruleBit(next_rule - 1);
            builder.topology.update(line);
            continue;
        }
        if (mem.eql(u8, t.values[1], name)) {
            if (!chain or mark) return error.ForeignState;
            if (t.is(&.{ "-A", name, "-m", "comment", "--comment", marker, "-j", "RETURN" })) {
                mark = true;
                continue;
            }
            if (t.is(&.{ "-A", name, "-j", standing_chain })) {
                if (standing_seen.* & standing.jumpBit(v6) != 0) return error.ForeignState;
                standing_seen.* |= standing.jumpBit(v6);
                builder.topology.update(line);
                continue;
            }
            if (try fixedScopedMetadata(t, name, v6)) |metadata| {
                try collectScopedGroup(&scoped, metadata, builder.limits);
                continue;
            }
            if (builder.inspector.installation.transport == .iptables) {
                if (t.count != 6 or !mem.eql(u8, t.values[2], "-s") or !mem.eql(u8, t.values[4], "-j") or !mem.eql(u8, t.values[5], "DROP")) return error.ForeignState;
                try builder.add(.{ .address = try hostAddress(t.values[3], v6) });
            } else {
                var set_buf: [31]u8 = undefined;
                const set = try setName(name, v6, &set_buf);
                if (!t.is(&.{ "-A", name, "-m", "set", "--match-set", set, "src", "-j", "DROP" })) return error.ForeignState;
                if (lookup) return error.ForeignState;
                lookup = true;
                builder.topology.update(line);
            }
        } else {
            var references = false;
            for (t.values[2..t.count], 2..) |value, index| {
                if ((mem.eql(u8, value, "-j") or mem.eql(u8, value, "-g")) and index + 1 < t.count) {
                    // Why: Only the owned chain may reach the standing chain, after its active drops and before its marker.
                    if (mem.eql(u8, t.values[index + 1], standing_chain)) return error.ForeignState;
                    if (mem.eql(u8, t.values[index + 1], name)) references = true;
                }
            }
            if (references) {
                if (!t.is(&.{ "-A", "INPUT", "-m", "comment", "--comment", marker, "-j", name })) return error.ForeignState;
                jump_count += 1;
                // Why: A rule ahead of the jump could accept a banned source first, so the jump must be the first INPUT rule.
                if (input_rules != 1) return error.ForeignState;
            }
        }
    }
    // Why: iptables -S prints the three built-in filter policies, so output missing one is cut short.
    if (!policy_seen[0] or !policy_seen[1] or !policy_seen[2]) return error.Incomplete;
    if (!chain) {
        if (mark or jump_count != 0) return error.ForeignState;
        return false;
    }
    if (!mark or jump_count != 1) return error.ForeignState;
    if (builder.inspector.installation.transport == .ipset and !lookup) return error.ForeignState;
    try finishScopedGroups(builder, scoped.items);
    builder.topology.update(marker);
    return true;
}

// Does:  Matches a rule of the standing chain to the next rule of its family in the fixed order and returns the index after it.
fn nextStandingRule(t: Tokens, name: []const u8, chain: []const u8, v6: bool, from: usize) Error!usize {
    var index = from;
    while (index < standing.rules.len and standing.sets[standing.rules[index].set].v6 != v6) index += 1;
    if (index == standing.rules.len) return error.ForeignState;
    const rule = standing.rules[index];
    var set_buf: [31]u8 = undefined;
    const set = try standing.ipsetName(name, standing.sets[rule.set], &set_buf);
    if (!t.is(&.{ "-A", chain, "-m", "set", "--match-set", set, "src", "-j", if (rule.verdict == .drop) "DROP" else "RETURN" })) return error.ForeignState;
    return index + 1;
}

// Why: ipset prints a set in plain list mode as Name, Type, Revision, then Header with the create options (ipset lib/session.c).
const terse_name = "Name: ";
const terse_type = "Type: ";
const terse_header = "Header:";

// Does:  Checks the type and header of each standing set in an ipset list -terse and marks the sets it finds; no element is listed.
pub fn parseStandingTerse(builder: *Builder, output: []const u8, standing_seen: *u32) Error!void {
    if (output.len != 0 and output[output.len - 1] != '\n') return error.Incomplete;
    var name_buf: [28]u8 = undefined;
    const name = builder.inspector.installation.name(&name_buf);
    var current: ?usize = null;
    var typed = false;
    var lines = mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (mem.startsWith(u8, line, terse_name)) {
            if (current != null) return error.UnknownState;
            const set_name = line[terse_name.len..];
            current = standing.byIpset(name, set_name);
            typed = false;
            const index = current orelse continue;
            if (standing_seen.* & (@as(u32, 1) << @intCast(index)) != 0) return error.UnknownState;
            builder.topology.update(set_name);
        } else if (mem.startsWith(u8, line, terse_type)) {
            const index = current orelse continue;
            if (!mem.eql(u8, line[terse_type.len..], if (standing.sets[index].kind == .range) "hash:net" else "hash:ip")) return error.ForeignState;
            typed = true;
        } else if (mem.startsWith(u8, line, terse_header)) {
            const index = current orelse continue;
            if (!typed) return error.UnknownState;
            try checkStandingHeader(standing.sets[index], try Tokens.parse(line[terse_header.len..]));
            standing_seen.* |= @as(u32, 1) << @intCast(index);
            current = null;
        }
    }
    if (current != null) return error.Incomplete;
}

// Does:  Checks a standing set's create options as built: its family and maxelem, and nothing beyond the hash sizing ipset adds.
fn checkStandingHeader(set: standing.Set, t: Tokens) Error!void {
    var family = false;
    var maxelem = false;
    var at: usize = 0;
    while (at < t.count) : (at += 2) {
        if (at + 1 >= t.count) return error.UnknownState;
        const key = t.values[at];
        const value = t.values[at + 1];
        if (mem.eql(u8, key, "family")) {
            if (family or !mem.eql(u8, value, if (set.v6) "inet6" else "inet")) return error.ForeignState;
            family = true;
        } else if (mem.eql(u8, key, "maxelem")) {
            if (maxelem or !mem.eql(u8, value, standing.ipset_maxelem)) return error.ForeignState;
            maxelem = true;
        } else if (mem.eql(u8, key, "hashsize") or mem.eql(u8, key, "bucketsize") or mem.eql(u8, key, "initval")) {
            _ = std.fmt.parseInt(u64, value, 0) catch return error.UnknownState;
        } else return error.ForeignState;
    }
    if (!family or !maxelem) return error.ForeignState;
}

// Does:  Tells whether an ipset list -terse names the set.
fn listsSet(output: []const u8, set_name: []const u8) bool {
    var lines = mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (mem.startsWith(u8, line, terse_name) and mem.eql(u8, line[terse_name.len..], set_name)) return true;
    }
    return false;
}

// Does:  Reads a save of the marker set alone: no add line, one token, or several.
pub fn parseMarkerSave(output: []const u8, set_name: []const u8) Error!standing.Marker {
    if (output.len != 0 and output[output.len - 1] != '\n') return error.Incomplete;
    var found: standing.Marker = .empty;
    var lines = mem.splitScalar(u8, output, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const t = try Tokens.parse(line);
        if (t.count < 2 or !mem.eql(u8, t.values[1], set_name)) return error.UnknownState;
        if (mem.eql(u8, t.values[0], "create")) continue;
        if (!mem.eql(u8, t.values[0], "add") or t.count != 3) return error.UnknownState;
        var token: [16]u8 = undefined;
        mem.writeInt(u128, &token, (try hostAddress(t.values[2], true)).ipv6, .big);
        found = if (found == .empty) .{ .one = token } else .several;
    }
    return found;
}

pub fn setName(name: []const u8, v6: bool, buf: *[31]u8) Error![]const u8 {
    return std.fmt.bufPrint(buf, "{s}_{s}", .{ name, if (v6) "6" else "4" }) catch error.LimitExceeded;
}

pub fn parseIpset(builder: *Builder, output: []const u8, v6: bool) Error!bool {
    if (output.len != 0 and output[output.len - 1] != '\n') return error.Incomplete;
    var name_buf: [28]u8 = undefined;
    var set_buf: [31]u8 = undefined;
    const name = try setName(builder.inspector.installation.name(&name_buf), v6, &set_buf);
    var created = false;
    var lines = mem.splitScalar(u8, output, '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        count += 1;
        if (count > builder.limits.max_messages) return error.LimitExceeded;
        const t = try Tokens.parse(line);
        if (t.count < 2) return error.UnknownState;
        if (!mem.eql(u8, t.values[1], name)) continue;
        if (mem.eql(u8, t.values[0], "create")) {
            if (created or t.count < 5 or !mem.eql(u8, t.values[2], "hash:ip")) return error.ForeignState;
            var family = false;
            var timeout = false;
            var at: usize = 3;
            while (at < t.count) : (at += 2) {
                if (at + 1 >= t.count) return error.UnknownState;
                const key = t.values[at];
                const value = t.values[at + 1];
                if (mem.eql(u8, key, "family")) {
                    if (family or !mem.eql(u8, value, if (v6) "inet6" else "inet")) return error.ForeignState;
                    family = true;
                } else if (mem.eql(u8, key, "timeout")) {
                    if (timeout or !mem.eql(u8, value, "0")) return error.ForeignState;
                    timeout = true;
                } else if (mem.eql(u8, key, "hashsize") or mem.eql(u8, key, "maxelem") or mem.eql(u8, key, "bucketsize") or mem.eql(u8, key, "initval")) {
                    _ = std.fmt.parseInt(u64, value, 0) catch return error.UnknownState;
                } else return error.ForeignState;
            }
            if (!family or !timeout) return error.ForeignState;
            created = true;
        } else if (mem.eql(u8, t.values[0], "add")) {
            if (!created or (t.count != 3 and t.count != 5)) return error.UnknownState;
            var remaining: ?u64 = null;
            if (t.count == 5) {
                if (!mem.eql(u8, t.values[3], "timeout")) return error.UnknownState;
                const seconds = std.fmt.parseInt(u64, t.values[4], 10) catch return error.UnknownState;
                if (seconds != 0) remaining = std.math.mul(u64, seconds, 1000) catch return error.UnknownState;
            }
            try builder.add(.{ .address = try hostAddress(t.values[2], v6), .remaining_ms = remaining });
        } else return error.UnknownState;
    }
    return created;
}

pub fn readTools(self: *Inspector, builder: *Builder, timer: *shared.clock.Timer) Error!void {
    defer self.live_bytes = 0;
    var presence: [2]bool = undefined;
    var standing_seen: u32 = 0;
    for ([_][]const u8{ self.iptables_path, self.ip6tables_path }, 0..) |binary, index| {
        self.live_bytes = builder.entries.capacity * @sizeOf(Entry);
        const result = try self.run(&.{ binary, "-w", "1", "-S" }, timer);
        defer result.deinit(self.allocator);
        builder.transient_bytes = result.stdout.len + result.stderr.len;
        defer builder.transient_bytes = 0;
        presence[index] = try parseIptables(builder, result.stdout, index == 1, &standing_seen);
    }
    if (presence[0] != presence[1]) return error.ForeignState;
    // Why: A save of every set carries every standing element, 28.5 MB at 1,048,576 entries against the tool output cap.
    if (self.installation.transport == .ipset or self.standing_available) {
        self.live_bytes = builder.entries.capacity * @sizeOf(Entry);
        const listed = try self.run(&.{ self.ipset_path, "list", "-terse" }, timer);
        defer listed.deinit(self.allocator);
        builder.transient_bytes = listed.stdout.len + listed.stderr.len;
        defer builder.transient_bytes = 0;
        if (self.standing_available) try parseStandingTerse(builder, listed.stdout, &standing_seen);
        if (self.installation.transport == .ipset) {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            for (0..2) |index| {
                var set_buf: [31]u8 = undefined;
                const set = try setName(name, index == 1, &set_buf);
                if (listsSet(listed.stdout, set) != presence[index]) return error.ForeignState;
                if (!presence[index]) continue;
                self.live_bytes = builder.entries.capacity * @sizeOf(Entry);
                const saved = try self.run(&.{ self.ipset_path, "save", set }, timer);
                defer saved.deinit(self.allocator);
                builder.transient_bytes = listed.stdout.len + listed.stderr.len + saved.stdout.len + saved.stderr.len;
                if (!try parseIpset(builder, saved.stdout, index == 1)) return error.ForeignState;
            }
        }
    }
    // Why: Without ipset the standing sets are never listed, so the read judges only the chains, rules and jumps it saw.
    const objects = if (self.standing_available) tool_standing_objects else tool_standing_objects & ~standing.set_bits;
    builder.standing = try standing.classify(standing_seen, objects, standing.jumpBit(false) | standing.jumpBit(true));
    builder.standing_seen = standing_seen;
    builder.present = presence[0];
}
