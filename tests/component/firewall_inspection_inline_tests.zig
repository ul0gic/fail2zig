// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves the firewall inspection parsers and scoped argv builders refuse widened, foreign, malformed or incomplete state.
// Holds: Every input is an in-memory literal and every expected value a literal fixed here; no firewall command runs and no file is read.

const std = @import("std");
const mem = std.mem;
const shared = @import("shared");
const source = @import("engine_test").firewall.inspection;
const nft = @import("engine_test").firewall.nftables;
const access = source.TestAccess;
const canonical_scope = source.canonical_scope;
const CanonicalScope = source.CanonicalScope;
const Scope = source.Scope;
const Transport = source.Transport;
const Installation = source.Installation;
const ScopedRuleMetadata = source.ScopedRuleMetadata;
const scoped_comment_bytes = source.scoped_comment_bytes;
const EffectOperation = source.EffectOperation;
const validateCanonicalScope = source.validateCanonicalScope;
const canonicalizeLegacyScope = source.canonicalizeLegacyScope;
const buildFixedScopedArgv = access.buildFixedScopedArgv;
const parseIptables = access.parseIptables;
const parseIpset = access.parseIpset;
const deadlineUnits = access.deadlineUnits;
const effectMatches = access.effectMatches;
const scanSavedTables = access.scanSavedTables;

test "native firewall: typed projection refuses scope widening" {
    const address = try shared.IpAddress.parse("192.0.2.3");
    try (Scope{ .address = address, .prefix = 32 }).validate();
    try std.testing.expectError(error.UnsupportedScope, (Scope{ .address = address, .prefix = 24 }).validate());
    try std.testing.expectError(error.UnsupportedScope, (Scope{ .address = address, .prefix = 32, .protocol = .tcp }).validate());
}

test "native firewall: every transport shares the frozen N3 validation gate" {
    const selected = CanonicalScope{
        .subject = try canonical_scope.Subject.parseNetwork("2001:db8::/64"),
        .protocols = try canonical_scope.Protocols.list(&.{ .tcp, .udp }),
        .ports = try canonical_scope.Ports.list(&.{canonical_scope.PortRange.one(443)}),
    };
    for ([_]Transport{ .nftables, .ipset, .iptables }) |transport| try validateCanonicalScope(transport, selected);

    var unsupported = selected;
    unsupported.topology.hook = .forward;
    for ([_]Transport{ .nftables, .ipset, .iptables }) |transport|
        try std.testing.expectError(error.UnsupportedScope, validateCanonicalScope(transport, unsupported));

    const address = try shared.IpAddress.parse("192.0.2.7");
    const legacy = try canonicalizeLegacyScope(.{ .address = address, .prefix = 32 });
    try std.testing.expect(legacy.subject.kind == .host);
    try std.testing.expect(legacy.protocols.isAll());
    try std.testing.expect(legacy.ports.isAll());
}

test "native firewall: fixed scoped argv comment and readback are canonical" {
    const scope = CanonicalScope{
        .subject = try canonical_scope.Subject.parseNetwork("198.51.100.0/24"),
        .protocols = try canonical_scope.Protocols.one(.udp),
        .ports = try canonical_scope.Ports.list(&.{ canonical_scope.PortRange.one(35271), .{ .first = 35280, .last = 35282 } }),
    };
    var output = std.array_list.Managed(u8).init(std.testing.allocator);
    defer output.deinit();
    try output.appendSlice(policies ++ test_chain);
    for (0..2) |part| {
        const metadata = ScopedRuleMetadata{
            .effect_id = @as([32]u8, @splat(0x6e)),
            .part = @intCast(part),
            .count = 2,
            .deadline_us = 9_000_000,
            .scope = scope,
        };
        const comment = try metadata.encodeComment();
        try std.testing.expectEqualDeep(metadata, try ScopedRuleMetadata.decodeComment(&comment));
        var argv: [24][]const u8 = undefined;
        var subject_buf: [64]u8 = undefined;
        var port_buf: [16]u8 = undefined;
        var comment_buf: [scoped_comment_bytes]u8 = undefined;
        const command_argv = try buildFixedScopedArgv(&argv, &subject_buf, &port_buf, &comment_buf, "/usr/sbin/iptables", test_name, metadata, .insert);
        try std.testing.expectEqualStrings("/usr/sbin/iptables", command_argv[0]);
        try std.testing.expectEqualStrings("-I", command_argv[3]);
        try std.testing.expectEqualStrings("198.51.100.0/24", command_argv[7]);
        try std.testing.expectEqualStrings(if (part == 0) "35271" else "35280:35282", command_argv[13]);
        try output.print("-A {s} -s 198.51.100.0/24 -p udp -m udp --dport {s} -m comment --comment \"{s}\" -j DROP\n", .{ test_name, if (part == 0) "35271" else "35280:35282", &comment });
    }
    try output.appendSlice(test_end);
    var builder = access.builderInit(std.testing.allocator, test_id, .{});
    defer access.builderDeinit(&builder);
    try std.testing.expect(try parseIptables(&builder, output.items, false));
    try std.testing.expectEqual(@as(usize, 1), builder.entries.items.len);
    try std.testing.expectEqualDeep(scope, builder.entries.items[0].scope.?);
    try std.testing.expectEqual(@as(?i64, 9_000_000), builder.entries.items[0].deadline_us);
    try std.testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0x6e))), &builder.entries.items[0].effect_id.?);

    var malformed = try (ScopedRuleMetadata{ .effect_id = @as([32]u8, @splat(0x6e)), .part = 0, .count = 2, .deadline_us = 9_000_000, .scope = scope }).encodeComment();
    malformed[malformed.len - 1] = if (malformed[malformed.len - 1] == 'A') 'B' else 'A';
    try std.testing.expectError(error.UnknownState, ScopedRuleMetadata.decodeComment(&malformed));
}

const test_id = Installation{ .id = @as([16]u8, @splat(0x31)), .transport = .iptables };
const test_name = "f2z_313131313131313131313131";
const test_marker = "fail2zig:v1:31313131313131313131313131313131";
const policies = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n";
const test_chain = "-N " ++ test_name ++ "\n-A INPUT -m comment --comment \"" ++ test_marker ++ "\" -j " ++ test_name ++ "\n";
const test_end = "-A " ++ test_name ++ " -m comment --comment \"" ++ test_marker ++ "\" -j RETURN\n";

fn appendScopedPart(output: *std.array_list.Managed(u8), rule: ScopedRuleMetadata) !void {
    const comment = try rule.encodeComment();
    try output.print("-A {s} -s {f}/32 -p udp -m udp --dport {d} -m comment --comment \"{s}\" -j DROP\n", .{
        test_name, source.subjectAddress(rule.scope.subject), rule.scope.ports.ranges[rule.part].first, &comment,
    });
}

test "native firewall: interleaved scoped rule parts stay with their original effects" {
    var output = std.array_list.Managed(u8).init(std.testing.allocator);
    defer output.deinit();
    try output.appendSlice(policies ++ test_chain);
    var rules: [47]ScopedRuleMetadata = undefined;
    for (&rules, 0..) |*rule, i| {
        var id: [32]u8 = @splat(0x41);
        id[31] = @intCast(rules.len - i);
        rule.* = .{
            .effect_id = id,
            .part = 1,
            .count = 2,
            .deadline_us = 9_000_000 + @as(i64, @intCast(i)),
            .scope = .{
                .subject = canonical_scope.Subject.host(.{ .ipv4 = 0xc0000201 + @as(u32, @intCast(i)) }),
                .protocols = try canonical_scope.Protocols.one(.udp),
                .ports = try canonical_scope.Ports.list(&.{ canonical_scope.PortRange.one(53), canonical_scope.PortRange.one(443) }),
            },
        };
        try appendScopedPart(&output, rule.*);
    }
    const missing = 35;
    const duplicate = 41;
    const changed_deadline = 45;
    for (rules, 0..) |original, i| {
        if (i == missing) continue;
        var rule = original;
        rule.part = 0;
        if (i == changed_deadline) rule.deadline_us = 1;
        try appendScopedPart(&output, rule);
        if (i == duplicate) try appendScopedPart(&output, rule);
    }
    try output.appendSlice(test_end);
    var builder = access.builderInit(std.testing.allocator, test_id, .{});
    defer access.builderDeinit(&builder);
    builder.present = try parseIptables(&builder, output.items, false);
    try std.testing.expect(builder.present);
    var snapshot = try access.builderFinish(&builder, 0, 1);
    defer snapshot.deinit();
    try std.testing.expectEqual(rules.len, snapshot.entries.len);
    for (rules, 0..) |original, i| {
        const entry = snapshot.entries[try snapshot.find(original.scope) orelse return error.MissingScope];
        try std.testing.expectEqualDeep(original.effect_id, entry.effect_id.?);
        try std.testing.expectEqual(original.deadline_us, entry.deadline_us);
        try std.testing.expectEqual(i == missing or i == duplicate or i == changed_deadline, entry.partial);
    }
}

test "native firewall: complete iptables read distinguishes owned empty and absent" {
    var b = access.builderInit(std.testing.allocator, test_id, .{});
    defer access.builderDeinit(&b);
    try std.testing.expect(!try parseIptables(&b, policies, false));
    try std.testing.expect(try parseIptables(&b, policies ++ test_chain ++ test_end, false));
    try std.testing.expectEqual(@as(usize, 0), b.entries.items.len);
    try std.testing.expectError(error.Incomplete, parseIptables(&b, "", false));
    try std.testing.expectError(error.Incomplete, parseIptables(&b, "-P INPUT ACCEPT\n", false));
}
test "native firewall: foreign, widened and bypassed iptables topology refuses" {
    var b = access.builderInit(std.testing.allocator, test_id, .{});
    defer access.builderDeinit(&b);
    try std.testing.expectError(error.ForeignState, parseIptables(&b, policies ++ test_chain, false));
    try std.testing.expectError(error.ForeignState, parseIptables(&b, policies ++ test_chain ++ test_end ++ "-A " ++ test_name ++ " -s 192.0.2.1/32 -j DROP\n", false));
    try std.testing.expectError(error.UnsupportedScope, parseIptables(&b, policies ++ test_chain ++ "-A " ++ test_name ++ " -s 192.0.2.0/24 -j DROP\n" ++ test_end, false));
    try std.testing.expectError(error.ForeignState, parseIptables(&b, policies ++ "-A INPUT -j ACCEPT\n" ++ test_chain ++ test_end, false));
}
fn allocationFixture(allocator: mem.Allocator) !void {
    var b = access.builderInit(allocator, test_id, .{});
    defer access.builderDeinit(&b);
    _ = try parseIptables(&b, policies ++ test_chain ++ "-A " ++ test_name ++ " -s 192.0.2.1/32 -j DROP\n" ++ test_end, false);
    _ = try parseIptables(&b, policies ++ test_chain ++ "-A " ++ test_name ++ " -s 2001:db8::1/128 -j DROP\n" ++ test_end, true);
    b.present = true;
    var snapshot = try access.builderFinish(&b, 0, 1);
    defer snapshot.deinit();
    try std.testing.expectEqual(@as(usize, 2), snapshot.entries.len);
    try std.testing.expectEqual(@as(usize, 0), (try snapshot.page(2)).len);
    try std.testing.expectError(error.Incomplete, snapshot.page(3));
}
test "native firewall: dual-family snapshots release all failing allocations" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, allocationFixture, .{});
}
test "native firewall: ipset strict member and finite timeout parsing" {
    var id = test_id;
    id.transport = .ipset;
    var b = access.builderInit(std.testing.allocator, id, .{});
    defer access.builderDeinit(&b);
    const create = "create " ++ test_name ++ "_4 hash:ip family inet hashsize 1024 maxelem 65536 timeout 0\n";
    try std.testing.expect(try parseIpset(&b, create ++ "add " ++ test_name ++ "_4 192.0.2.1 timeout 19\n", false));
    try std.testing.expectEqual(@as(?u64, 19_000), b.entries.items[0].remaining_ms);
    try std.testing.expectError(error.UnknownState, parseIpset(&b, create ++ "add " ++ test_name ++ "_4 malformed\n", false));
    try std.testing.expectError(error.ForeignState, parseIpset(&b, "create " ++ test_name ++ "_4 hash:net family inet timeout 0\n", false));
    try std.testing.expectError(error.UnknownState, parseIpset(&b, create ++ "add " ++ test_name ++ "_4 192.0.2.1 timeout 18446744073709551615\n", false));
}
test "native firewall: tokenizer never evaluates or silently truncates syntax" {
    try std.testing.expectError(error.Incomplete, access.tokensParse("-A chain --comment \"unterminated"));
    try std.testing.expectError(error.UnknownState, access.tokensParse("-A chain --comment a\\b"));
    try std.testing.expectError(error.UnknownState, access.tokensParse("-A chain --comment \"one\"two"));
    const t = try access.tokensParse("-A chain --comment \"$(literal)\"");
    try std.testing.expectEqualStrings("$(literal)", t.values[3]);
}
test "native firewall: attribute duplicate unknown and length bounds" {
    var bytes: [16]u8 = @splat(0);
    mem.writeInt(u16, bytes[0..2], 8, @import("builtin").cpu.arch.endian());
    mem.writeInt(u16, bytes[2..4], 1, @import("builtin").cpu.arch.endian());
    @memcpy(bytes[8..16], bytes[0..8]);
    try std.testing.expectError(error.UnknownState, access.attrMapParse(&bytes, &.{1}));
    try std.testing.expectError(error.UnknownState, access.attrMapParse(bytes[0..8], &.{2}));
    try std.testing.expectError(error.Incomplete, access.attrMapParse(bytes[0..7], &.{1}));
}

test "native firewall: nft set readback accepts optional kernel type and count metadata" {
    var bytes: [512]u8 align(4) = undefined;
    const base = try nft.buildSetPayload(&bytes, 1, test_name, "banned_ipv4", 1, 7, 4, 0);
    _ = try access.nftSetAttrs(base);

    const typed = try nft.TestAccess.appendNulString(&bytes, base.len, 19, "nft_rhash");
    _ = try access.nftSetAttrs(bytes[0..typed]);
    const both = try nft.TestAccess.appendU32BigEndian(&bytes, typed, 20, 2);
    const decoded = try access.nftSetAttrs(bytes[0..both]);
    try std.testing.expectEqualStrings("nft_rhash\x00", decoded.values[19].?);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 2 }, decoded.values[20].?);

    const counted = try nft.TestAccess.appendU32BigEndian(&bytes, base.len, 20 | 0x4000, 2);
    _ = try access.nftSetAttrs(bytes[0..counted]);
}

test "native firewall: nft set readback refuses malformed and unknown metadata" {
    var bytes: [512]u8 align(4) = undefined;
    const base = try nft.buildSetPayload(&bytes, 1, test_name, "banned_ipv4", 1, 7, 4, 0);
    var nested: [4]u8 = undefined;
    mem.writeInt(u16, nested[0..2], 4, @import("builtin").cpu.arch.endian());
    mem.writeInt(u16, nested[2..4], 1, @import("builtin").cpu.arch.endian());
    const malformed = [_]struct { kind: u16, value: []const u8 }{
        .{ .kind = 19, .value = "nft_rhash" },
        .{ .kind = 19, .value = "nft\x00rhash\x00" },
        .{ .kind = 19 | 0x4000, .value = "nft_rhash\x00" },
        .{ .kind = 20, .value = &.{ 0, 0, 2 } },
        .{ .kind = 20, .value = &.{ 0, 0, 0, 0, 0, 0, 0, 2 } },
        .{ .kind = 20 | 0x8000, .value = &nested },
        .{ .kind = 21, .value = &.{ 0, 0, 0, 2 } },
    };
    for (malformed) |attribute| {
        const end = try nft.TestAccess.appendAttribute(&bytes, base.len, attribute.kind, attribute.value);
        try std.testing.expectError(error.UnknownState, access.nftSetAttrs(bytes[0..end]));
    }

    const first = try nft.TestAccess.appendNulString(&bytes, base.len, 19, "nft_rhash");
    const duplicate = try nft.TestAccess.appendNulString(&bytes, first, 19, "nft_rhash");
    try std.testing.expectError(error.UnknownState, access.nftSetAttrs(bytes[0..duplicate]));
    try std.testing.expectError(error.Incomplete, access.nftSetAttrs(bytes[0 .. first - 1]));
}

test "native firewall: original deadline quantization and finite verification reject widening" {
    const finite = EffectOperation{ .ensure_present = .{ .finite_deadline_us = 2_100_001 } };
    try std.testing.expectEqual(@as(u64, 1101), try deadlineUnits(finite, .nftables, 1_000_000));
    try std.testing.expectEqual(@as(u64, 2), try deadlineUnits(finite, .ipset, 1_000_000));
    try std.testing.expectEqual(@as(u64, 1), try deadlineUnits(finite, .ipset, 2_100_000));
    try std.testing.expectError(error.ExpiredIntent, deadlineUnits(finite, .iptables, 2_100_001));
    const max = EffectOperation{ .ensure_present = .{ .finite_deadline_us = 2_147_483_000_001 } };
    try std.testing.expectEqual(@as(u64, 2_147_483), try deadlineUnits(max, .ipset, 1));
    try std.testing.expectError(error.UnsupportedDeadline, deadlineUnits(max, .ipset, 0));
    const address = try shared.IpAddress.parse("192.0.2.7");
    try std.testing.expect(!effectMatches(finite, .nftables, .{ .address = address, .remaining_ms = null }, 1_000_000, 1_000_100));
    try std.testing.expect(!effectMatches(finite, .nftables, .{ .address = address, .remaining_ms = 30_000 }, 1_000_000, 1_000_100));
    try std.testing.expect(!effectMatches(finite, .ipset, .{ .address = address, .remaining_ms = 30_000 }, 1_000_000, 1_000_100));
    try std.testing.expect(!effectMatches(finite, .ipset, .{ .address = address, .remaining_ms = std.math.maxInt(u64) / 1000 }, 1_000_000, 1_000_100));
}
test "native firewall: reserved inventory refuses incomplete framing and all legacy prefixes" {
    try scanSavedTables("# comment\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n");
    try std.testing.expectError(error.Incomplete, scanSavedTables("*filter\n:INPUT ACCEPT [0:0]\n"));
    try std.testing.expectError(error.Incomplete, scanSavedTables("COMMIT\n"));
    try std.testing.expectError(error.ForeignState, scanSavedTables("*mangle\n:FAIL2ZIG-old - [0:0]\nCOMMIT\n"));
    try std.testing.expectError(error.ForeignState, scanSavedTables("*filter\n:f2z_lost - [0:0]\nCOMMIT\n"));
}
