// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves native firewall admission, exact effects and readback in an isolated network namespace, plus snapshot and metadata checks.
// Holds: Kernel cases skip unless a transport is selected and fail unless already outside the parent namespace, then unshare a fresh one.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const inspection = @import("engine_test").firewall.inspection;
const nft = @import("engine_test").firewall.nftables;
const nl = @import("engine_test").firewall.netlink;
const command = @import("engine_test").firewall.command;
const linux = std.os.linux;

test "kernel: native firewall: isolated kernel complete empty and owned dual-family readback" {
    const transport = try isolatedTransport();
    var reader = try inspection.Inspector.open(std.testing.allocator, .{ .id = @as([16]u8, @splat(0x31)), .transport = transport }, .{});
    defer reader.close();
    if (sys.getenv("F2Z_NATIVE_IPSET_PATH")) |path| reader.ipset_path = path;
    var snapshot = try reader.inspect();
    defer snapshot.deinit();
    try std.testing.expectEqual(.absent, snapshot.state);
    try std.testing.expectEqual(.unverified, snapshot.structure_proof);
    try std.testing.expectEqual(@as(usize, 0), snapshot.entries.len);
    var name_buf: [28]u8 = undefined;
    var marker_buf: [44]u8 = undefined;
    const name = reader.installation.name(&name_buf);
    const marker = reader.installation.marker(&marker_buf);
    try fixtureForeign(&reader);
    const foreign_before = try captureForeign(&reader);
    defer foreign_before.deinit(std.testing.allocator);
    switch (transport) {
        .nftables => try fixtureNft(name, marker),
        .iptables, .ipset => try fixtureTools(&reader, name, marker),
    }
    var owned = try reader.inspect();
    defer owned.deinit();
    try std.testing.expectEqual(.owned, owned.state);
    try std.testing.expectEqual(.exact_v1, owned.structure_proof);
    try std.testing.expectEqual(@as(usize, 2), owned.entries.len);
    try std.testing.expectEqual(@as(u32, 0xc0000207), owned.entries[0].address.ipv4);
    try std.testing.expectEqual(.ipv6, std.meta.activeTag(owned.entries[1].address));
    if (transport != .iptables) {
        try std.testing.expect(owned.entries[1].remaining_ms.? > 0);
        try std.testing.expect(owned.entries[1].remaining_ms.? <= 30_000);
        try std.testing.expect(owned.entries[0].remaining_ms == null);
    }
    var reopened = try inspection.Inspector.open(std.testing.allocator, reader.installation, .{});
    reopened.ipset_path = reader.ipset_path;
    defer reopened.close();
    var restart = try reopened.inspect();
    defer restart.deinit();
    try std.testing.expectEqualSlices(u8, &owned.fingerprint, &restart.fingerprint);
    var collision_id = reader.installation;
    collision_id.id[15] = 0x42;
    var collision = try inspection.Inspector.open(std.testing.allocator, collision_id, .{});
    collision.ipset_path = reader.ipset_path;
    defer collision.close();
    try std.testing.expectError(error.ForeignState, collision.inspect());
    if (transport == .nftables) try fixtureCommand(&.{ "/usr/sbin/nft", "list", "table", "inet", name });
    if (transport == .ipset) try fixtureCommand(&.{ reader.ipset_path, "save" });
    if (transport == .iptables) try fixtureCommand(&.{ reader.iptables_path, "-S" });
    if (transport == .nftables) try fixtureCommand(&.{ "/usr/sbin/nft", "add", "chain", "inet", name, "unexpected" }) else try fixtureCommand(&.{ reader.iptables_path, "-I", name, "-p", "tcp", "--dport", "22", "-j", "DROP" });
    try std.testing.expectError(error.ForeignState, reader.inspect());
    const foreign_after = try captureForeign(&reader);
    defer foreign_after.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, foreign_before.stdout, foreign_after.stdout);
}

fn isolatedTransport() !inspection.Transport {
    const selected = sys.getenv("F2Z_NATIVE_FIREWALL_TRANSPORT") orelse return error.SkipZigTest;
    shared.runtime.set(std.testing.io);
    var current_buf: [std.fs.max_path_bytes]u8 = undefined;
    var init_buf: [std.fs.max_path_bytes]u8 = undefined;
    const current = current_buf[0..try std.Io.Dir.readLinkAbsolute(std.testing.io, "/proc/self/ns/net", &current_buf)];
    const initial = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse init_buf[0..try std.Io.Dir.readLinkAbsolute(std.testing.io, "/proc/1/ns/net", &init_buf)];
    try std.testing.expect(!std.mem.eql(u8, current, initial));
    // Why: Each case enters its own fresh network namespace, so fixture rules never accumulate in the one the runner started in.
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;
    return std.meta.stringToEnum(inspection.Transport, selected) orelse error.InvalidFixture;
}

fn fixtureForeign(reader: *inspection.Inspector) !void {
    switch (reader.installation.transport) {
        .nftables => {
            try fixtureCommand(&.{ "/usr/sbin/nft", "add", "table", "inet", "f2z_fixture_foreign" });
            try fixtureCommand(&.{ "/usr/sbin/nft", "add", "chain", "inet", "f2z_fixture_foreign", "sentinel" });
        },
        .iptables => try fixtureCommand(&.{ reader.iptables_path, "-N", "f2z_fixture_foreign" }),
        .ipset => try fixtureCommand(&.{ reader.ipset_path, "create", "f2z_fixture_foreign", "hash:net" }),
    }
}
fn captureForeign(reader: *inspection.Inspector) !command.Result {
    const result = try command.run(std.testing.allocator, switch (reader.installation.transport) {
        .nftables => &.{ "/usr/sbin/nft", "list", "table", "inet", "f2z_fixture_foreign" },
        .iptables => &.{ reader.iptables_path, "-S", "f2z_fixture_foreign" },
        .ipset => &.{ reader.ipset_path, "save", "f2z_fixture_foreign" },
    }, 2000);
    errdefer result.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u8, 0), result.code);
    return result;
}

fn fixtureCommand(argv: []const []const u8) !void {
    const result = try command.run(std.testing.allocator, argv, 2000);
    defer result.deinit(std.testing.allocator);
    if (result.code != 0) {
        std.debug.print("fixture command failed: {s}\n", .{result.stderr});
        return error.FixtureCommandFailed;
    }
}
fn fixtureTools(reader: *inspection.Inspector, name: []const u8, marker: []const u8) !void {
    for ([_][]const u8{ reader.iptables_path, reader.ip6tables_path }, 0..) |binary, index| {
        try fixtureCommand(&.{ binary, "-N", name });
        if (reader.installation.transport == .ipset) {
            var set_buf: [31]u8 = undefined;
            const set = try std.fmt.bufPrint(&set_buf, "{s}_{s}", .{ name, if (index == 0) "4" else "6" });
            try fixtureCommand(&.{ reader.ipset_path, "create", set, "hash:ip", "family", if (index == 0) "inet" else "inet6", "timeout", "0" });
            try fixtureCommand(&.{ reader.ipset_path, "add", set, if (index == 0) "192.0.2.7" else "2001:db8::7", "timeout", if (index == 0) "0" else "30" });
            try fixtureCommand(&.{ binary, "-A", name, "-m", "set", "--match-set", set, "src", "-j", "DROP" });
        } else try fixtureCommand(&.{ binary, "-A", name, "-s", if (index == 0) "192.0.2.7" else "2001:db8::7", "-j", "DROP" });
        try fixtureCommand(&.{ binary, "-A", name, "-m", "comment", "--comment", marker, "-j", "RETURN" });
        try fixtureCommand(&.{ binary, "-I", "INPUT", "-m", "comment", "--comment", marker, "-j", name });
    }
}
fn fixtureNft(name: []const u8, marker: []const u8) !void {
    var sock = try nl.NetlinkSocket.init(linux.NETLINK.NETFILTER);
    defer sock.close();
    try sock.setRecvTimeout(2000);
    var payloads: [8][1024]u8 align(4) = undefined;
    const data = [_][]const u8{
        try nft.buildOwnedTablePayload(&payloads[0], name, marker),
        try nft.buildSetPayload(&payloads[1], nl.NFPROTO.INET, name, "banned_ipv4", 1, nft.NFT_TYPE.IPV4_ADDR, 4, 0),
        try nft.buildSetPayload(&payloads[2], nl.NFPROTO.INET, name, "banned_ipv6", 2, nft.NFT_TYPE.IPV6_ADDR, 16, 0),
        try nft.buildChainPayload(&payloads[3], nl.NFPROTO.INET, name, "input", 1, -1, "filter", 1),
        try nft.buildDropRulePayload(&payloads[4], nl.NFPROTO.INET, name, "input", "banned_ipv4", nl.NFPROTO.IPV4, 12, 4),
        try nft.buildDropRulePayload(&payloads[5], nl.NFPROTO.INET, name, "input", "banned_ipv6", nl.NFPROTO.IPV6, 8, 16),
        try nft.buildSetElemAddPayload(&payloads[6], nl.NFPROTO.INET, name, "banned_ipv4", &.{ 192, 0, 2, 7 }, 0),
        try nft.buildSetElemAddPayload(&payloads[7], nl.NFPROTO.INET, name, "banned_ipv6", &.{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 }, 30_000),
    };
    var batch_buf: [8192]u8 align(4) = undefined;
    var batch = nl.Batch.init(&batch_buf);
    try batch.begin(sock.nextSeq(), sock.port_id, nl.NFNL.SUBSYS_NFTABLES);
    var sequences: [8]u32 = undefined;
    const kinds = [_]u16{ nft.NFT_MSG.NEWTABLE, nft.NFT_MSG.NEWSET, nft.NFT_MSG.NEWSET, nft.NFT_MSG.NEWCHAIN, nft.NFT_MSG.NEWRULE, nft.NFT_MSG.NEWRULE, nft.NFT_MSG.NEWSETELEM, nft.NFT_MSG.NEWSETELEM };
    for (data, kinds, 0..) |payload, kind, index| {
        sequences[index] = sock.nextSeq();
        try batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, kind), linux.NLM_F_REQUEST | linux.NLM_F_ACK | linux.NLM_F_CREATE | linux.NLM_F_EXCL, sequences[index], sock.port_id, payload);
    }
    try sock.send(try batch.commit(sock.nextSeq(), sock.port_id, nl.NFNL.SUBSYS_NFTABLES));
    var ack: [8192]u8 align(4) = undefined;
    try sock.drainAck(&sequences, &ack);
}

fn admissionReader(transport: inspection.Transport) !inspection.Inspector {
    var reader = try inspection.Inspector.open(std.testing.allocator, .{ .id = @as([16]u8, @splat(0x51)), .transport = transport }, .{});
    if (sys.getenv("F2Z_NATIVE_IPSET_PATH")) |path| reader.ipset_path = path;
    return reader;
}
fn intentFor(reader: *const inspection.Inspector) inspection.DurableInstallationIntent {
    return .{ .installation = reader.installation, .intent_id = @as([32]u8, @splat(0x61)), .revision = 1 };
}
fn fixtureMembers(reader: *inspection.Inspector, finite: bool) !void {
    var name_buf: [28]u8 = undefined;
    const name = reader.installation.name(&name_buf);
    if (reader.installation.transport == .nftables) {
        try fixtureCommand(&.{ "/usr/sbin/nft", "add", "element", "inet", name, "banned_ipv4", "{", "192.0.2.7", "}" });
        if (finite) try fixtureCommand(&.{ "/usr/sbin/nft", "add", "element", "inet", name, "banned_ipv6", "{", "2001:db8::7", "timeout", "30s", "}" }) else try fixtureCommand(&.{ "/usr/sbin/nft", "add", "element", "inet", name, "banned_ipv6", "{", "2001:db8::7", "}" });
        return;
    }
    for ([_][]const u8{ reader.iptables_path, reader.ip6tables_path }, 0..) |binary, index| {
        const address = if (index == 0) "192.0.2.7" else "2001:db8::7";
        if (reader.installation.transport == .iptables) try fixtureCommand(&.{ binary, "-I", name, "1", "-s", address, "-j", "DROP" }) else {
            var buf: [31]u8 = undefined;
            const set = try std.fmt.bufPrint(&buf, "{s}_{s}", .{ name, if (index == 0) "4" else "6" });
            try fixtureCommand(&.{ reader.ipset_path, "add", set, address, "timeout", if (finite and index == 1) "30" else "0" });
        }
    }
}
fn captureScaffold(reader: *inspection.Inspector) ![]u8 {
    var text = std.array_list.Managed(u8).init(std.testing.allocator);
    errdefer text.deinit();
    if (reader.installation.transport == .nftables) {
        const result = try command.run(std.testing.allocator, &.{ "/usr/sbin/nft", "-nn", "list", "ruleset" }, 2000);
        defer result.deinit(std.testing.allocator);
        try std.testing.expectEqual(@as(u8, 0), result.code);
        try text.appendSlice(result.stdout);
    } else {
        for ([_][]const u8{ reader.iptables_path, reader.ip6tables_path }) |binary| {
            const result = try command.run(std.testing.allocator, &.{ binary, "-S" }, 2000);
            defer result.deinit(std.testing.allocator);
            try std.testing.expectEqual(@as(u8, 0), result.code);
            try text.appendSlice(result.stdout);
        }
        if (reader.installation.transport == .ipset) {
            const result = try command.run(std.testing.allocator, &.{ reader.ipset_path, "save" }, 2000);
            defer result.deinit(std.testing.allocator);
            try std.testing.expectEqual(@as(u8, 0), result.code);
            try text.appendSlice(result.stdout);
        }
    }
    return text.toOwnedSlice();
}
fn expectAdmissionRefused(reader: *inspection.Inspector) !void {
    if (reader.admitInstallation(intentFor(reader))) |value| {
        var result = value;
        defer result.deinit();
        return error.UnexpectedAdmission;
    } else |err| switch (err) {
        error.ForeignState, error.Incomplete, error.UnknownState => {},
        else => return err,
    }
}

test "kernel: native firewall: isolated admission creates both families and preserves owned restart" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    defer reader.close();
    try fixtureForeign(&reader);
    const foreign_before = try captureForeign(&reader);
    defer foreign_before.deinit(std.testing.allocator);
    var created = try reader.admitInstallation(intentFor(&reader));
    defer created.deinit();
    if (created == .uncertain) {
        const detail = created.uncertain;
        std.debug.print("native firewall admission: backend={s} stage={s} cause={s} mutation={s}\n", .{
            @tagName(detail.backend), @tagName(detail.stage), @errorName(detail.cause), @tagName(detail.mutation),
        });
    }
    try std.testing.expect(created == .installed);
    try std.testing.expect(created.installed.created);
    try std.testing.expectEqual(.owned, created.installed.snapshot.state);
    try std.testing.expectEqual(@as(usize, 0), created.installed.snapshot.entries.len);
    try fixtureMembers(&reader, true);
    var before = try reader.inspect();
    defer before.deinit();
    var reopened = try admissionReader(transport);
    defer reopened.close();
    var admitted = try reopened.admitInstallation(intentFor(&reopened));
    defer admitted.deinit();
    try std.testing.expect(admitted == .installed);
    try std.testing.expect(!admitted.installed.created);
    const after = &admitted.installed.snapshot;
    try std.testing.expectEqualSlices(u8, &before.fingerprint, &after.fingerprint);
    try std.testing.expectEqual(@as(usize, 2), after.entries.len);
    if (transport != .iptables) try std.testing.expect(after.entries[1].remaining_ms.? <= before.entries[1].remaining_ms.?);
    var collision = try admissionReader(transport);
    defer collision.close();
    collision.installation.id[15] = 0x72;
    try expectAdmissionRefused(&collision);
    const foreign_after = try captureForeign(&reader);
    defer foreign_after.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, foreign_before.stdout, foreign_after.stdout);
}

test "kernel: native firewall: isolated admission never adopts unmarked partial objects" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    defer reader.close();
    var name_buf: [28]u8 = undefined;
    const name = reader.installation.name(&name_buf);
    switch (transport) {
        .nftables => try fixtureCommand(&.{ "/usr/sbin/nft", "add", "table", "inet", name }),
        .iptables => try fixtureCommand(&.{ reader.iptables_path, "-N", name }),
        .ipset => {
            var buf: [31]u8 = undefined;
            const set = try std.fmt.bufPrint(&buf, "{s}_4", .{name});
            try fixtureCommand(&.{ reader.ipset_path, "create", set, "hash:ip", "family", "inet", "timeout", "0" });
        },
    }
    const before = try captureScaffold(&reader);
    defer std.testing.allocator.free(before);
    try expectAdmissionRefused(&reader);
    const after = try captureScaffold(&reader);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

test "kernel: native firewall: isolated admission refuses known-owned incomplete scaffolds without cleanup" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    defer reader.close();
    var result = try reader.admitInstallation(intentFor(&reader));
    defer result.deinit();
    try std.testing.expect(result == .installed);
    try fixtureMembers(&reader, false);
    var name_buf: [28]u8 = undefined;
    var marker_buf: [44]u8 = undefined;
    const name = reader.installation.name(&name_buf);
    const marker = reader.installation.marker(&marker_buf);
    if (transport == .nftables) try fixtureCommand(&.{ "/usr/sbin/nft", "flush", "chain", "inet", name, "input" }) else try fixtureCommand(&.{ reader.iptables_path, "-D", "INPUT", "-m", "comment", "--comment", marker, "-j", name });
    const before = try captureScaffold(&reader);
    defer std.testing.allocator.free(before);
    try expectAdmissionRefused(&reader);
    const after = try captureScaffold(&reader);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

test "kernel: native firewall: isolated admission interruption stays uncertain until complete inspection" {
    const selected = try isolatedTransport();
    const steps: usize = switch (selected) {
        .nftables => 1,
        .iptables => 6,
        .ipset => 10,
    };
    for (1..steps + 1) |step| {
        _ = try isolatedTransport();
        var reader = try admissionReader(selected);
        defer reader.close();
        reader.test_fault_after_mutations = step;
        var failed = try reader.admitInstallation(intentFor(&reader));
        defer failed.deinit();
        try std.testing.expect(failed == .uncertain);
        try std.testing.expectEqual(selected, failed.uncertain.backend);
        try std.testing.expectEqual(inspection.OperationStage.admission_dispatch, failed.uncertain.stage);
        try std.testing.expectEqual(error.Timeout, failed.uncertain.cause);
        try std.testing.expectEqual(inspection.MutationDisposition.outcome_uncertain, failed.uncertain.mutation);
        reader.test_fault_after_mutations = null;
        const before = try captureScaffold(&reader);
        defer std.testing.allocator.free(before);
        if (step == steps) {
            var recovered = try reader.admitInstallation(intentFor(&reader));
            defer recovered.deinit();
            try std.testing.expect(recovered == .installed);
            try std.testing.expect(!recovered.installed.created);
        } else try expectAdmissionRefused(&reader);
        const after = try captureScaffold(&reader);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
    }
}

test "native firewall: invalid admission token and unavailable tool fail before mutation" {
    var reader = try inspection.Inspector.open(std.testing.allocator, .{ .id = @as([16]u8, @splat(1)), .transport = .iptables }, .{});
    reader.iptables_path = "/nonexistent/fail2zig-fixture-iptables";
    defer reader.close();
    var intent = intentFor(&reader);
    intent.revision = 0;
    try std.testing.expectError(error.InvalidInstallation, reader.admitInstallation(intent));
    intent = intentFor(&reader);
    try std.testing.expectError(error.ToolUnavailable, reader.admitInstallation(intent));
}

test "kernel: native firewall: isolated denied admission leaves kernel unchanged" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    defer reader.close();
    const before = try captureScaffold(&reader);
    defer std.testing.allocator.free(before);
    // Why: The capability is dropped in a forked child so the parent keeps CAP_NET_ADMIN for the before and after readbacks.
    const child = try sys.fork();
    if (child == 0) {
        // Why: 0x20080522 is _LINUX_CAPABILITY_VERSION_3 in linux/capability.h and prctl option 24 is PR_CAPBSET_DROP in linux/prctl.h.
        var header = std.mem.zeroes(linux.cap_user_header_t);
        header.version = 0x20080522;
        var data: [2]linux.cap_user_data_t = undefined;
        if (linux.errno(linux.capget(&header, &data[0])) != .SUCCESS) std.process.exit(10);
        if (linux.errno(linux.prctl(24, linux.CAP.NET_ADMIN, 0, 0, 0)) != .SUCCESS) std.process.exit(11);
        const mask = ~(@as(u32, 1) << linux.CAP.NET_ADMIN);
        data[0].effective &= mask;
        data[0].permitted &= mask;
        data[0].inheritable &= mask;
        if (linux.errno(linux.capset(&header, &data[0])) != .SUCCESS) std.process.exit(12);
        if (reader.admitInstallation(intentFor(&reader))) |value| {
            var result = value;
            result.deinit();
            std.process.exit(13);
        } else |err| {
            std.process.exit(if (err == error.PermissionDenied or err == error.UnknownState) @as(u8, 0) else 14);
        }
    }
    const waited = sys.waitpid(child, 0);
    try std.testing.expect(std.posix.W.IFEXITED(waited.status));
    try std.testing.expectEqual(@as(u8, 0), std.posix.W.EXITSTATUS(waited.status));
    const after = try captureScaffold(&reader);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

fn effectToken(reader: *const inspection.Inspector, v6: bool, operation: inspection.EffectOperation) !inspection.DispatchToken {
    return .{ .installation = reader.installation, .effect_id = @as([32]u8, @splat(0x71)), .aggregate_revision = 1, .scope = .{ .subject = inspection.canonical_scope.Subject.host(try @import("shared").IpAddress.parse(if (v6) "2001:db8::7" else "192.0.2.7")) }, .operation = operation };
}

fn scopedEffectToken(reader: *const inspection.Inspector, identity: u8, scope: inspection.CanonicalScope, operation: inspection.EffectOperation) inspection.DispatchToken {
    return .{ .installation = reader.installation, .effect_id = @as([32]u8, @splat(identity)), .aggregate_revision = 1, .scope = scope, .operation = operation };
}

test "native firewall: nft scoped rule builder covers bounded network protocol and port parts" {
    const canonical = inspection.canonical_scope;
    const scopes = [_]canonical.Scope{
        .{
            .subject = try canonical.Subject.parseNetwork("2001:db8:1::/64"),
            .protocols = try canonical.Protocols.one(.tcp),
            .ports = try canonical.Ports.list(&.{canonical.PortRange.one(443)}),
        },
        .{
            .subject = try canonical.Subject.parseNetwork("198.51.100.0/24"),
            .protocols = try canonical.Protocols.one(.udp),
            .ports = try canonical.Ports.list(&.{ canonical.PortRange.one(53), .{ .first = 8000, .last = 8010 } }),
        },
        .{
            .subject = canonical.Subject.host(try @import("shared").IpAddress.parse("2001:db8::7")),
            .protocols = try canonical.Protocols.one(.icmp_v6),
        },
    };
    const expected_parts = [_]usize{ 1, 2, 1 };
    const userdata = @as([144]u8, @splat(0x5a));
    for (scopes, expected_parts) |scope, expected| {
        try std.testing.expectEqual(expected, try nft.scopeRulePartCount(scope));
        for (0..expected) |part| {
            var first_buf: [2048]u8 align(4) = undefined;
            var second_buf: [2048]u8 align(4) = undefined;
            const first_payload = try nft.buildScopedDropRulePayload(&first_buf, "f2z_scope", "input", scope, part, &userdata);
            const second_payload = try nft.buildScopedDropRulePayload(&second_buf, "f2z_scope", "input", scope, part, &userdata);
            try std.testing.expectEqualSlices(u8, first_payload, second_payload);
            try std.testing.expect(first_payload.len > userdata.len);
        }
        var invalid_buf: [2048]u8 align(4) = undefined;
        try std.testing.expectError(error.InvalidRulePart, nft.buildScopedDropRulePayload(&invalid_buf, "f2z_scope", "input", scope, expected, &userdata));
    }
}

test "native firewall: scoped rule metadata is canonical bounded and rejects malformed identity" {
    const canonical = inspection.canonical_scope;
    const scope = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("198.51.100.0/24"),
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{ canonical.PortRange.one(35271), .{ .first = 35280, .last = 35282 } }),
    };
    const metadata = inspection.ScopedRuleMetadata{
        .effect_id = @as([32]u8, @splat(0x6a)),
        .part = 1,
        .count = 2,
        .deadline_us = 9_000_000,
        .scope = scope,
    };
    const wire = try metadata.encode();
    try std.testing.expectEqualDeep(metadata, try inspection.ScopedRuleMetadata.decode(&wire));
    try std.testing.expectError(error.UnknownState, inspection.ScopedRuleMetadata.decode(wire[0 .. wire.len - 1]));
    for ([_]usize{ 4, 5, 6, 7, 48, 49, 50, 63 }) |index| {
        var malformed = wire;
        malformed[index] +%= 1;
        try std.testing.expectError(error.UnknownState, inspection.ScopedRuleMetadata.decode(&malformed));
    }
    var unused_deadline = inspection.ScopedRuleMetadata{
        .effect_id = @as([32]u8, @splat(0x6b)),
        .part = 0,
        .count = 2,
        .deadline_us = null,
        .scope = scope,
    };
    var noncanonical = try unused_deadline.encode();
    noncanonical[40] = 1;
    try std.testing.expectError(error.UnknownState, inspection.ScopedRuleMetadata.decode(&noncanonical));
    unused_deadline.effect_id = @as([32]u8, @splat(0));
    try std.testing.expectError(error.UnsupportedScope, unused_deadline.encode());
    unused_deadline.effect_id = @as([32]u8, @splat(0x6b));
    unused_deadline.deadline_us = -1;
    try std.testing.expectError(error.UnsupportedDeadline, unused_deadline.encode());
}

test "native firewall: richer scope never falls back when selected fixed-argv tool is missing" {
    var reader = try admissionReader(.ipset);
    reader.ipset_path = "/nonexistent/fail2zig-fixture-ipset";
    reader.iptables_path = "/nonexistent/fail2zig-fixture-iptables";
    defer reader.close();
    const canonical = inspection.canonical_scope;
    const scope = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("198.51.100.0/24"),
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(35271)}),
    };
    try std.testing.expectError(error.ToolUnavailable, reader.applyExact(scopedEffectToken(&reader, 0x6c, scope, .{ .ensure_present = .permanent }), .{ .wall_us = 100 }));
}
fn applyVerified(reader: *inspection.Inspector, token: inspection.DispatchToken) !inspection.EffectResult {
    var result = try reader.applyExact(token, .{ .wall_us = shared.clock.microTimestamp() });
    errdefer result.deinit();
    if (result == .uncertain) {
        std.debug.print("exact effect uncertain: {s}\n", .{@errorName(result.uncertain.cause)});
        return error.UnexpectedUncertainty;
    }
    return result;
}
test "native firewall: exact intent rejects invalid scope expired deadline and overflow before I/O" {
    var reader = try admissionReader(.ipset);
    reader.ipset_path = "/not/a/tool";
    reader.iptables_path = "/not/a/tool";
    var token = try effectToken(&reader, false, .{ .ensure_present = .{ .finite_deadline_us = 100 } });
    try std.testing.expectError(error.ExpiredIntent, reader.applyExact(token, .{ .wall_us = 100 }));
    token.operation = .{ .ensure_present = .{ .finite_deadline_us = std.math.maxInt(i64) } };
    try std.testing.expectError(error.UnsupportedDeadline, reader.applyExact(token, .{ .wall_us = 100 }));
    token.scope.subject.prefix = 24;
    try std.testing.expectError(error.UnsupportedScope, reader.applyExact(token, .{ .wall_us = 100 }));
    token.scope.subject.prefix = 32;
    token.aggregate_revision = 0;
    try std.testing.expectError(error.InvalidInstallation, reader.applyExact(token, .{ .wall_us = 100 }));
}
test "kernel: native firewall: isolated exact permanent dual-family duplicate release foreign preservation" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    try fixtureForeign(&reader);
    const foreign_before = try captureForeign(&reader);
    defer foreign_before.deinit(std.testing.allocator);
    for ([_]bool{ false, true }) |v6| {
        const token = try effectToken(&reader, v6, .{ .ensure_present = .permanent });
        var applied = try applyVerified(&reader, token);
        defer applied.deinit();
        try std.testing.expect(applied.verified.changed);
        const before = try captureScaffold(&reader);
        defer std.testing.allocator.free(before);
        var duplicate = try applyVerified(&reader, token);
        defer duplicate.deinit();
        try std.testing.expect(!duplicate.verified.changed);
        const after = try captureScaffold(&reader);
        defer std.testing.allocator.free(after);
        try std.testing.expectEqualSlices(u8, before, after);
    }
    for ([_]bool{ false, true }, 0..) |v6, index| {
        const token = try effectToken(&reader, v6, .ensure_absent);
        var removed = try applyVerified(&reader, token);
        defer removed.deinit();
        try std.testing.expectEqual(@as(usize, 1) - index, removed.verified.snapshot.entries.len);
        var duplicate = try applyVerified(&reader, token);
        defer duplicate.deinit();
        try std.testing.expect(!duplicate.verified.changed);
    }
    const foreign_after = try captureForeign(&reader);
    defer foreign_after.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, foreign_before.stdout, foreign_after.stdout);
}
test "kernel: native firewall: isolated exact uncertain acknowledged mutation reconciles same scope" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    const token = try effectToken(&reader, true, .{ .ensure_present = .permanent });
    reader.test_fault_after_mutations = 1;
    var failed = try reader.applyExact(token, .{ .wall_us = shared.clock.microTimestamp() });
    defer failed.deinit();
    try std.testing.expectEqual(.uncertain, std.meta.activeTag(failed));
    try std.testing.expectEqual(transport, failed.uncertain.backend);
    try std.testing.expectEqual(inspection.OperationStage.effect_dispatch, failed.uncertain.stage);
    try std.testing.expectEqual(error.Timeout, failed.uncertain.cause);
    try std.testing.expectEqual(inspection.MutationDisposition.outcome_uncertain, failed.uncertain.mutation);
    reader.test_fault_after_mutations = null;
    var recovered = try applyVerified(&reader, token);
    defer recovered.deinit();
    try std.testing.expect(!recovered.verified.changed);
    try std.testing.expectEqual(@as(usize, 1), recovered.verified.snapshot.entries.len);
}
test "kernel: native firewall: isolated finite retry retains original deadline and expires" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    const deadline = shared.clock.microTimestamp() + 3_000_000;
    for ([_]bool{ false, true }) |v6| {
        const token = try effectToken(&reader, v6, .{ .ensure_present = .{ .finite_deadline_us = deadline } });
        var result = try applyVerified(&reader, token);
        result.deinit();
    }
    shared.clock.sleep(1_100_000_000);
    for ([_]bool{ false, true }) |v6| {
        const token = try effectToken(&reader, v6, .{ .ensure_present = .{ .finite_deadline_us = deadline } });
        var retry = try applyVerified(&reader, token);
        defer retry.deinit();
        if (transport != .iptables) for (retry.verified.snapshot.entries) |entry| {
            try std.testing.expect(entry.remaining_ms.? <= 2000);
        };
    }
    const remaining = deadline + 1_100_000 - shared.clock.microTimestamp();
    if (remaining > 0) shared.clock.sleep(@as(u64, @intCast(remaining)) * 1000);
    var expired = try reader.inspect();
    defer expired.deinit();
    try std.testing.expectEqual(@as(usize, if (transport == .iptables) 2 else 0), expired.entries.len);
    for ([_]bool{ false, true }) |v6| {
        var release = try applyVerified(&reader, try effectToken(&reader, v6, .ensure_absent));
        release.deinit();
    }
}
const BetweenReads = struct {
    var wait_until_us: i64 = 0;
    var remove_v6: bool = false;
    var failed: bool = false;
    fn run(reader: *inspection.Inspector) void {
        if (!remove_v6) {
            const delta = wait_until_us - shared.clock.microTimestamp();
            if (delta > 0) shared.clock.sleep(@as(u64, @intCast(delta)) * std.time.ns_per_us);
            return;
        }
        var name_buf: [28]u8 = undefined;
        const name = reader.installation.name(&name_buf);
        var set_buf: [31]u8 = undefined;
        const set = std.fmt.bufPrint(&set_buf, "{s}_6", .{name}) catch {
            failed = true;
            return;
        };
        fixtureCommand(&.{ reader.ipset_path, "del", set, "2001:db8::7" }) catch {
            failed = true;
        };
    }
};

test "kernel: native firewall: isolated readback accepts kernel expiry between passes and refuses early removal" {
    const transport = try isolatedTransport();
    if (transport == .iptables) return error.SkipZigTest;
    if (transport == .nftables) return error.SkipZigTest;
    var reader = try admissionReader(transport);
    defer reader.close();
    var admitted = try reader.admitInstallation(intentFor(&reader));
    admitted.deinit();
    const deadline = shared.clock.microTimestamp() + 2_000_000;
    var expiring = try applyVerified(&reader, try effectToken(&reader, false, .{ .ensure_present = .{ .finite_deadline_us = deadline } }));
    expiring.deinit();
    var lasting = try applyVerified(&reader, try effectToken(&reader, true, .{ .ensure_present = .{ .finite_deadline_us = deadline + 60_000_000 } }));
    lasting.deinit();
    BetweenReads.wait_until_us = deadline + 1_100_000;
    BetweenReads.remove_v6 = false;
    reader.test_between_reads = BetweenReads.run;
    defer reader.test_between_reads = null;
    var after = try reader.inspect();
    defer after.deinit();
    try std.testing.expectEqual(@as(usize, 1), after.entries.len);
    try std.testing.expectEqual(.ipv6, std.meta.activeTag(after.entries[0].address));
    try std.testing.expectEqual(.exact_v1, after.structure_proof);
    BetweenReads.remove_v6 = true;
    try std.testing.expectError(error.Changed, reader.inspect());
    try std.testing.expect(!BetweenReads.failed);
}

test "kernel: native firewall: isolated fresh authority inspects selected transport without unrelated tools" {
    _ = try isolatedTransport();
    var reader = try admissionReader(.nftables);
    try reader.inspectReservedNamespace();
    try fixtureCommand(&.{ "/usr/sbin/nft", "add", "table", "ip6", "ordinary" });
    try fixtureCommand(&.{ "/usr/sbin/nft", "add", "chain", "ip6", "ordinary", "ordinary" });
    try reader.inspectReservedNamespace();
    try fixtureCommand(&.{ "/usr/sbin/nft", "add", "set", "ip6", "ordinary", "f2z_lost", "{", "type", "ipv6_addr", ";", "}" });
    try std.testing.expectError(error.ForeignState, reader.inspectReservedNamespace());
    try fixtureCommand(&.{ "/usr/sbin/nft", "delete", "set", "ip6", "ordinary", "f2z_lost" });
    try fixtureCommand(&.{ reader.ip6tables_path, "-t", "mangle", "-N", "fail2zig-old" });
    try std.testing.expectError(error.ForeignState, reader.inspectReservedNamespace());
    try fixtureCommand(&.{ reader.ip6tables_path, "-t", "mangle", "-X", "fail2zig-old" });
    reader.ipset_path = "/not/a/tool";
    reader.iptables_legacy_save_path = "/not/a/tool";
    reader.ip6tables_legacy_save_path = "/not/a/tool";
    try reader.inspectReservedNamespace();

    var fixed = try admissionReader(.iptables);
    fixed.ipset_path = "/not/a/tool";
    try fixed.inspectReservedNamespace();

    var sets = try admissionReader(.ipset);
    sets.ipset_path = "/not/a/tool";
    try std.testing.expectError(error.ToolUnavailable, sets.inspectReservedNamespace());
}

// Why: The peer is a forked child in its own network namespace, so packets cross a veth pair between two namespaces.
const PacketPeer = struct {
    pid: std.posix.pid_t,
    control: std.posix.fd_t,
    ready: std.posix.fd_t,
    fn init() !PacketPeer {
        const control = try sys.pipe2(.{ .CLOEXEC = true });
        var parent_only = false;
        errdefer {
            sys.close(control[1]);
            if (!parent_only) sys.close(control[0]);
        }
        const ready = try sys.pipe2(.{ .CLOEXEC = true });
        errdefer {
            sys.close(ready[0]);
            if (!parent_only) sys.close(ready[1]);
        }
        const pid = try sys.fork();
        if (pid == 0) {
            sys.close(control[1]);
            sys.close(ready[0]);
            packetPeerChild(control[0], ready[1]) catch |err| {
                std.debug.print("packet peer: {s}\n", .{@errorName(err)});
                linux.exit_group(41);
            };
            linux.exit_group(0);
        }
        sys.close(control[0]);
        sys.close(ready[1]);
        parent_only = true;
        errdefer {
            std.posix.kill(pid, std.posix.SIG.KILL) catch {};
            _ = sys.waitpid(pid, 0);
        }
        try expectPipeByte(ready[0], 1);
        try fixtureCommand(&.{ "/usr/sbin/ip", "link", "add", "target0", "type", "veth", "peer", "name", "peer0" });
        var pid_buf: [20]u8 = undefined;
        const pid_text = try std.fmt.bufPrint(&pid_buf, "{d}", .{pid});
        try fixtureCommand(&.{ "/usr/sbin/ip", "link", "set", "peer0", "netns", pid_text });
        try configurePeerInterface("target0", "192.0.2.1/24", "2001:db8::1/64");
        try std.testing.expectEqual(@as(usize, 1), try sys.write(control[1], &.{1}));
        try expectPipeByte(ready[0], 2);
        return .{ .pid = pid, .control = control[1], .ready = ready[0] };
    }
    fn deinit(self: *PacketPeer) void {
        sys.close(self.control);
        sys.close(self.ready);
        _ = sys.waitpid(self.pid, 0);
    }
    fn exchange(self: *PacketPeer, v6: bool, sequence: u8, delivered: bool) !void {
        try self.exchangeUdp(v6, 35271, sequence, delivered);
    }
    fn exchangeUdp(self: *PacketPeer, v6: bool, port: u16, sequence: u8, delivered: bool) !void {
        const receiver = try packetSocket(v6, if (v6) "2001:db8::1" else "192.0.2.1", port);
        defer sys.close(receiver);
        try self.send(.udp, v6, port, sequence);
        try expectPipeByte(self.ready, sequence);
        var fds = [_]std.posix.pollfd{.{ .fd = receiver, .events = std.posix.POLL.IN, .revents = 0 }};
        const count = try std.posix.poll(&fds, if (delivered) 1500 else 150);
        if (count != @intFromBool(delivered)) std.debug.print("udp packet mismatch: v6={} port={d} sequence={d} expected={} count={d}\n", .{ v6, port, sequence, delivered, count });
        try std.testing.expectEqual(@as(usize, @intFromBool(delivered)), count);
        if (delivered) {
            var byte: [16]u8 = undefined;
            const length = try sys.recv(fds[0].fd, &byte, 0);
            try std.testing.expectEqual(@as(usize, 1), length);
            try std.testing.expectEqual(sequence, byte[0]);
        }
    }
    fn exchangeTcp(self: *PacketPeer, v6: bool, port: u16, sequence: u8, delivered: bool) !void {
        const listener = try tcpListener(v6, if (v6) "2001:db8::1" else "192.0.2.1", port);
        defer sys.close(listener);
        try self.send(.tcp, v6, port, sequence);
        try expectPipeByte(self.ready, sequence);
        var fds = [_]std.posix.pollfd{.{ .fd = listener, .events = std.posix.POLL.IN, .revents = 0 }};
        const count = try std.posix.poll(&fds, if (delivered) 1500 else 150);
        if (count != @intFromBool(delivered)) std.debug.print("tcp packet mismatch: v6={} port={d} sequence={d} expected={} count={d}\n", .{ v6, port, sequence, delivered, count });
        try std.testing.expectEqual(@as(usize, @intFromBool(delivered)), count);
    }
    fn exchangeIcmpV6(self: *PacketPeer, sequence: u8, delivered: bool) !void {
        const receiver = try sys.socket(std.posix.AF.INET6, std.posix.SOCK.RAW | std.posix.SOCK.CLOEXEC, 58);
        defer sys.close(receiver);
        var address: std.Io.Threaded.PosixAddress = undefined;
        const address_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse("2001:db8::1", 0), &address);
        try sys.bind(receiver, &address.any, address_len);
        try self.send(.icmp_v6, true, 0, sequence);
        try expectPipeByte(self.ready, sequence);
        var fds = [_]std.posix.pollfd{.{ .fd = receiver, .events = std.posix.POLL.IN, .revents = 0 }};
        const count = try std.posix.poll(&fds, if (delivered) 1500 else 150);
        if (count != @intFromBool(delivered)) std.debug.print("icmpv6 packet mismatch: sequence={d} expected={} count={d}\n", .{ sequence, delivered, count });
        try std.testing.expectEqual(@as(usize, @intFromBool(delivered)), count);
    }
    const Kind = enum(u8) { udp = 1, tcp = 2, icmp_v6 = 3 };
    fn send(self: *PacketPeer, kind: Kind, v6: bool, port: u16, sequence: u8) !void {
        try std.testing.expectEqual(@as(usize, 5), try sys.write(self.control, &.{ @backingInt(kind), @intFromBool(v6), sequence, @intCast(port >> 8), @truncate(port) }));
    }
};
fn expectPipeByte(fd: std.posix.fd_t, expected: u8) !void {
    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 3000) != 1) return error.PeerTimeout;
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try std.posix.read(fd, &byte));
    try std.testing.expectEqual(expected, byte[0]);
}
fn configurePeerInterface(name: []const u8, v4: []const u8, v6: []const u8) !void {
    try fixtureCommand(&.{ "/usr/sbin/ip", "link", "set", name, "up" });
    try fixtureCommand(&.{ "/usr/sbin/ip", "address", "add", v4, "dev", name });
    try fixtureCommand(&.{ "/usr/sbin/ip", "-6", "address", "add", v6, "dev", name, "nodad" });
}
fn packetSocket(v6: bool, host: []const u8, port: u16) !std.posix.fd_t {
    const fd = try sys.socket(if (v6) std.posix.AF.INET6 else std.posix.AF.INET, std.posix.SOCK.DGRAM | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys.close(fd);
    var address: std.Io.Threaded.PosixAddress = undefined;
    const address_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse(host, port), &address);
    try sys.bind(fd, &address.any, address_len);
    return fd;
}
fn tcpListener(v6: bool, host: []const u8, port: u16) !std.posix.fd_t {
    const fd = try sys.socket(if (v6) std.posix.AF.INET6 else std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC, 0);
    errdefer sys.close(fd);
    var address: std.Io.Threaded.PosixAddress = undefined;
    const address_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse(host, port), &address);
    try sys.bind(fd, &address.any, address_len);
    try sys.listen(fd, 1);
    return fd;
}
fn packetPeerChild(control: std.posix.fd_t, ready: std.posix.fd_t) !void {
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;
    _ = try sys.write(ready, &.{1});
    try expectPipeByte(control, 1);
    try configurePeerInterface("peer0", "192.0.2.7/24", "2001:db8::7/64");
    const senders = [_]std.posix.fd_t{ try packetSocket(false, "192.0.2.7", 0), try packetSocket(true, "2001:db8::7", 0) };
    defer for (senders) |fd| sys.close(fd);
    _ = try sys.write(ready, &.{2});
    while (true) {
        var bytes: [5]u8 = undefined;
        const count = try std.posix.read(control, &bytes);
        if (count == 0) return;
        if (count != bytes.len) return error.PeerProtocol;
        const kind = std.enums.fromInt(PacketPeer.Kind, bytes[0]) orelse return error.PeerProtocol;
        const v6 = bytes[1] == 1;
        if (!v6 and bytes[1] != 0) return error.PeerProtocol;
        const port = (@as(u16, bytes[3]) << 8) | bytes[4];
        var target: std.Io.Threaded.PosixAddress = undefined;
        const target_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse(if (v6) "2001:db8::1" else "192.0.2.1", port), &target);
        switch (kind) {
            .udp => _ = try sys.sendto(senders[@intFromBool(v6)], bytes[2..3], 0, &target.any, target_len),
            .tcp => {
                const fd = try sys.socket(if (v6) std.posix.AF.INET6 else std.posix.AF.INET, std.posix.SOCK.STREAM | std.posix.SOCK.CLOEXEC | std.posix.SOCK.NONBLOCK, 0);
                defer sys.close(fd);
                var source: std.Io.Threaded.PosixAddress = undefined;
                const source_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse(if (v6) "2001:db8::7" else "192.0.2.7", 0), &source);
                try sys.bind(fd, &source.any, source_len);
                sys.connect(fd, &target.any, target_len) catch |err| switch (err) {
                    error.WouldBlock => {},
                    else => return err,
                };
            },
            .icmp_v6 => {
                if (!v6 or port != 0) return error.PeerProtocol;
                const fd = try sys.socket(std.posix.AF.INET6, std.posix.SOCK.RAW | std.posix.SOCK.CLOEXEC, 58);
                defer sys.close(fd);
                var source: std.Io.Threaded.PosixAddress = undefined;
                const source_len = std.Io.Threaded.addressToPosix(&try std.Io.net.IpAddress.parse("2001:db8::7", 0), &source);
                try sys.bind(fd, &source.any, source_len);
                const request = [_]u8{ 128, 0, 0, 0, 0, bytes[2], 0, bytes[2] };
                _ = try sys.sendto(fd, &request, 0, &target.any, target_len);
            },
        }
        _ = try sys.write(ready, bytes[2..3]);
        if (kind == .tcp) shared.clock.sleep(300 * std.time.ns_per_ms);
    }
}
test "kernel: native firewall: isolated benign namespace peer packets verify IPv4 IPv6 exact drop and release" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    var peer = try PacketPeer.init();
    defer peer.deinit();
    try peer.exchange(false, 10, true);
    try peer.exchange(true, 11, true);
    var v4 = try applyVerified(&reader, try effectToken(&reader, false, .{ .ensure_present = .permanent }));
    v4.deinit();
    try peer.exchange(false, 12, false);
    try peer.exchange(true, 13, true);
    var v6 = try applyVerified(&reader, try effectToken(&reader, true, .{ .ensure_present = .permanent }));
    v6.deinit();
    try peer.exchange(false, 14, false);
    try peer.exchange(true, 15, false);
    var release4 = try applyVerified(&reader, try effectToken(&reader, false, .ensure_absent));
    release4.deinit();
    try peer.exchange(false, 16, true);
    try peer.exchange(true, 17, false);
    var release6 = try applyVerified(&reader, try effectToken(&reader, true, .ensure_absent));
    release6.deinit();
    try peer.exchange(true, 18, true);
}

test "kernel: native firewall: isolated nftables realizes the frozen scoped packet cells and recovers uncertainty" {
    if (try isolatedTransport() != .nftables) return error.SkipZigTest;
    var reader = try admissionReader(.nftables);
    defer reader.close();
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    try std.testing.expect(admitted == .installed);
    var peer = try PacketPeer.init();
    defer peer.deinit();
    const canonical = inspection.canonical_scope;

    const host_deadline = shared.clock.microTimestamp() + 1_500_000;
    const host = try effectToken(&reader, false, .{ .ensure_present = .{ .finite_deadline_us = host_deadline } });
    var host_applied = try applyVerified(&reader, host);
    host_applied.deinit();
    try peer.exchangeUdp(false, 35271, 40, false);
    const host_wait = host_deadline + 100_000 - shared.clock.microTimestamp();
    if (host_wait > 0) shared.clock.sleep(@as(u64, @intCast(host_wait)) * std.time.ns_per_us);
    try peer.exchangeUdp(false, 35271, 41, true);

    const network_tcp = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("2001:db8::/64"),
        .protocols = try canonical.Protocols.one(.tcp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(443)}),
    };
    const network_tcp_token = scopedEffectToken(&reader, 0x72, network_tcp, .{ .ensure_present = .permanent });
    try peer.exchangeTcp(true, 443, 42, true);
    var network_tcp_applied = try applyVerified(&reader, network_tcp_token);
    network_tcp_applied.deinit();
    try peer.exchangeTcp(true, 443, 43, false);
    try peer.exchangeTcp(true, 444, 44, true);
    var network_tcp_duplicate = try applyVerified(&reader, network_tcp_token);
    defer network_tcp_duplicate.deinit();
    try std.testing.expect(!network_tcp_duplicate.verified.changed);

    const network_udp = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("192.0.2.0/24"),
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{ canonical.PortRange.one(35271), .{ .first = 35280, .last = 35282 } }),
    };
    const udp_deadline = shared.clock.microTimestamp() + 30 * std.time.us_per_s;
    const network_udp_token = scopedEffectToken(&reader, 0x73, network_udp, .{ .ensure_present = .{ .finite_deadline_us = udp_deadline } });
    var network_udp_applied = try applyVerified(&reader, network_udp_token);
    network_udp_applied.deinit();
    try peer.exchangeUdp(false, 35271, 45, false);
    try peer.exchangeUdp(false, 35281, 46, false);
    try peer.exchangeUdp(false, 35272, 47, true);
    const neighbor_udp = canonical.Scope{
        .subject = network_udp.subject,
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(35272)}),
    };
    const neighbor_udp_token = scopedEffectToken(&reader, 0x74, neighbor_udp, .{ .ensure_present = .permanent });
    var neighbor_applied = try applyVerified(&reader, neighbor_udp_token);
    neighbor_applied.deinit();
    try peer.exchangeUdp(false, 35272, 48, false);
    var neighbor_removed = try applyVerified(&reader, scopedEffectToken(&reader, 0x74, neighbor_udp, .ensure_absent));
    neighbor_removed.deinit();
    try peer.exchangeUdp(false, 35272, 49, true);
    try peer.exchangeUdp(false, 35281, 50, false);

    var reopened = try admissionReader(.nftables);
    defer reopened.close();
    var tcp_observed = try reopened.observeExact(network_tcp_token, .{ .wall_us = shared.clock.microTimestamp() });
    defer tcp_observed.deinit();
    try std.testing.expect(tcp_observed.matches_desired);
    var udp_observed = try reopened.observeExact(network_udp_token, .{ .wall_us = shared.clock.microTimestamp() });
    defer udp_observed.deinit();
    try std.testing.expect(udp_observed.matches_desired);

    const icmp_v6 = canonical.Scope{
        .subject = try canonical.Subject.parseHost("2001:db8::7"),
        .protocols = try canonical.Protocols.one(.icmp_v6),
    };
    const icmp_finite = scopedEffectToken(&reader, 0x75, icmp_v6, .{ .ensure_present = .{ .finite_deadline_us = shared.clock.microTimestamp() + 30 * std.time.us_per_s } });
    const icmp_token = scopedEffectToken(&reader, 0x75, icmp_v6, .{ .ensure_present = .permanent });
    try peer.exchangeIcmpV6(54, true);
    var finite_icmp_applied = try applyVerified(&reader, icmp_finite);
    finite_icmp_applied.deinit();
    try peer.exchangeIcmpV6(55, false);
    reader.test_fault_after_mutations = 1;
    var uncertain = try reader.applyExact(icmp_token, .{ .wall_us = shared.clock.microTimestamp() });
    defer uncertain.deinit();
    try std.testing.expect(uncertain == .uncertain);
    try std.testing.expectEqual(reader.installation.transport, uncertain.uncertain.backend);
    try std.testing.expectEqual(inspection.OperationStage.effect_dispatch, uncertain.uncertain.stage);
    try std.testing.expectEqual(error.Timeout, uncertain.uncertain.cause);
    try std.testing.expectEqual(inspection.MutationDisposition.outcome_uncertain, uncertain.uncertain.mutation);
    reader.test_fault_after_mutations = null;
    try peer.exchangeIcmpV6(56, false);
    try peer.exchangeUdp(true, 35271, 51, true);
    var recovered = try applyVerified(&reader, icmp_token);
    defer recovered.deinit();
    try std.testing.expect(!recovered.verified.changed);

    var remove_icmp = try applyVerified(&reader, scopedEffectToken(&reader, 0x75, icmp_v6, .ensure_absent));
    remove_icmp.deinit();
    try peer.exchangeIcmpV6(57, true);
    var remove_udp = try applyVerified(&reader, scopedEffectToken(&reader, 0x73, network_udp, .ensure_absent));
    remove_udp.deinit();
    try peer.exchangeUdp(false, 35281, 52, true);
    var remove_tcp = try applyVerified(&reader, scopedEffectToken(&reader, 0x72, network_tcp, .ensure_absent));
    remove_tcp.deinit();
    try peer.exchangeTcp(true, 443, 53, true);
}

test "kernel: native firewall: isolated fixed argv realizes the frozen scoped packet cells and exposes partial writes" {
    const transport = try isolatedTransport();
    if (transport == .nftables) return error.SkipZigTest;
    var reader = try admissionReader(transport);
    defer reader.close();
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    try std.testing.expect(admitted == .installed);
    var peer = try PacketPeer.init();
    defer peer.deinit();
    const canonical = inspection.canonical_scope;

    const host_deadline = shared.clock.microTimestamp() + 1_500_000;
    const host = try effectToken(&reader, false, .{ .ensure_present = .{ .finite_deadline_us = host_deadline } });
    var host_applied = try applyVerified(&reader, host);
    host_applied.deinit();
    try peer.exchangeUdp(false, 35271, 60, false);
    const host_wait = host_deadline + (if (transport == .ipset) @as(i64, 1_100_000) else 100_000) - shared.clock.microTimestamp();
    if (host_wait > 0) shared.clock.sleep(@as(u64, @intCast(host_wait)) * std.time.ns_per_us);
    // Why: The iptables rule has no kernel expiry, so only ipset is expected to deliver the packet after the deadline.
    try peer.exchangeUdp(false, 35271, 61, transport == .ipset);
    var host_removed = try applyVerified(&reader, try effectToken(&reader, false, .ensure_absent));
    host_removed.deinit();
    try peer.exchangeUdp(false, 35271, 62, true);

    const network_tcp = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("2001:db8::/64"),
        .protocols = try canonical.Protocols.one(.tcp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(443)}),
    };
    const network_tcp_token = scopedEffectToken(&reader, 0x82, network_tcp, .{ .ensure_present = .permanent });
    var network_tcp_applied = try applyVerified(&reader, network_tcp_token);
    network_tcp_applied.deinit();
    try peer.exchangeTcp(true, 443, 63, false);
    try peer.exchangeTcp(true, 444, 64, true);
    var network_tcp_duplicate = try applyVerified(&reader, network_tcp_token);
    defer network_tcp_duplicate.deinit();
    try std.testing.expect(!network_tcp_duplicate.verified.changed);

    const network_udp = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("192.0.2.0/24"),
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{ canonical.PortRange.one(35271), .{ .first = 35280, .last = 35282 } }),
    };
    const network_udp_token = scopedEffectToken(&reader, 0x83, network_udp, .{ .ensure_present = .{ .finite_deadline_us = shared.clock.microTimestamp() + 30 * std.time.us_per_s } });
    var network_udp_applied = try applyVerified(&reader, network_udp_token);
    network_udp_applied.deinit();
    try peer.exchangeUdp(false, 35271, 65, false);
    try peer.exchangeUdp(false, 35281, 66, false);
    try peer.exchangeUdp(false, 35272, 67, true);
    const neighbor_udp = canonical.Scope{
        .subject = network_udp.subject,
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(35272)}),
    };
    var neighbor_applied = try applyVerified(&reader, scopedEffectToken(&reader, 0x84, neighbor_udp, .{ .ensure_present = .permanent }));
    neighbor_applied.deinit();
    try peer.exchangeUdp(false, 35272, 68, false);
    var neighbor_removed = try applyVerified(&reader, scopedEffectToken(&reader, 0x84, neighbor_udp, .ensure_absent));
    neighbor_removed.deinit();
    try peer.exchangeUdp(false, 35272, 69, true);
    try peer.exchangeUdp(false, 35281, 70, false);

    var reopened = try admissionReader(transport);
    defer reopened.close();
    var tcp_observed = try reopened.observeExact(network_tcp_token, .{ .wall_us = shared.clock.microTimestamp() });
    defer tcp_observed.deinit();
    try std.testing.expect(tcp_observed.matches_desired);
    var udp_observed = try reopened.observeExact(network_udp_token, .{ .wall_us = shared.clock.microTimestamp() });
    defer udp_observed.deinit();
    try std.testing.expect(udp_observed.matches_desired);

    const icmp_v6 = canonical.Scope{
        .subject = try canonical.Subject.parseHost("2001:db8::7"),
        .protocols = try canonical.Protocols.one(.icmp_v6),
    };
    const icmp_finite = scopedEffectToken(&reader, 0x85, icmp_v6, .{ .ensure_present = .{ .finite_deadline_us = shared.clock.microTimestamp() + 30 * std.time.us_per_s } });
    const icmp_permanent = scopedEffectToken(&reader, 0x85, icmp_v6, .{ .ensure_present = .permanent });
    var icmp_applied = try applyVerified(&reader, icmp_finite);
    icmp_applied.deinit();
    try peer.exchangeIcmpV6(71, false);
    var icmp_prolonged = try applyVerified(&reader, icmp_permanent);
    icmp_prolonged.deinit();
    var icmp_duplicate = try applyVerified(&reader, icmp_permanent);
    defer icmp_duplicate.deinit();
    try std.testing.expect(!icmp_duplicate.verified.changed);
    var icmp_removed = try applyVerified(&reader, scopedEffectToken(&reader, 0x85, icmp_v6, .ensure_absent));
    icmp_removed.deinit();
    try peer.exchangeIcmpV6(72, true);
    reader.test_fault_after_mutations = 1;
    var uncertain = try reader.applyExact(icmp_permanent, .{ .wall_us = shared.clock.microTimestamp() });
    defer uncertain.deinit();
    try std.testing.expect(uncertain == .uncertain);
    try std.testing.expectEqual(transport, uncertain.uncertain.backend);
    try std.testing.expectEqual(inspection.OperationStage.effect_dispatch, uncertain.uncertain.stage);
    try std.testing.expectEqual(error.Timeout, uncertain.uncertain.cause);
    try std.testing.expectEqual(inspection.MutationDisposition.outcome_uncertain, uncertain.uncertain.mutation);
    reader.test_fault_after_mutations = null;
    var recovered = try applyVerified(&reader, icmp_permanent);
    defer recovered.deinit();
    try std.testing.expect(!recovered.verified.changed);
    try peer.exchangeIcmpV6(73, false);

    const partial_scope = canonical.Scope{
        .subject = network_udp.subject,
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{ canonical.PortRange.one(35301), canonical.PortRange.one(35303) }),
    };
    reader.test_fault_after_mutations = 1;
    var partial = try reader.applyExact(scopedEffectToken(&reader, 0x86, partial_scope, .{ .ensure_present = .permanent }), .{ .wall_us = shared.clock.microTimestamp() });
    defer partial.deinit();
    try std.testing.expect(partial == .uncertain);
    try std.testing.expectEqual(transport, partial.uncertain.backend);
    try std.testing.expectEqual(inspection.OperationStage.effect_dispatch, partial.uncertain.stage);
    try std.testing.expectEqual(error.Timeout, partial.uncertain.cause);
    try std.testing.expectEqual(inspection.MutationDisposition.outcome_uncertain, partial.uncertain.mutation);
    reader.test_fault_after_mutations = null;
    var partial_read = try reader.inspect();
    defer partial_read.deinit();
    try std.testing.expect(partial_read.entries[(try partial_read.find(partial_scope)).?].partial);
    try peer.exchangeUdp(false, 35301, 74, false);
    try peer.exchangeUdp(false, 35303, 75, true);
    try peer.exchangeUdp(false, 35281, 76, false);
    try peer.exchangeTcp(true, 443, 77, false);
}

fn failedEffectAllocation(allocator: std.mem.Allocator, stable: *inspection.Inspector) !void {
    var remove = try applyVerified(stable, try effectToken(stable, false, .ensure_absent));
    remove.deinit();
    var reader = try inspection.Inspector.open(allocator, stable.installation, .{});
    reader.ipset_path = stable.ipset_path;
    var result = try reader.applyExact(try effectToken(&reader, false, .{ .ensure_present = .permanent }), .{ .wall_us = shared.clock.microTimestamp() });
    defer result.deinit();
    if (result == .uncertain) return result.uncertain.cause;
    try std.testing.expectEqual(@as(usize, 1), result.verified.snapshot.entries.len);
}
test "kernel: native firewall: isolated exact allocation failure preserves recoverable owned scaffold" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    try std.testing.checkAllAllocationFailures(std.testing.allocator, failedEffectAllocation, .{&reader});
    var recovered = try applyVerified(&reader, try effectToken(&reader, false, .{ .ensure_present = .permanent }));
    defer recovered.deinit();
    try std.testing.expectEqual(@as(usize, 1), recovered.verified.snapshot.entries.len);
}

test "kernel: native firewall: isolated read-only exact observation reconciles missing and expired desired state" {
    const transport = try isolatedTransport();
    var reader = try admissionReader(transport);
    var admitted = try reader.admitInstallation(intentFor(&reader));
    defer admitted.deinit();
    const token = try effectToken(&reader, false, .{ .ensure_present = .permanent });
    var missing = try reader.observeExact(token, .{ .wall_us = shared.clock.microTimestamp() });
    defer missing.deinit();
    try std.testing.expect(!missing.matches_desired);
    var present = try applyVerified(&reader, token);
    present.deinit();
    const before = try captureScaffold(&reader);
    defer std.testing.allocator.free(before);
    var observed = try reader.observeExact(token, .{ .wall_us = shared.clock.microTimestamp() });
    defer observed.deinit();
    try std.testing.expect(observed.matches_desired);
    const expired = try effectToken(&reader, false, .{ .ensure_present = .{ .finite_deadline_us = 1 } });
    var past = try reader.observeExact(expired, .{ .wall_us = shared.clock.microTimestamp() });
    defer past.deinit();
    try std.testing.expect(!past.matches_desired);
    const after = try captureScaffold(&reader);
    defer std.testing.allocator.free(after);
    try std.testing.expectEqualSlices(u8, before, after);
}

test "native firewall: snapshot classifier validates ownership interval scope and exact desired lease without I/O" {
    var reader = try admissionReader(.nftables);
    reader.iptables_path = "/not/a/tool";
    reader.ipset_path = "/not/a/tool";
    const token = try effectToken(&reader, false, .{ .ensure_present = .permanent });
    var entries = [_]inspection.Entry{.{ .address = switch (token.scope.subject.family) {
        .v4 => .{ .ipv4 = std.mem.readInt(u32, token.scope.subject.address[0..4], .big) },
        .v6 => .{ .ipv6 = std.mem.readInt(u128, &token.scope.subject.address, .big) },
    } }};
    var snapshot = inspection.Snapshot{ .allocator = std.testing.allocator, .installation = reader.installation, .state = .owned, .entries = &entries, .fingerprint = @as([32]u8, @splat(1)), .observed_start_ns = 1000, .observed_end_ns = 2000 };
    try std.testing.expect(try reader.matchesSnapshot(&snapshot, token, 100, 102));
    var wrong = token;
    wrong.scope = (try effectToken(&reader, true, .{ .ensure_present = .permanent })).scope;
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    wrong.scope.subject.prefix = 64;
    try std.testing.expectError(error.UnsupportedScope, reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    try std.testing.expectError(error.UnsupportedDeadline, reader.matchesSnapshot(&snapshot, token, 102, 100));
    try std.testing.expectError(error.Incomplete, reader.matchesSnapshot(&snapshot, token, 100, 100));
    try std.testing.expectError(error.Incomplete, reader.matchesSnapshot(&snapshot, token, 100, 5_000_101));
    snapshot.installation.id[0] ^= 1;
    try std.testing.expectError(error.InvalidInstallation, reader.matchesSnapshot(&snapshot, token, 100, 102));
    snapshot.installation = reader.installation;
    snapshot.state = .absent;
    try std.testing.expectError(error.InvalidInstallation, reader.matchesSnapshot(&snapshot, token, 100, 102));
    snapshot.state = .owned;
    snapshot.entries = entries[0..0];
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, token, 100, 102));
    wrong = token;
    wrong.operation = .ensure_absent;
    try std.testing.expect(try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    snapshot.entries = &entries;
    wrong.operation = .{ .ensure_present = .{ .finite_deadline_us = 2_000_100 } };
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    entries[0].remaining_ms = 2000;
    try std.testing.expect(try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, token, 100, 102));
    entries[0].remaining_ms = 30_000;
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
    wrong.operation = .{ .ensure_present = .{ .finite_deadline_us = 101 } };
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, wrong, 100, 102));
}

test "native firewall: scoped snapshot requires exact scope effect identity and deadline" {
    var reader = try admissionReader(.nftables);
    defer reader.close();
    const canonical = inspection.canonical_scope;
    const scope = canonical.Scope{
        .subject = try canonical.Subject.parseNetwork("198.51.100.0/24"),
        .protocols = try canonical.Protocols.one(.udp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(35271)}),
    };
    const token = scopedEffectToken(&reader, 0x6d, scope, .{ .ensure_present = .permanent });
    var entries = [_]inspection.Entry{.{
        .address = .{ .ipv4 = std.mem.readInt(u32, scope.subject.address[0..4], .big) },
        .scope = scope,
        .effect_id = token.effect_id,
    }};
    var snapshot = inspection.Snapshot{
        .allocator = std.testing.allocator,
        .installation = reader.installation,
        .state = .owned,
        .entries = &entries,
        .fingerprint = @as([32]u8, @splat(2)),
        .observed_start_ns = 1000,
        .observed_end_ns = 2000,
    };
    try std.testing.expect(try reader.matchesSnapshot(&snapshot, token, 100, 102));
    var wrong_identity = token;
    wrong_identity.effect_id[0] ^= 1;
    try std.testing.expectError(error.ForeignState, reader.matchesSnapshot(&snapshot, wrong_identity, 100, 102));
    var neighbor = token;
    neighbor.scope.ports = try canonical.Ports.list(&.{canonical.PortRange.one(35272)});
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, neighbor, 100, 102));
    var absent = token;
    absent.operation = .ensure_absent;
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, absent, 100, 102));
    entries[0].deadline_us = 200;
    try std.testing.expect(!try reader.matchesSnapshot(&snapshot, token, 100, 102));
}

// Holds: Expected lookup results come from this linear scan, never from findEntry.
fn linearFind(entries: []const inspection.Entry, scope: inspection.CanonicalScope, effect_id: [32]u8) inspection.Error!?inspection.Entry {
    for (entries) |entry| {
        if (!std.meta.eql(inspection.TestAccess.entryScope(entry), scope)) continue;
        if (entry.scope != null and (entry.effect_id == null or !std.mem.eql(u8, &entry.effect_id.?, &effect_id))) return error.ForeignState;
        return entry;
    }
    return null;
}
test "native firewall: sorted scope lookup matches the linear lookup it replaced" {
    const t = std.testing;
    const access = inspection.TestAccess;
    const canonical = inspection.canonical_scope;
    const installation = inspection.Installation{ .id = @as([16]u8, @splat(0x52)), .transport = .nftables };
    const host = struct {
        fn scope(text: []const u8) !inspection.CanonicalScope {
            return .{ .subject = try canonical.Subject.parseHost(text) };
        }
    };
    const ssh = inspection.CanonicalScope{
        .subject = try canonical.Subject.parseHost("192.0.2.9"),
        .protocols = try canonical.Protocols.one(.tcp),
        .ports = try canonical.Ports.list(&.{canonical.PortRange.one(22)}),
    };
    const network = inspection.CanonicalScope{ .subject = try canonical.Subject.parseNetwork("198.51.100.0/24") };
    const ssh_id = @as([32]u8, @splat(0xa1));
    const network_id = @as([32]u8, @splat(0xa2));
    var builder = access.builderInit(t.allocator, installation, .{});
    defer access.builderDeinit(&builder);
    for ([_][]const u8{ "203.0.113.200", "192.0.2.9", "10.0.0.1", "2001:db8::7" }) |text| {
        try access.builderAdd(&builder, .{ .address = try shared.IpAddress.parse(text), .remaining_ms = 60_000 });
    }
    try access.builderAdd(&builder, .{ .address = try shared.IpAddress.parse("192.0.2.9"), .scope = ssh, .deadline_us = 9_000_000, .effect_id = ssh_id });
    try access.builderAdd(&builder, .{ .address = try shared.IpAddress.parse("198.51.100.0"), .scope = network, .effect_id = network_id });
    var snapshot = try access.builderFinish(&builder, 0, 1);
    defer snapshot.deinit();
    var udp = ssh;
    udp.protocols = try canonical.Protocols.one(.udp);
    var wider = network;
    wider.subject = try canonical.Subject.parseNetwork("198.51.0.0/16");
    var noncanonical = network;
    noncanonical.subject.address[3] = 1;
    const any_id = @as([32]u8, @splat(0xee));
    const queries = [_]struct { scope: inspection.CanonicalScope, id: [32]u8 }{
        .{ .scope = try host.scope("192.0.2.9"), .id = any_id },
        .{ .scope = try host.scope("203.0.113.200"), .id = any_id },
        .{ .scope = try host.scope("2001:db8::7"), .id = any_id },
        .{ .scope = ssh, .id = ssh_id },
        .{ .scope = ssh, .id = any_id },
        .{ .scope = network, .id = network_id },
        .{ .scope = network, .id = any_id },
        .{ .scope = udp, .id = ssh_id },
        .{ .scope = wider, .id = network_id },
        .{ .scope = noncanonical, .id = network_id },
        .{ .scope = try host.scope("192.0.2.8"), .id = any_id },
        .{ .scope = try host.scope("0.0.0.0"), .id = any_id },
        .{ .scope = try host.scope("ffff::1"), .id = any_id },
    };
    for (queries) |query| {
        const expected = linearFind(snapshot.entries, query.scope, query.id);
        const actual = access.findEntry(snapshot.entries, query.scope, query.id);
        if (expected) |value| {
            try t.expectEqual(value, try actual);
        } else |cause| try t.expectError(cause, actual);
    }
    var repeated = access.builderInit(t.allocator, installation, .{});
    defer access.builderDeinit(&repeated);
    try access.builderAdd(&repeated, .{ .address = try shared.IpAddress.parse("192.0.2.9") });
    try access.builderAdd(&repeated, .{ .address = try shared.IpAddress.parse("192.0.2.9"), .scope = try host.scope("192.0.2.9"), .effect_id = ssh_id });
    try t.expectError(error.UnknownState, access.builderFinish(&repeated, 0, 1));
}
