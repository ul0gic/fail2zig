// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Removes obsolete schema-29 entries after standing publication and verifies the retained active coverage.
// Holds: A replacement or withdrawal is confined to the admitted installation and its recorded old effects.

const std = @import("std");
const shared = @import("shared");
const firewall = @import("../firewall/inspection.zig");
const entries = @import("../firewall/inspection_entries.zig");
const tool_read = @import("../firewall/inspection_tool_read.zig");
const Tools = @import("../firewall/inspection_tool_change.zig").Methods(firewall.Inspector);
const Nft = @import("../firewall/inspection_nft_change.zig").Methods(firewall.Inspector);
const effect = @import("../effect/effect.zig");
const rule_scope = @import("../firewall/scope.zig");
const Manager = @import("effect_runtime.zig").Manager;
const Scope = @import("../ban/scope.zig").Scope;
const limits = @import("../ban/limits.zig");
const records = @import("../store/ban_records.zig");
const Token = firewall.DispatchToken;

fn dispatch(manager: *const Manager, scope: Scope, operation: firewall.EffectOperation) !Token {
    const kernel_scope = effect.Scope{ .canonical = scope };
    return .{
        .installation = manager.inspector.installation,
        .effect_id = try kernel_scope.key(manager.installation),
        .aggregate_revision = 1,
        .scope = scope,
        .operation = operation,
    };
}

fn inspect(manager: *Manager) !firewall.Snapshot {
    var snapshot = try manager.inspector.inspect();
    errdefer snapshot.deinit();
    if (snapshot.state != .owned) return error.InstallationLost;
    return snapshot;
}

pub fn withdraw(manager: *Manager, scopes: []const Scope) !void {
    const inspector = &manager.inspector;
    var before = try inspect(manager);
    defer before.deinit();
    if (inspector.installation.transport == .ipset and !scopes[0].range()) {
        try withdrawIpset(manager, scopes);
    } else {
        var tokens: [firewall.max_withdraw_messages]Token = undefined;
        var count: usize = 0;
        for (scopes) |scope| {
            const token = try dispatch(manager, scope, .ensure_absent);
            if (try entries.findEntry(before.entries, scope, token.effect_id) == null) continue;
            tokens[count] = token;
            count += 1;
            if (count != tokens.len) continue;
            try withdrawTokens(manager, &tokens);
            count = 0;
        }
        if (count != 0) try withdrawTokens(manager, tokens[0..count]);
    }

    var after = try inspect(manager);
    defer after.deinit();
    for (scopes) |scope| {
        const token = try dispatch(manager, scope, .ensure_absent);
        if (try entries.findEntry(after.entries, scope, token.effect_id) != null) return error.Changed;
    }
}

fn withdrawIpset(manager: *Manager, scopes: []const Scope) !void {
    const inspector = &manager.inspector;
    var name_buf: [28]u8 = undefined;
    const name = inspector.installation.name(&name_buf);
    var set_buf: [31]u8 = undefined;
    const set = try firewall.setName(name, !scopes[0].ipv4(), &set_buf);
    const input = try manager.allocator.alloc(u8, scopes.len * Tools.restore_line_bytes);
    defer manager.allocator.free(input);
    var writer = std.Io.Writer.fixed(input);
    for (scopes) |scope| try writer.print("del {s} {f} -exist\n", .{ set, scope.address() });
    var timer = try shared.clock.Timer.start();
    var progress = firewall.MutationProgress{};
    inspector.work_messages = 0;
    try Tools.restore(inspector, &.{ inspector.ipset_path, "restore" }, writer.buffered(), &timer, &progress);
}

fn withdrawTokens(manager: *Manager, tokens: []const Token) !void {
    const inspector = &manager.inspector;
    var timer = try shared.clock.Timer.start();
    var progress = firewall.MutationProgress{};
    inspector.work_messages = 0;
    if (inspector.installation.transport == .nftables) {
        try Nft.withdrawNft(inspector, tokens, &timer, &progress);
        return;
    }
    var name_buf: [28]u8 = undefined;
    const name = inspector.installation.name(&name_buf);
    for (tokens) |token| {
        timer = try shared.clock.Timer.start();
        inspector.work_messages = 0;
        try Tools.mutateFixedScoped(inspector, token, name, &timer, &progress);
    }
}

const ObsoleteRule = struct { scope: Scope, effect_id: effect.Hash };

fn legacyPage(manager: *Manager, out: []ObsoleteRule) !usize {
    var row = try manager.store.statement("SELECT scope,effect_id FROM upgrade_legacy_range ORDER BY scope,effect_id LIMIT ?1;");
    defer row.deinit();
    try row.int(1, @intCast(out.len));
    var count: usize = 0;
    while (try row.row()) {
        const scope = Scope.decode(try row.boundedBytes(0, 18)) catch return error.InvalidEffect;
        if (scope.range()) return error.InvalidEffect;
        const id = try row.boundedBytes(1, @sizeOf(effect.Hash));
        if (id.len != @sizeOf(effect.Hash) or !std.mem.eql(u8, id, &legacyKey(manager.installation, scope))) return error.InvalidEffect;
        out[count] = .{ .scope = scope, .effect_id = id[0..@sizeOf(effect.Hash)].* };
        count += 1;
    }
    return count;
}

fn legacyKey(installation: effect.Installation, scope: Scope) effect.Hash {
    const wire = rule_scope.legacyFullPrefix(scope);
    return effect.hashParts("fail2zig-native-physical-effect-v2", &.{ &installation.id, &.{@backingInt(installation.backend)}, &wire });
}

fn legacyPresent(snapshot: *const firewall.Snapshot, rule: ObsoleteRule) !bool {
    const target = firewall.Entry{ .address = rule.scope.address(), .scope = rule.scope };
    var low: usize = 0;
    var high = snapshot.entries.len;
    while (low < high) {
        const middle = low + (high - low) / 2;
        if (entries.entryLess({}, snapshot.entries[middle], target)) low = middle + 1 else high = middle;
    }
    if (low == snapshot.entries.len or entries.entryLess({}, target, snapshot.entries[low])) return false;
    const found = snapshot.entries[low];
    if (found.effect_id == null or !std.mem.eql(u8, &found.effect_id.?, &rule.effect_id)) return error.ForeignState;
    return true;
}

pub fn retireLegacyPage(manager: *Manager) !bool {
    var page: [limits.upgrade_page_rows]ObsoleteRule = undefined;
    const count = try legacyPage(manager, &page);
    const rules = page[0..count];
    if (rules.len == 0) return false;
    {
        var baseline = try inspect(manager);
        defer baseline.deinit();
        const now_us = (try manager.clock()).prepared_us;
        var installs: [limits.upgrade_page_rows]Token = undefined;
        var install_count: usize = 0;
        for (rules) |rule| {
            const active = (try manager.store.activeScope(rule.scope)) orelse continue;
            if (active.wanted != .present) continue;
            const deadline = active.wanted.present orelse return error.InvalidEffect;
            if (deadline <= now_us) continue;
            installs[install_count] = try dispatch(manager, rule.scope, .{ .ensure_present = .{ .finite_deadline_us = deadline } });
            install_count += 1;
        }
        try installHosts(manager, installs[0..install_count], &baseline, now_us);
    }

    {
        var baseline = try inspect(manager);
        defer baseline.deinit();
        var removals: [firewall.max_withdraw_messages]Token = undefined;
        var removal_count: usize = 0;
        for (rules) |rule| {
            if (!try legacyPresent(&baseline, rule)) continue;
            removals[removal_count] = .{
                .installation = manager.inspector.installation,
                .effect_id = rule.effect_id,
                .aggregate_revision = 1,
                .scope = rule.scope,
                .operation = .ensure_absent,
                .legacy_full_prefix = true,
            };
            removal_count += 1;
            if (removal_count != removals.len) continue;
            try withdrawTokens(manager, &removals);
            removal_count = 0;
        }
        if (removal_count != 0) try withdrawTokens(manager, removals[0..removal_count]);
    }
    var after = try inspect(manager);
    defer after.deinit();
    for (rules) |rule| if (try legacyPresent(&after, rule)) return error.Changed;

    const store = manager.store;
    try store.beginWrite();
    errdefer store.rollback();
    {
        var row = try store.statement("DELETE FROM upgrade_legacy_range WHERE scope=?1 AND effect_id=?2;");
        defer row.deinit();
        for (rules) |*rule| {
            var encoded: [18]u8 = undefined;
            try row.blob(1, rule.scope.encode(&encoded));
            try row.blob(2, &rule.effect_id);
            try row.done();
            if (store.api.changes(store.db) != 1) return error.InvalidEffect;
            try row.reset();
        }
    }
    try store.commitTransaction();
    return true;
}

fn installHosts(manager: *Manager, tokens: []const Token, baseline: *const firewall.Snapshot, now_us: i64) !void {
    var after: ?firewall.Snapshot = null;
    defer if (after) |*snapshot| snapshot.deinit();
    var remaining = tokens;
    while (remaining.len != 0) {
        const current = if (after) |*snapshot| snapshot else baseline;
        const outcome = try manager.inspector.installBatch(remaining, .{ .wall_us = now_us }, current);
        if (after) |*snapshot| snapshot.deinit();
        after = null;
        switch (outcome.result) {
            .uncertain => |failure| return failure.cause,
            .verified => |verified| after = verified.snapshot,
            .acknowledged => after = try inspect(manager),
        }
        const actual = &after.?;
        for (remaining[0..outcome.consumed]) |token| {
            if (try entries.findEntry(actual.entries, token.scope, token.effect_id) == null) return error.Changed;
        }
        remaining = remaining[outcome.consumed..];
    }
}

pub fn replaceChain(manager: *Manager, instant_us: i64) !void {
    var timer = try shared.clock.Timer.start();
    {
        var baseline = try inspect(manager);
        defer baseline.deinit();
        try checkReplacementOwners(manager, &baseline, instant_us);
    }

    const line_bytes = Tools.restore_line_bytes + firewall.scoped_comment_bytes;
    const per_commit = Tools.iptables_rules_per_commit;
    const input = try manager.allocator.alloc(u8, (limits.active_cap + limits.active_cap / per_commit + 5) * line_bytes);
    defer manager.allocator.free(input);
    const inspector = &manager.inspector;
    var name_buf: [28]u8 = undefined;
    const name = inspector.installation.name(&name_buf);
    var chain_buf: [28]u8 = undefined;
    const standing_chain = firewall.standing.toolChain(name, &chain_buf);
    var marker_buf: [44]u8 = undefined;
    const marker = inspector.installation.marker(&marker_buf);
    const now_us = (try manager.clock()).prepared_us;
    var expected = std.array_list.Managed(Token).init(manager.allocator);
    defer expected.deinit();
    try expected.ensureTotalCapacityPrecise(limits.active_cap);
    const page = try manager.allocator.alloc(records.ActiveRow, limits.upgrade_page_rows);
    defer manager.allocator.free(page);
    var cursor: ?Scope = null;
    while (true) {
        const count = try manager.store.activePage(cursor, page);
        for (page[0..count]) |row| {
            if (row.wanted != .present) continue;
            const deadline = row.wanted.present orelse return error.InvalidEffect;
            if (deadline <= now_us) continue;
            if (expected.items.len == limits.active_cap) return error.InvalidEffect;
            expected.appendAssumeCapacity(try dispatch(manager, row.scope, .{ .ensure_present = .{ .finite_deadline_us = deadline } }));
        }
        if (count < page.len) break;
        cursor = page[count - 1].scope;
    }

    for ([_]bool{ false, true }) |v6| {
        var writer = std.Io.Writer.fixed(input);
        // Why: Declaring the chain under --noflush replaces only that chain in the COMMIT that restores its jump (iptables-restore(8)).
        try writer.print("*filter\n:{s} - [0:0]\n-A {s} -j {s}\n-A {s} -m comment --comment {s} -j RETURN\nCOMMIT\n", .{ name, name, standing_chain, name, marker });
        var count: usize = 0;
        const binary = if (v6) inspector.ip6tables_path else inspector.iptables_path;
        for (expected.items) |token| {
            if (token.scope.ipv4() == v6) continue;
            if (count % per_commit == 0) try writer.writeAll("*filter\n");
            if (token.scope.range()) {
                var args: [24][]const u8 = undefined;
                var subject_buf: [64]u8 = undefined;
                var comment_buf: [firewall.scoped_comment_bytes]u8 = undefined;
                const metadata = firewall.ScopedRuleMetadata{ .effect_id = token.effect_id, .deadline_us = token.operation.ensure_present.finite_deadline_us, .scope = token.scope };
                const words = try tool_read.buildFixedScopedArgv(&args, &subject_buf, &comment_buf, binary, name, metadata, .insert);
                try writer.writeAll(words[3]);
                for (words[4..]) |word| try writer.print(" {s}", .{word});
                try writer.writeByte('\n');
            } else try writer.print("-I {s} 1 -s {f} -j DROP\n", .{ name, token.scope.address() });
            count += 1;
            if (count % per_commit == 0) try writer.writeAll("COMMIT\n");
        }
        if (count % per_commit != 0) try writer.writeAll("COMMIT\n");
        var command_timer = try shared.clock.Timer.start();
        var progress = firewall.MutationProgress{};
        inspector.work_messages = 0;
        try Tools.restore(inspector, &.{ if (v6) inspector.ip6tables_restore_path else inspector.iptables_restore_path, "--wait=1", "--noflush" }, writer.buffered(), &command_timer, &progress);
    }
    var observed = try inspect(manager);
    defer observed.deinit();
    if (observed.standing != .complete or observed.entries.len != expected.items.len) return error.Changed;
    for (expected.items) |token| if (try entries.findEntry(observed.entries, token.scope, token.effect_id) == null) return error.Changed;
    std.log.info("upgrading state to schema 30: iptables active chains replaced in {d} ms", .{timer.read() / std.time.ns_per_ms});
}

fn checkReplacementOwners(manager: *Manager, baseline: *const firewall.Snapshot, instant_us: i64) !void {
    const store = manager.store;
    var held = try store.statement("SELECT EXISTS(SELECT 1 FROM active_evidence WHERE scope=?1) OR " ++
        "EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.state=3 AND p.promoted_us=?2);");
    defer held.deinit();
    for (baseline.entries) |entry| {
        const scope = entries.entryScope(entry);
        if (entry.effect_id) |id| {
            const kernel_scope = effect.Scope{ .canonical = scope };
            const key = if (scope.range()) try kernel_scope.key(manager.installation) else legacyKey(manager.installation, scope);
            if (!std.mem.eql(u8, &id, &key)) return error.UnownedInstalledEffect;
            if (!scope.range()) {
                var legacy = try store.statement("SELECT 1 FROM upgrade_legacy_range WHERE scope=?1 AND effect_id=?2;");
                defer legacy.deinit();
                var encoded: [18]u8 = undefined;
                try legacy.blob(1, scope.encode(&encoded));
                try legacy.blob(2, &id);
                if (!try legacy.row()) return error.UnownedInstalledEffect;
                continue;
            }
        }
        var encoded: [18]u8 = undefined;
        try held.blob(1, scope.encode(&encoded));
        try held.int(2, instant_us);
        if (!try held.row() or try held.signed(0) == 0) return error.UnownedInstalledEffect;
        try held.reset();
    }
}
