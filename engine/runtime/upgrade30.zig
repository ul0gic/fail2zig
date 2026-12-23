// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Publishes carried permanent bans to standing and retires their legacy active entries before runtime reconciliation.
// Holds: The persisted cursor advances only after standing publication and removal or transfer of the old active claim.

const std = @import("std");
const shared = @import("shared");
const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const effect_runtime = @import("effect_runtime.zig");
const firewall = @import("../firewall/inspection.zig");
const kernel = @import("upgrade30_kernel.zig");
const ban_scope = @import("../ban/scope.zig");
const limits = @import("../ban/limits.zig");
const store_mod = @import("../store/store.zig");
const upgrade = @import("../store/upgrade30.zig");
const standing_check = @import("standing_check.zig");
const sd_notify = @import("../platform/sd_notify.zig");
const Manager = effect_runtime.Manager;
const Store = store_mod.Store;
const Error = store_mod.Error;
const Single = Store.standing_work.Single;
const Scope = ban_scope.Scope;
const Check = standing_check.Methods(Manager);
const Build = @import("standing_build.zig").Methods(Manager);
const Evidence = @import("../store/standing_evidence.zig").Methods(Store);

pub const Progress = struct { cursor: i64, instant_us: i64 };

pub fn progress(store: *Store) Error!?Progress {
    var row = try store.statement("SELECT cursor,instant_us FROM upgrade_state WHERE id=1 AND phase=6;");
    defer row.deinit();
    if (!try row.row()) return null;
    const cursor = try row.signed(0);
    const instant_us = try row.signed(1);
    if (cursor < 0 or instant_us <= 0) return error.InvalidEffect;
    return .{ .cursor = cursor, .instant_us = instant_us };
}

pub fn run(manager: *Manager, phase: Progress, startup: ?sd_notify.Hook) !void {
    var timer = try shared.clock.Timer.start();
    const span = if (comptime build_options.diag) diag.enter(.upgrade_standing) else {};
    defer if (comptime build_options.diag) diag.leave(span);
    const default_limits = manager.inspector.limits;
    manager.inspector.limits = firewall.upgrade_limits;
    defer manager.inspector.limits = default_limits;
    manager.upgrade_carry = true;
    defer manager.upgrade_carry = false;
    const layout_wanted = manager.inspector.layout_wanted;
    // Why: Rules for whole addresses remain until the last page below, and a change of layout cannot rebuild those.
    manager.inspector.layout_wanted = .host;
    defer manager.inspector.layout_wanted = layout_wanted;
    try manager.admit();

    var cursor = phase.cursor;
    var next_report: u64 = 5 * std.time.ns_per_s;
    const last = try lastPlacement(manager.store, phase.instant_us);
    if (last != 0) {
        if (!manager.inspector.standing_available) return error.StandingUnavailable;
        try checkStanding(manager);
        while (true) {
            const count = try readPage(manager.store, .{ .cursor = cursor, .instant_us = phase.instant_us }, manager.standing_rows);
            const items = manager.standing_rows[0..count];
            if (items.len == 0) break;
            try publish(manager, items);
            if (comptime build_options.diag) diag.stopPoint(.upgrade_page);
            const next_cursor = items[items.len - 1].id;
            try removeActive(manager, items, cursor, next_cursor);
            cursor = next_cursor;
            if (comptime build_options.diag) {
                diag.count(.upgrade_standing_pages, 1);
                diag.stopPoint(.upgrade_page);
            }
            if (startup) |hook| hook.report(@intCast(cursor), @intCast(last));
            if (timer.read() >= next_report) {
                std.log.info("upgrading state to schema 30: {d} of {d}", .{ cursor, last });
                next_report = timer.read() + 5 * std.time.ns_per_s;
            }
        }
    }

    if (last != 0 and manager.inspector.installation.transport == .iptables) {
        try kernel.replaceChain(manager, phase.instant_us);
        if (comptime build_options.diag) diag.stopPoint(.upgrade_page);
    } else {
        while (try kernel.retireLegacyPage(manager)) {
            if (comptime build_options.diag) {
                diag.count(.upgrade_standing_pages, 1);
                diag.stopPoint(.upgrade_page);
            }
        }
    }
    try upgrade.finish(manager.store, cursor);
    // Why: Only an admission changes the layout, so one more must follow when the configuration asks for another one.
    if (layout_wanted != .host) manager.admitted = false;
}

fn lastPlacement(store: *Store, instant_us: i64) Error!i64 {
    var row = try store.statement("SELECT id FROM placement WHERE promoted_us=?1 AND state IN(2,3) ORDER BY id DESC LIMIT 1;");
    defer row.deinit();
    try row.int(1, instant_us);
    if (!try row.row()) return 0;
    const last = try row.signed(0);
    if (last <= 0) return error.InvalidEffect;
    return last;
}

// Holds: Both pending and already published placements are read, so a lost process after publish repeats only idempotent work.
fn readPage(store: *Store, phase: Progress, out: []Single) Error!usize {
    var row = try store.statement("SELECT id,scope,state FROM placement WHERE id>?1 AND promoted_us=?2 AND state IN(2,3) ORDER BY id LIMIT ?3;");
    defer row.deinit();
    try row.int(1, phase.cursor);
    try row.int(2, phase.instant_us);
    try row.int(3, @intCast(out.len));
    var count: usize = 0;
    while (try row.row()) {
        const scope = Scope.decode(try row.boundedBytes(1, 18)) catch return error.InvalidEffect;
        if (count != 0 and out[0].scope.set != scope.set) break;
        out[count] = .{ .id = try row.signed(0), .scope = scope, .promoted = try row.signed(2) == 2 };
        count += 1;
    }
    return count;
}

fn checkStanding(manager: *Manager) !void {
    manager.standing_state.restart(manager.inspector.standing_admissions);
    const now_us = (try manager.clock()).prepared_us;
    try Check.standingCheck(manager, now_us);
    if (manager.standing_state.blocked) return error.EffectBackendUncertain;
    for (standing_check.families, 0..) |family, index| {
        if (standing_check.setKind(family) == null) continue;
        while (try Build.standingFamilyStep(manager, index, now_us, .enforcing)) {
            if (manager.standing_state.blocked) return error.EffectBackendUncertain;
        }
        if (!manager.standing_state.families[index].confirmed) return error.EffectBackendUncertain;
    }
}

const Publish = struct {
    items: []const Single,
    now_us: i64,

    pub fn durable(self: Publish, store: *Store) Error!void {
        var placement = try store.statement("UPDATE placement SET state=3,confirmed_us=coalesce(confirmed_us,?2) WHERE id=?1 AND state=2;");
        defer placement.deinit();
        var evidence = try store.statement("UPDATE active_evidence SET wanted_rev=wanted_rev+1 WHERE scope=?1;");
        defer evidence.deinit();
        for (self.items) |item| {
            if (!item.promoted) continue;
            try placement.int(1, item.id);
            try placement.int(2, self.now_us);
            try placement.done();
            if (store.api.changes(store.db) != 1) return error.InvalidEffect;
            try placement.reset();

            var encoded: [18]u8 = undefined;
            try evidence.blob(1, item.scope.encode(&encoded));
            try evidence.done();
            if (store.api.changes(store.db) != 1) return error.InvalidEffect;
            try evidence.reset();
            store.noteScope(item.scope);
        }
        const first = self.items[0].scope;
        if (!first.range()) try Evidence.noteStandingProbe(store, if (first.ipv4()) .hosts4 else .hosts6, first);
    }
};

fn publish(manager: *Manager, items: []const Single) !void {
    const now_us = (try manager.clock()).prepared_us;
    const work = Publish{ .items = items, .now_us = now_us };
    const standing = firewall.standing;
    const first = items[0].scope;
    if (first.range()) {
        // Why: The initial family build published every carried range before any active entry could be removed.
        try manager.store.beginWrite();
        errdefer manager.store.rollback();
        try work.durable(manager.store);
        try manager.store.commitEffectTransaction(manager.store.noted_count != 0 or manager.store.noted_ambiguous);
        return;
    }
    const elements = manager.standing_scopes[0..items.len];
    for (items, elements) |item, *scope| scope.* = item.scope;
    const set = if (first.ipv4()) standing.hosts4_set else standing.hosts6_set;
    if (!try manager.runStanding(.{ .set = set, .op = .add, .elements = elements }, work)) return error.EffectBackendUncertain;
}

fn removeActive(manager: *Manager, items: []const Single, cursor: i64, next_cursor: i64) !void {
    const store = manager.store;
    const iptables = manager.inspector.installation.transport == .iptables;
    var count: usize = 0;
    for (items) |item| {
        const row = (try store.activeScope(item.scope)) orelse continue;
        if (row.wanted != .absent) continue;
        manager.standing_scopes[count] = item.scope;
        count += 1;
    }
    const candidates = manager.standing_scopes[0..count];
    std.mem.sort(Scope, candidates, {}, scopeLess);
    var distinct: usize = 0;
    for (candidates) |scope| {
        if (distinct != 0 and std.meta.eql(candidates[distinct - 1], scope)) continue;
        candidates[distinct] = scope;
        distinct += 1;
    }
    const obsolete = candidates[0..distinct];
    if (!iptables and obsolete.len != 0) try kernel.withdraw(manager, obsolete);

    try store.beginWrite();
    errdefer store.rollback();
    const now_us = (try manager.clock()).prepared_us;
    for (obsolete) |scope| {
        if (iptables) {
            // Why: A retiring claim must stay attached to its evidence until the chain replacement has actually removed its rule.
            var row = try store.statement("DELETE FROM active_evidence WHERE scope=?1 AND NOT EXISTS(" ++
                "SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.state=5);");
            defer row.deinit();
            var encoded: [18]u8 = undefined;
            try row.blob(1, scope.encode(&encoded));
            try row.done();
        } else if (try store.activeScope(scope)) |row| {
            if (!try store.confirmActive(scope, row.wanted_rev, .absent, now_us)) return error.InvalidEffect;
        }
    }
    {
        var row = try store.statement("UPDATE upgrade_state SET cursor=?2 WHERE id=1 AND phase=6 AND cursor=?1;");
        defer row.deinit();
        try row.int(1, cursor);
        try row.int(2, next_cursor);
        try row.done();
        if (store.api.changes(store.db) != 1) return error.InvalidEffect;
    }
    try store.commitEffectTransaction(obsolete.len != 0);
}

fn scopeLess(_: void, left: Scope, right: Scope) bool {
    return effect_runtime.scopeOrder(left, right) == .lt;
}
