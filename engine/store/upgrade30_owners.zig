// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Carries each schema-29 owner and the last observed kernel entry for its scope into layout 30.
// Holds: An owner still in force or owing removal gets one placement except duplicate operator permanent claims of the same scope.

const std = @import("std");
const store = @import("store.zig");
const Store = store.Store;
const Error = store.Error;
const Stmt = store.Stmt;
const upgrade = @import("upgrade30.zig");
const count = @import("upgrade30_count.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const legacy_scope = @import("../firewall/scope.zig");
const records = @import("ban_records.zig");
const Name = @import("../detect/detection_record.zig").Name;

// Why: A page ends on examined owner rows, so inactive rows cannot make its search larger than the page limit.
const read_owners =
    \\SELECT o.rowid,o.scope_key,o.jail,o.lease_kind,o.deadline_us,o.decided_us,o.origin,n.canonical_scope,
    \\       coalesce(e.confirmed_us,CASE WHEN m.event_id IS NOT NULL THEN i.observed_us END),
    \\       coalesce(d.evidence,cd.evidence), i.created_us, (
++ count.owner_removal_owed ++
    \\), prior.deadline_us
    \\FROM effect_owners o
    \\LEFT JOIN native_effects n ON n.scope_key=o.scope_key
    \\LEFT JOIN effect_intents i ON i.intent_id=n.intent_id
    \\LEFT JOIN confirmation_markers m ON m.scope_key=o.scope_key AND m.jail=o.jail AND m.decision_id=o.decision_id
    \\LEFT JOIN confirmed_effect_events e ON e.scope_key=o.scope_key AND e.jail=o.jail AND e.decision_id=o.decision_id
    \\LEFT JOIN retry_decision_details d ON d.effect_decision_id=o.decision_id AND d.jail=o.jail
    \\LEFT JOIN confirmed_event_details cd ON cd.event_id=e.event_id
    \\LEFT JOIN effect_owner_revisions prior ON o.lease_kind=0 AND prior.scope_key=o.scope_key AND prior.jail=o.jail AND prior.revision=o.revision-1
    \\WHERE o.rowid>?1 ORDER BY o.rowid LIMIT ?2;
;

const Lease = enum(i64) { ended = 0, finite = 1, permanent = 2 };
const Owner = struct {
    legacy_id: []const u8,
    scope: ban_scope.Scope,
    full_prefix_range: bool,
    jail: []const u8,
    placed_us: i64,
    confirmed_us: ?i64,
    origin: placement.Origin,
    state: placement.State,
    deadline_us: ?i64,
    cut_from_us: ?i64,
    promoted_us: ?i64,
    ended_us: ?i64,
    details: []const u8,
};

pub fn page(self: *Store, cursor: i64, instant_us: i64) Error!upgrade.Page {
    var rows = try self.statement(read_owners);
    defer rows.deinit();
    try rows.int(1, cursor);
    try rows.int(2, limits.upgrade_page_rows);
    var result = upgrade.Page{ .cursor = cursor };
    while (try rows.row()) {
        result.cursor = try rows.signed(0);
        result.rows += 1;
        const owner = (try readOwner(&rows, instant_us)) orelse continue;
        var encoded: [18]u8 = undefined;
        const scope_key = owner.scope.encode(&encoded);
        try carryPlacement(self, owner, scope_key);
        try carryEvidence(self, owner, scope_key);
        if (result.resumeAfterWork(self.work_remaining)) break;
    }
    return result;
}

fn readOwner(row: *Stmt, instant_us: i64) Error!?Owner {
    const lease = std.enums.fromInt(Lease, try row.signed(3)) orelse return error.InvalidEffect;
    if (lease == .ended and (try row.optionalSigned(11) orelse 0) == 0) return null;
    const raw_scope = try row.bytes(7);
    const scope = legacy_scope.decode(raw_scope) catch return error.InvalidEffect;
    const canonical = legacy_scope.encode(scope);
    const legacy_id = try row.bytes(1);
    if (legacy_id.len != 32) return error.InvalidEffect;
    const jail = try row.boundedBytes(2, 64);
    _ = Name.init(jail) catch return error.InvalidEffect;
    const placed = try row.signed(5);
    const confirmed = try row.optionalSigned(8);
    const deadline = try row.optionalSigned(4);
    const origin = try records.decodeEnum(placement.Origin, try row.signed(6));
    if ((origin != .detection and origin != .config and origin != .operator) or placed < 0 or (confirmed orelse placed) < placed)
        return error.InvalidEffect;
    if ((lease == .finite) != (deadline != null) or (deadline orelse std.math.maxInt(i64)) <= placed) return error.InvalidEffect;
    const class: upgrade.Class = upgrade.classify(lease == .permanent, deadline, instant_us);
    return .{
        .legacy_id = legacy_id,
        .scope = scope,
        .full_prefix_range = raw_scope[2] != canonical[2],
        .jail = jail,
        .placed_us = placed,
        .confirmed_us = confirmed,
        .origin = origin,
        .state = if (lease == .ended) .retiring else if (class == .standing) .standing_pending else .active,
        .deadline_us = if (lease == .ended) try row.optionalSigned(12) else if (class == .cut) count.cutDeadline(instant_us) else deadline,
        .cut_from_us = if (class == .cut) deadline else null,
        .promoted_us = if (class == .standing) instant_us else null,
        .ended_us = if (lease == .ended) @max(placed, try row.signed(10)) else null,
        .details = try row.boundedBytes(9, records.max_match_bytes),
    };
}

fn carryPlacement(self: *Store, owner: Owner, scope: []const u8) Error!void {
    const merge_operator = owner.origin == .operator and owner.state == .standing_pending;
    if (merge_operator) {
        var merge = try self.statement(
            \\UPDATE placement SET placed_us=min(placed_us,?2),confirmed_us=CASE
            \\  WHEN confirmed_us IS NULL THEN ?3 WHEN ?3 IS NULL THEN confirmed_us ELSE min(confirmed_us,?3) END
            \\WHERE id IN (SELECT m.placement FROM membership m JOIN placement p ON p.id=m.placement
            \\             WHERE m.scope=?1 AND p.state=2 AND p.origin=2 AND p.placer IS NULL);
        );
        defer merge.deinit();
        try merge.blob(1, scope);
        try merge.int(2, owner.placed_us);
        if (owner.confirmed_us) |at| try merge.int(3, at);
        try merge.done();
        if (self.api.changes(self.db) != 0) return;
    }
    const placer_id: ?i64 = if (merge_operator) null else try self.placerId(.jail, owner.jail);
    const id = id: {
        var insert = try self.statement(
            \\INSERT INTO placement(state,origin,placer,scope,entries,strike,flags,placed_us,deadline_us,cut_from_us,confirmed_us,promoted_us,ended_us,end_reason)
            \\VALUES(?1,?2,?3,?4,1,?5,?6,?7,?8,?9,?10,?11,?12,?13) RETURNING id;
        );
        defer insert.deinit();
        try insert.int(1, @backingInt(owner.state));
        try insert.int(2, @backingInt(owner.origin));
        if (placer_id) |id| try insert.int(3, id);
        try insert.blob(4, scope);
        try insert.int(5, @intFromBool(owner.origin == .detection));
        try insert.int(6, @as(u8, @bitCast(placement.Flags{ .cut = owner.cut_from_us != null })));
        try insert.int(7, owner.placed_us);
        if (owner.deadline_us) |at| try insert.int(8, at);
        if (owner.cut_from_us) |at| try insert.int(9, at);
        if (owner.confirmed_us) |at| try insert.int(10, at);
        if (owner.promoted_us) |at| try insert.int(11, at);
        if (owner.ended_us) |at| {
            try insert.int(12, at);
            try insert.int(13, @backingInt(placement.EndReason.before_upgrade));
        }
        if (!try insert.row()) return error.InvalidEffect;
        const id = try insert.signed(0);
        try insert.done();
        break :id id;
    };
    {
        var member = try self.statement("INSERT INTO membership(scope,placement) VALUES(?1,?2);");
        defer member.deinit();
        try member.blob(1, scope);
        try member.int(2, id);
        try member.done();
    }
    if (owner.state == .standing_pending and owner.scope.range()) {
        try self.raiseWantedGen(if (owner.scope.ipv4()) .ranges4 else .ranges6);
    }
    if (owner.origin == .detection and owner.details.len != 0) try @import("history_retention.zig").writeMatch(self, id, scope, placer_id orelse return error.InvalidEffect, owner.details);
    try notePlacementHour(self, owner.placed_us);
}

pub fn notePlacementHour(self: *Store, placed_us: i64) Error!void {
    var hour = try self.statement("INSERT INTO ban_hours(hour,placed) VALUES(?1,1) ON CONFLICT(hour) DO UPDATE SET placed=placed+1;");
    defer hour.deinit();
    try hour.int(1, @divFloor(placed_us, std.time.us_per_hour));
    try hour.done();
}

fn carryEvidence(self: *Store, owner: Owner, scope: []const u8) Error!void {
    if (owner.full_prefix_range) {
        var legacy = try self.statement("INSERT INTO upgrade_legacy_range VALUES(?1,?2) ON CONFLICT(scope,effect_id) DO NOTHING;");
        defer legacy.deinit();
        try legacy.blob(1, scope);
        try legacy.blob(2, owner.legacy_id);
        try legacy.done();
    }
    {
        // Why: The current old intent can be pending while a previously settled intent still describes the entry in the kernel.
        var evidence = try self.statement(
            \\INSERT INTO active_evidence(scope,wanted_rev,confirmed_rev,confirmed_present,confirmed_deadline_us,confirmed_us)
            \\SELECT ?1,1,0,coalesce(lease_kind<>0,0),deadline_us,observed_us FROM (SELECT 1)
            \\LEFT JOIN effect_intents ON intent_id=(SELECT intent_id FROM effect_intents
            \\  WHERE scope_key=?2 AND status IN(3,4) ORDER BY revision DESC LIMIT 1)
            \\WHERE true
            \\ON CONFLICT(scope) DO UPDATE SET confirmed_present=excluded.confirmed_present,
            \\  confirmed_deadline_us=excluded.confirmed_deadline_us,confirmed_us=excluded.confirmed_us
            \\WHERE excluded.confirmed_us IS NOT NULL;
        );
        defer evidence.deinit();
        try evidence.blob(1, scope);
        if (!owner.full_prefix_range) try evidence.blob(2, owner.legacy_id);
        try evidence.done();
    }
    const claims = "FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND (p.state=1 OR (p.state=2 AND p.promoted_us IS NOT NULL))";
    var compare = try self.statement(
        "UPDATE active_evidence SET confirmed_rev=(confirmed_present=1 AND EXISTS(SELECT 1 " ++ claims ++
            ") AND NOT EXISTS(SELECT 1 " ++ claims ++ " AND p.state=1 AND p.confirmed_us IS NULL)" ++
            " AND confirmed_deadline_us IS (SELECT p.deadline_us " ++ claims ++
            " ORDER BY p.deadline_us IS NOT NULL,p.deadline_us DESC LIMIT 1)) WHERE scope=?1;",
    );
    defer compare.deinit();
    try compare.blob(1, scope);
    try compare.done();
}
