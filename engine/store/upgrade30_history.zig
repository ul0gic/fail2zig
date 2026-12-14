// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Carries schema-29 tracking and confirmed history in pages through the current evidence pool and record sequence.
// Holds: A carried open episode cannot also become a history record, and the tracking pool keeps its normal admission order.

const std = @import("std");
const store = @import("store.zig");
const Store = store.Store;
const Error = store.Error;
const upgrade = @import("upgrade30.zig");
const count = @import("upgrade30_count.zig");
const records = @import("ban_records.zig");
const methods = records.Methods(Store);
const ban_decision = @import("ban_decision.zig").Methods(Store);
const retry = @import("../detect/retry.zig");
const limits = @import("../ban/limits.zig");
const placement = @import("../ban/placement.zig");
const legacy_scope = @import("../firewall/scope.zig");
const Name = @import("../detect/detection_record.zig").Name;

pub fn trackingPage(self: *Store, cursor: i64, instant_us: i64) Error!upgrade.Page {
    var rows = try self.statement(
        \\SELECT s.rowid,s.jail,s.family,s.subject,s.last_processed_us,s.lease_kind,s.attempts,p.policy
        \\FROM retry_states s LEFT JOIN retry_policies p ON p.jail=s.jail
        \\WHERE s.rowid>?1 ORDER BY s.rowid LIMIT ?2;
    );
    defer rows.deinit();
    try rows.int(1, cursor);
    try rows.int(2, limits.upgrade_page_rows);
    var result = upgrade.Page{ .cursor = cursor };
    var eligible: i64 = 0;
    while (try rows.row()) {
        result.cursor = try rows.signed(0);
        result.rows += 1;
        if (try rows.signed(5) != 0) continue;
        const attempts = try rows.boundedBytes(6, retry.max_attempts * retry.attempt_bytes);
        if (attempts.len == 0) continue;
        var policy = try retry.Policy.decodeWithSubjectLimit(try rows.bytes(7), limits.upgrade_source_cap);
        const last_processed_us = try rows.signed(4);
        if (retry.trackingLapsed(last_processed_us, instant_us, policy.window_us)) continue;
        policy.max_subjects = @min(policy.max_subjects, limits.active_cap);
        var state = retry.State{ .last_processed_us = last_processed_us };
        try state.decodeAttempts(attempts, policy);
        const jail = try rows.boundedBytes(1, 64);
        _ = Name.init(jail) catch return error.InvalidRetryState;
        const subject = try self.decodeRetrySubject(&rows, 2, 3);
        if (!try self.covered(records.hostScope(subject), .{ .live = instant_us })) {
            // Why: Conversion reports the difference between eligible and carried rows in its own summary.
            _ = try ban_decision.admitEvidence(self);
            try ban_decision.writeEvidence(self, jail, subject, state);
            eligible += 1;
        }
        if (result.resumeAfterWork(self.work_remaining)) break;
    }
    if (eligible != 0) {
        var summary = try self.statement("UPDATE upgrade_tracking SET eligible=eligible+?1 WHERE id=1;");
        defer summary.deinit();
        try summary.int(1, eligible);
        try summary.done();
        if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
    }
    return result;
}

pub fn historyPage(self: *Store, cursor: i64) Error!upgrade.Page {
    var rows = try self.statement(
        \\SELECT s.sequence,e.canonical_scope,e.jail,e.origin,e.confirmed_us,d.decided_us,d.evidence,
        \\       CASE WHEN o.decision_id IS NOT NULL AND (o.lease_kind<>0 OR (
    ++ count.owner_removal_owed ++
        \\)) THEN 1 ELSE 0 END
        \\FROM confirmed_history_sequence s
        \\JOIN confirmed_effect_events e ON e.event_id=s.event_id
        \\LEFT JOIN confirmed_event_details d ON d.event_id=e.event_id
        \\LEFT JOIN effect_owners o ON o.scope_key=e.scope_key AND o.jail=e.jail AND o.decision_id=e.decision_id
        \\LEFT JOIN native_effects n ON n.scope_key=o.scope_key
        \\LEFT JOIN effect_intents i ON i.intent_id=n.intent_id
        \\WHERE s.sequence>?1 ORDER BY s.sequence LIMIT ?2;
    );
    defer rows.deinit();
    try rows.int(1, cursor);
    try rows.int(2, limits.upgrade_page_rows);
    var result = upgrade.Page{ .cursor = cursor };
    while (try rows.row()) {
        result.cursor = try rows.signed(0);
        result.rows += 1;
        if (try rows.signed(7) != 0) continue;
        const scope = legacy_scope.decode(try rows.bytes(1)) catch return error.InvalidEffect;
        const jail = try rows.boundedBytes(2, 64);
        _ = Name.init(jail) catch return error.InvalidEffect;
        const origin = try records.decodeEnum(placement.Origin, try rows.signed(3));
        if (origin != .detection and origin != .config and origin != .operator) return error.InvalidEffect;
        const confirmed = try rows.signed(4);
        const placed = try rows.optionalSigned(5) orelse confirmed;
        if (placed < 0 or confirmed < placed) return error.InvalidEffect;
        const placer_id = try self.placerId(.jail, jail);
        const id = try methods.nextPlacementId(self);
        var encoded: [18]u8 = undefined;
        const seq = seq: {
            var record = try self.statement(
                \\INSERT INTO record(id,scope,origin,placer,strike,flags,entries,placed_us,confirm_ms,end_s,end_reason)
                \\VALUES(?1,?2,?3,?4,0,0,1,?5,?6,?7,?8) RETURNING seq;
            );
            defer record.deinit();
            try record.int(1, id);
            try record.blob(2, scope.encode(&encoded));
            try record.int(3, @backingInt(origin));
            try record.int(4, placer_id);
            try record.int(5, placed);
            try record.int(6, @divFloor(confirmed - placed, std.time.us_per_ms));
            try record.int(7, @divFloor(confirmed - placed, std.time.us_per_s));
            try record.int(8, @backingInt(placement.EndReason.before_upgrade));
            if (!try record.row()) return error.InvalidEffect;
            const seq = try record.signed(0);
            try record.done();
            break :seq seq;
        };
        const details = try rows.boundedBytes(6, records.max_match_bytes);
        if (details.len != 0) try @import("history_retention.zig").writeMatch(self, id, scope.encode(&encoded), placer_id, details);
        try self.notePlacementHour(placed, placer_id);
        try self.noteRecordHour(seq, confirmed);
        if (result.resumeAfterWork(self.work_remaining)) break;
    }
    return result;
}
