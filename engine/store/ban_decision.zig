// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Turns a record's detected failures into tracked evidence, active or standing detection bans at the strike, or log-only records.
// Holds: Runs inside the record's transaction, so evidence, placement or record commits with the record's receipt and source position.

const std = @import("std");
const shared = @import("shared");
const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const detection = @import("../detect/detection_record.zig");
const retry = @import("../detect/retry.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const strike = @import("../ban/strike.zig");
const limits = @import("../ban/limits.zig");
const store = @import("store.zig");
const Error = store.Error;
const Record = store.Record;
const us_per_s: i64 = 1_000_000;

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Advances the retry clock once for a record, then counts each of its candidate outcomes against the jail's evidence.
        // Holds: The advance precedes every evidence read of the record, so the clock's floor is the record's processing time throughout.
        pub fn commitDetections(self: *Store, record: *const Record, detections: []const detection.Outcome, admission: retry.Admission) Error!void {
            if (admission.processing_us) |now| try advanceRetryClock(self, now);
            var occurrence: ?[32]u8 = null;
            for (detections) |detected| try commitCandidate(self, record, detected, admission, &occurrence);
        }

        // Does:  Counts one candidate failure of a jail's address; at maxretry it places a ban, or a record when the jail does not enforce.
        // Holds: A decision deletes the address's evidence row, and an address a live placement covers gets no ban and no strike.
        fn commitCandidate(self: *Store, record: *const Record, detected: detection.Outcome, admission: retry.Admission, occurrence: *?[32]u8) Error!void {
            if (detected.kind != .candidate) return;
            const outcome = record.native_time_outcome orelse return error.InvalidRecord;
            if (outcome != .eligible) return error.InvalidRecord;
            const now = admission.processing_us orelse return error.InvalidRecord;
            const subject = detected.subject orelse return error.InvalidRecord;
            const previous = try readEvidence(self, record.jail, subject, admission.policy, now);
            const key = occurrence.* orelse retry.occurrenceKey(record.source, record.occurrence);
            occurrence.* = key;
            const attempt = retry.Attempt{ .at_us = outcome.eligible.timestamp.us, .occurrence = key };
            switch (try retry.advance(admission.policy, previous, subject, attempt, now, record.retry_evidence)) {
                .duplicate => return,
                .tracked => |state| {
                    if (previous == null and try admitEvidence(self)) {
                        self.ban_delta.intake.evictions += 1;
                        self.ban_delta.intake.last_eviction_us = now;
                    }
                    try writeEvidence(self, record.jail, subject, state);
                    return self.fault(.after_retry_state);
                },
                .threshold => if (previous != null) try deleteEvidence(self, record.jail, subject),
            }
            const host = hostScope(subject);
            if (try self.covered(host, now)) return;
            const placer = try self.placerId(.jail, record.jail);
            const match = record.retry_evidence.text;
            if (!admission.enforces()) {
                try self.appendLogOnly(placer, host, match, now);
                self.ban_delta.intake.decisions += 1;
                return;
            }
            const standing_held = std.math.cast(u64, self.currentBanCounts().standing) orelse return error.InvalidRetryState;
            const active = switch (strike.decide((try self.strikeCount(host, now)).count, false, self.standing.room(standing_held))) {
                .active => |value| value,
                .standing => |decided| {
                    _ = try self.placeStanding(.{ .origin = .detection, .placer = placer, .scope = host, .strike = decided.strike, .match = match }, now);
                    if (comptime build_options.diag) diag.limit(.standing_entries, standing_held + 1, self.standing.ceiling);
                    self.standing.owed = true;
                    self.ban_delta.intake.decisions += 1;
                    return self.fault(.after_retry_decision);
                },
                .none => return error.InvalidRetryState,
            };
            const held = self.currentBanCounts().active;
            if (comptime build_options.diag) diag.limit(.banned_subjects, std.math.lossyCast(u64, held), limits.active_cap);
            if (held >= limits.active_cap) return error.RetryCapacity;
            var flags: placement.Flags = .{};
            if (active.held) |room| switch (room) {
                .ceiling => flags.held_ceiling = true,
                .unavailable => flags.held_unavailable = true,
                .available => {},
            };
            const deadline_us = std.math.add(i64, now, @as(i64, active.term_s) * us_per_s) catch return error.RetryTimeOverflow;
            _ = try self.placeActive(.{
                .origin = .detection,
                .placer = placer,
                .scope = host,
                .strike = active.strike,
                .flags = flags,
                .deadline_us = deadline_us,
                .match = match,
            }, now);
            self.ban_delta.intake.decisions += 1;
            if (active.held) |room| {
                const others = if (self.ban_delta.held) |prior| prior.others +| 1 else 0;
                self.ban_delta.held = .{ .address = hostAddress(subject), .cause = room, .at_us = now, .others = others };
            }
            try self.fault(.after_retry_decision);
        }

        fn advanceRetryClock(self: *Store, now_us: i64) Error!void {
            if (try self.readRetryClock()) |floor| if (now_us < floor) return error.ReceiptClockReversed;
            var clock = try self.statement("UPDATE retry_clock SET floor_us=CASE WHEN floor_us IS NULL OR floor_us<?1 THEN ?1 ELSE floor_us END WHERE id=1;");
            defer clock.deinit();
            try clock.int(1, now_us);
            try clock.done();
            if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
        }

        fn readEvidence(self: *Store, jail: []const u8, subject: detection.Subject, policy: retry.Policy, now_us: i64) Error!?retry.State {
            var row = try self.statement("SELECT last_processed_us,attempts FROM detection_evidence WHERE jail=?1 AND family=?2 AND subject=?3;");
            defer row.deinit();
            try row.text(1, jail);
            try Store.bindSubject(&row, &subject);
            if (!try row.row()) return null;
            var state = retry.State{ .last_processed_us = try row.signed(0) };
            try state.decodeAttempts(try row.boundedBytes(1, retry.max_attempts * retry.attempt_bytes), policy);
            if (state.count == 0 or state.last_processed_us > now_us) return error.InvalidRetryState;
            return state;
        }

        pub fn writeEvidence(self: *Store, jail: []const u8, subject: detection.Subject, state: retry.State) Error!void {
            var bytes: [retry.max_attempts * retry.attempt_bytes]u8 = undefined;
            var row = try self.statement("INSERT INTO detection_evidence VALUES(?1,?2,?3,?4,?5) " ++
                "ON CONFLICT(jail,family,subject) DO UPDATE SET last_processed_us=excluded.last_processed_us,attempts=excluded.attempts;");
            defer row.deinit();
            try row.text(1, jail);
            try Store.bindSubject(&row, &subject);
            try row.int(4, state.last_processed_us);
            try row.blob(5, state.encodeAttempts(&bytes));
            try row.done();
        }

        // Does:  Makes room for one new evidence row and reports whether it displaced the oldest row.
        // Holds: The pool never holds more than retry.max_pool_subjects rows that this path admitted.
        pub fn admitEvidence(self: *Store) Error!bool {
            const tracked = self.currentBanCounts().tracked;
            if (comptime build_options.diag) diag.limit(.retry_rows, std.math.lossyCast(u64, tracked), retry.max_pool_subjects);
            if (tracked < retry.max_pool_subjects) {
                self.ban_delta.tracked += 1;
                return false;
            }
            // Why: No evidence row outlives the ban of its address, so every row is idle and the stalest is always the one to evict.
            var oldest = try self.statement("DELETE FROM detection_evidence WHERE rowid=(SELECT rowid FROM detection_evidence ORDER BY last_processed_us,rowid LIMIT 1);");
            defer oldest.deinit();
            try oldest.done();
            if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
            return true;
        }

        fn deleteEvidence(self: *Store, jail: []const u8, subject: detection.Subject) Error!void {
            var row = try self.statement("DELETE FROM detection_evidence WHERE jail=?1 AND family=?2 AND subject=?3;");
            defer row.deinit();
            try row.text(1, jail);
            try Store.bindSubject(&row, &subject);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
            self.ban_delta.tracked -= 1;
        }
    };
}

fn hostAddress(subject: detection.Subject) shared.IpAddress {
    return switch (subject) {
        .v4 => |bytes| .{ .ipv4 = std.mem.readInt(u32, &bytes, .big) },
        .v6 => |bytes| .{ .ipv6 = std.mem.readInt(u128, &bytes, .big) },
    };
}

fn hostScope(subject: detection.Subject) ban_scope.Scope {
    var addr: [16]u8 = @splat(0);
    switch (subject) {
        .v4 => |address| {
            @memcpy(addr[0..4], &address);
            return .{ .set = .ipv4_host, .addr = addr, .prefix = 32 };
        },
        .v6 => |address| return .{ .set = .ipv6_host, .addr = address, .prefix = 128 },
    }
}
