// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Deletes a jail's detection evidence whose window has lapsed, in bounded batches under a cleanup fence.
// Holds: Evidence is deleted only while the fence's jail, consumer and effect revisions and retry policy generation still match.

const std = @import("std");
const detection = @import("../detect/detection_record.zig");
const effects = @import("../effect/effect.zig");
const store = @import("store.zig");
const Error = store.Error;

pub fn Methods(comptime Store: type) type {
    return struct {
        pub const CleanupFence = struct {
            jail: []const u8,
            source: []const u8,
            generation: [32]u8,
            jail_revision: u64,
            consumer_revision: u64,
            effect_revision: u64,
            clock: effects.Clock,
        };
        pub const RetryRetirementCandidate = struct { subject: detection.Subject, last_processed_us: i64 };
        pub fn retryRetirementCandidate(self: *Store, jail: []const u8, after: ?detection.Subject) Error!?RetryRetirementCandidate {
            _ = try self.maintenanceRevision();
            try Store.maintenanceKey(jail, "@retired");
            return nextRetirementCandidate(self, jail, after);
        }
        fn nextRetirementCandidate(self: *Store, jail: []const u8, after: ?detection.Subject) Error!?RetryRetirementCandidate {
            // Why: Eligibility is tested by the caller, not in WHERE, so each returned row costs one examination and the scan is bounded.
            var row = try self.statement(if (after == null)
                "SELECT family,subject,last_processed_us FROM detection_evidence WHERE jail=?1 ORDER BY family,subject LIMIT 1;"
            else
                "SELECT family,subject,last_processed_us FROM detection_evidence WHERE jail=?1 AND (family,subject)>(?2,?3) ORDER BY family,subject LIMIT 1;");
            defer row.deinit();
            try row.text(1, jail);
            if (after) |*subject| try Store.bindSubject(&row, subject);
            if (!try row.row()) return null;
            return .{ .subject = try self.decodeRetrySubject(&row, 0, 1), .last_processed_us = try row.signed(2) };
        }
        fn checkRetirementFence(self: *Store, fence: CleanupFence) Error!i64 {
            _ = try self.maintenanceRevision();
            try Store.maintenanceKey(fence.jail, "@retired");
            if (try self.revision(fence.jail) != fence.jail_revision or try self.consumerRevision() != fence.consumer_revision or
                try self.maintenanceEffectRevision() != fence.effect_revision) return error.StaleMaintenance;
            if (try self.readRetryPolicy(fence.jail)) |policy| if (!std.mem.eql(u8, &policy.generation, &fence.generation)) return error.RetryGenerationMismatch;
            return self.cleanupClock(fence.clock);
        }
        pub fn retireRetrySubject(self: *Store, fence: CleanupFence, candidate: RetryRetirementCandidate) Error!bool {
            try self.beginWrite();
            errdefer self.rollback();
            const now = try checkRetirementFence(self, fence);
            const admission = try self.readRetryPolicy(fence.jail) orelse return error.RetryAdmissionRequired;
            if (candidate.last_processed_us >= now -| admission.policy.window_us) {
                try self.commitTransaction();
                return false;
            }
            try retireOneTx(self, fence, candidate);
            try finishRetirementTx(self, fence, now);
            try self.commitTransaction();
            return true;
        }
        pub const max_retirement_batch = Store.attribution_batch;
        const retirement_examinations_per_slot: usize = 4;
        pub const RetirementBatch = struct {
            examined: usize = 0,
            retired: usize = 0,
            pinned_state: usize = 0,
            pinned_effect: usize = 0,
            last: ?detection.Subject = null,
            exhausted: bool = false,
            next_check_us: ?i64 = null,
            effect_revision: u64 = 0,
            yielded: bool = false,
        };
        pub fn retireRetrySubjects(self: *Store, fence: CleanupFence, after: ?detection.Subject, now_us: i64, window_us: i64, max: usize) Error!RetirementBatch {
            if (max == 0 or max > max_retirement_batch) return error.InvalidRetryState;
            const prior_rollback = self.rollback_error_code;
            self.rollback_error_code = null;
            const batch = retireRetrySubjectsTx(self, fence, after, now_us, window_us, max) catch |failure| {
                // Why: The errdefer in retireRetrySubjectsTx has already rolled back, so only a clean rollback lets an interruption yield.
                const clean = !self.reopen_required and self.rollback_error_code == null and self.api.get_autocommit(self.db) != 0;
                if (self.rollback_error_code == null) self.rollback_error_code = prior_rollback;
                if (failure != error.Interrupted or !clean) return failure;
                if (max <= 1) return error.MaintenanceWorkExhausted;
                return .{ .yielded = true };
            };
            if (self.rollback_error_code == null) self.rollback_error_code = prior_rollback;
            return batch;
        }
        // Why: Eligibility needs an age strictly past the window, so the first eligible instant is one microsecond after it ends.
        fn retirementNextCheck(last_processed_us: i64, window_us: i64) ?i64 {
            return std.math.cast(i64, @as(i128, last_processed_us) + @as(i128, window_us) + 1);
        }
        fn retireRetrySubjectsTx(self: *Store, fence: CleanupFence, after: ?detection.Subject, now_us: i64, window_us: i64, max: usize) Error!RetirementBatch {
            try self.beginWrite();
            errdefer self.rollback();
            const now = try checkRetirementFence(self, fence);
            if (try self.readRetryPolicy(fence.jail) == null) return error.RetryAdmissionRequired;
            var batch = RetirementBatch{};
            var cursor = after;
            while (batch.retired < max and batch.examined < max * retirement_examinations_per_slot) {
                // Why: The fence check above validated the maintenance clock and key in this write transaction.
                const candidate = (try nextRetirementCandidate(self, fence.jail, cursor)) orelse {
                    batch.exhausted = true;
                    // Why: Evidence written after this pass lapses one window from now at the soonest, so the pass rechecks by then.
                    if (retirementNextCheck(now_us, window_us)) |next| batch.next_check_us = if (batch.next_check_us) |prior| @min(prior, next) else next;
                    break;
                };
                cursor = candidate.subject;
                batch.last = candidate.subject;
                batch.examined += 1;
                if (candidate.last_processed_us < now_us -| window_us) {
                    try retireOneTx(self, fence, candidate);
                    batch.retired += 1;
                } else {
                    batch.pinned_state += 1;
                    if (retirementNextCheck(candidate.last_processed_us, window_us)) |next| {
                        batch.next_check_us = if (batch.next_check_us) |prior| @min(prior, next) else next;
                    }
                }
            }
            if (batch.retired != 0) try finishRetirementTx(self, fence, now);
            batch.effect_revision = try self.maintenanceEffectRevision();
            try self.commitTransaction();
            return batch;
        }
        fn finishRetirementTx(self: *Store, fence: CleanupFence, now: i64) Error!void {
            var floor = try self.statement("UPDATE retry_clock SET floor_us=?1 WHERE id=1;");
            defer floor.deinit();
            try floor.int(1, now);
            try floor.done();
            if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
            try self.fault(.after_retry_retire);
            try self.finishCleanupClock(fence.clock, now);
        }
        fn retireOneTx(self: *Store, fence: CleanupFence, candidate: RetryRetirementCandidate) Error!void {
            var remove = try self.statement("DELETE FROM detection_evidence WHERE jail=?1 AND family=?2 AND subject=?3 AND last_processed_us=?4;");
            defer remove.deinit();
            try remove.text(1, fence.jail);
            try Store.bindSubject(&remove, &candidate.subject);
            try remove.int(4, candidate.last_processed_us);
            try remove.done();
            if (self.api.changes(self.db) != 1) return error.StaleMaintenance;
            self.ban_delta.tracked -= 1;
        }
    };
}
