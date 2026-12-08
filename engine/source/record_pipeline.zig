// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Commits each source record with its receipt, processed outcome and checkpoint to the store, singly or in a batch frame.
// Holds: Records are refused until restore loads the committed checkpoint, and a failed frame or a revision mismatch forces it again.

const std = @import("std");
const shared = @import("shared");
const records = @import("source_record.zig");
const durable = @import("../store/store.zig");
const group_commit = @import("../store/group_commit.zig");
const health = @import("../platform/storage_health.zig");
const time = @import("../time/time.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");

pub const ReceiptAdmission = struct {
    generation: [32]u8,
    clock_context: ?*anyopaque = null,
    clock: *const fn (?*anyopaque) anyerror!time.Timestamp = systemClock,

    fn systemClock(_: ?*anyopaque) !time.Timestamp {
        return .{ .us = shared.clock.microTimestamp() };
    }
};
const CandidateReceipt = struct { identity: [32]u8, time: time.Timestamp };

pub const Prepared = struct {
    checkpoint: []const u8,
    disposition: []const u8,
    event_time: ?f64 = null,
    native_time: ?@import("source_time_policy.zig").Result = null,
    zone_provenance: ?@import("../time/time_record.zig").Provenance = null,
    effects_clock: ?@import("../effect/effect.zig").Clock = null,
    native_detection: ?@import("../detect/detection_record.zig").Outcome = null,
    native_detections: ?[]const @import("../detect/detection_record.zig").Outcome = null,
    native_retry: ?@import("../detect/retry.zig").Admission = null,
    retry_suspended: bool = false,
    retry_evidence: @import("../detect/retry.zig").Evidence = .{},
    consumers: ?@import("../detect/consumer.zig").Batch = null,
    consumer_manifest: ?@import("../detect/consumer.zig").Manifest = null,
    context: ?*anyopaque,
    publish: *const fn (?*anyopaque) void,
    release: *const fn (?*anyopaque) void,

    fn malformedBody(self: *const Prepared) bool {
        if (self.native_detection) |value| return value.kind == .malformed_body;
        const values = self.native_detections orelse return false;
        // Why: A malformed body is the detector's fallback when it produced no other outcome for the record.
        return values.len == 1 and values[0].kind == .malformed_body;
    }
};
pub const Restored = struct {
    context: ?*anyopaque,
    publish: *const fn (?*anyopaque) void,
    release: *const fn (?*anyopaque) void,
};
pub const Processor = struct {
    context: ?*anyopaque,
    prepare: *const fn (records.Record, ?*anyopaque) anyerror!Prepared,
    prepare_restore: *const fn (?[]const u8, ?*anyopaque) anyerror!Restored,
};
pub const Pipeline = struct {
    store: *durable.Store,
    jail: []const u8,
    processor: Processor,
    ready: bool = false,
    revision: u64 = 0,
    gate: ?*health.Gate = null,
    recovery_generation: u64 = 0,
    receipts: ?ReceiptAdmission = null,
    // Does:  The receipt key and time chosen for the record being admitted, kept so a retry of that record reuses the same time.
    candidate_receipt: ?CandidateReceipt = null,
    // Does:  Detection decisions this pipeline's commits made durable: bans placed and log-only records.
    decisions: u64 = 0,
    unreported_malformed: u64 = 0,

    pub fn admit(self: *Pipeline) !void {
        try self.admitClock(false);
    }

    fn admitClock(self: *Pipeline, in_transaction: bool) !void {
        if (self.gate) |gate| try gate.admit(self.recovery_generation);
        if (!self.ready) {
            self.park();
            return error.RestoreRequired;
        }
        if (self.store.schema_version >= 7) if (self.receipts) |admission| {
            const read = if (in_transaction) self.store.readAdmissionClock(self.store.schema_version) else self.store.admissionClock();
            const floor = read catch |failure| {
                self.failed(failure);
                return failure;
            };
            if (floor) |value| if ((try admission.clock(admission.clock_context)).us < value.us) {
                self.receiptClockFailed(value.us);
                return error.ReceiptClockReversed;
            };
        };
    }

    pub fn park(self: *Pipeline) void {
        self.ready = false;
        if (self.gate) |gate| if (gate.snapshot().phase == .healthy) gate.failed(error.RestoreRequired, .{});
    }

    fn frameFailed(self: *Pipeline, cause: anyerror) anyerror {
        self.candidate_receipt = null;
        self.ready = false;
        if (health.retryable(cause)) {
            self.failed(cause);
            return cause;
        }
        std.log.err("native: jail={f} record frame rolled back: {s}; recovering as RestoreRequired", .{ shared.types.fmtEscapes(self.jail), @errorName(cause) });
        self.failed(error.RestoreRequired);
        return error.RestoreRequired;
    }

    pub fn receiptClockFailed(self: *Pipeline, floor_us: i64) void {
        self.ready = false;
        if (self.gate) |gate| gate.receiptClockFailed(floor_us);
    }

    fn failed(self: *Pipeline, cause: anyerror) void {
        if (retainsAdmission(cause)) return;
        if (cause == error.EffectClockReversed) {
            const floor = self.store.admissionClock() catch {
                self.ready = false;
                if (self.gate) |gate| gate.failed(cause, .{});
                return;
            };
            self.receiptClockFailed(if (floor) |value| value.us else shared.clock.microTimestamp());
            return;
        }
        if (cause == error.ConsumerClockReversed) {
            const floor = self.store.consumer_clock_floor_us orelse {
                self.ready = false;
                if (self.gate) |gate| gate.failed(error.InvalidConsumer, .{});
                return;
            };
            self.receiptClockFailed(floor);
            return;
        }
        if (cause == error.ReceiptConflict) {
            self.ready = false;
            return;
        }
        if (self.gate) |gate| {
            self.ready = false;
            gate.failed(cause, .{
                .sqlite_code = self.store.last_error_code,
                .rollback_code = self.store.rollback_error_code,
                .reopen_required = self.store.reopen_required,
            });
        }
    }

    fn prepareFailed(self: *Pipeline, cause: anyerror, receipt: ?time.Timestamp) void {
        if (cause == error.ReceiptClockReversed) if (receipt) |saved| {
            self.receiptClockFailed(saved.us);
            return;
        };
        self.failed(cause);
        // Why: A receipt conflict from the processor has no source-repair owner, so it fails the gate instead of only parking.
        if (cause == error.ReceiptConflict) if (self.gate) |gate| gate.failed(cause, .{});
    }

    fn beginDiagnostics(self: *Pipeline) void {
        if (!self.store.reopen_required) {
            self.store.last_error_code = null;
            self.store.rollback_error_code = null;
        }
    }

    pub fn restore(self: *Pipeline, allocator: std.mem.Allocator) anyerror!void {
        self.ready = false;
        if (self.gate) |gate| {
            const status = gate.snapshot();
            if (status.phase != .recovering or status.recovery_step != .state) return error.RecoveryOutOfOrder;
        }
        self.beginDiagnostics();
        self.restoreCommitted(allocator) catch |failure| {
            self.failed(failure);
            return failure;
        };
    }

    fn restoreCommitted(self: *Pipeline, allocator: std.mem.Allocator) !void {
        if (self.receipts) |admission| try self.store.validateReceiptGeneration(self.jail, admission.generation);
        const checkpoint = try self.store.snapshot(allocator, self.jail);
        defer checkpoint.deinit(allocator);
        const staged = try self.processor.prepare_restore(checkpoint.payload, self.processor.context);
        defer staged.release(staged.context);
        if (try self.store.revision(self.jail) != checkpoint.revision) return error.StaleCheckpoint;
        staged.publish(staged.context);
        self.revision = checkpoint.revision;
        if (self.gate) |gate| self.recovery_generation = gate.snapshot().generation;
        self.ready = true;
    }

    pub fn commitBlocked(cause: anyerror) bool {
        return cause == error.ReserveBackpressure or cause == error.RetryCapacity or cause == error.StorageCapacity;
    }

    pub fn sourceLocalIntervention(cause: anyerror) bool {
        return cause == error.OutsideTimezoneCoverage;
    }

    pub fn acknowledge(record: records.Record, context: ?*anyopaque) anyerror!void {
        const self: *Pipeline = @ptrCast(@alignCast(context orelse return error.MissingPipeline));
        try self.admit();
        self.beginDiagnostics();
        self.acknowledgeAdmitted(record) catch |failure| {
            if (self.gate != null and !retainsAdmission(failure)) self.park();
            return failure;
        };
    }

    fn retainsAdmission(cause: anyerror) bool {
        return cause == error.ConsumerExpired or cause == error.ConsumerPending or cause == error.EffectExpired or cause == error.RetryInFreshTransaction or commitBlocked(cause) or sourceLocalIntervention(cause);
    }

    pub fn acknowledgeBatch(batch: []const records.Record, acknowledged: *usize, context: ?*anyopaque) anyerror!void {
        const self: *Pipeline = @ptrCast(@alignCast(context orelse return error.MissingPipeline));
        acknowledged.* = 0;
        if (batch.len == 0) return;
        try self.admit();
        self.beginDiagnostics();
        while (acknowledged.* < batch.len) {
            self.acknowledgeFrame(batch[acknowledged.*..], acknowledged) catch |failure| {
                if (self.gate != null and !retainsAdmission(failure)) self.park();
                return failure;
            };
        }
    }

    fn acknowledgeFrame(self: *Pipeline, batch: []const records.Record, acknowledged: *usize) !void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.detect) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        if (batch.len > group_commit.max_batch_records) return error.InvalidRecord;
        var frame = self.store.beginBatch() catch |failure| {
            self.failed(failure);
            return failure;
        };
        var staged: usize = 0;
        var malformed: u64 = 0;
        const refusal: ?anyerror = for (batch) |record| {
            self.stageInFrame(&frame, record, &malformed) catch |cause| break cause;
            staged += 1;
        } else null;
        if (staged == 0) {
            self.store.rollback();
            if (refusal) |cause| return cause;
            return;
        }
        if (frame.cause) |broken| {
            self.store.rollback();
            const first = refusal orelse broken;
            return self.frameFailed(if (retainsAdmission(first)) broken else first);
        }
        const decided = self.store.ban_counts.decided;
        self.store.commitBatch(&frame) catch |failure| return self.frameFailed(failure);
        self.unreported_malformed +|= malformed;
        self.decisions +|= self.store.ban_counts.decided -| decided;
        acknowledged.* += staged;
        if (self.gate) |gate| for (0..frame.records) |_| gate.committed();
        if (refusal) |cause| if (cause != error.RetryInFreshTransaction) return cause;
    }

    fn stageInFrame(self: *Pipeline, frame: *group_commit.Frame, record: records.Record, malformed: *u64) !void {
        if (try self.alreadyAdmitted(record)) return;
        self.store.openBatchRecord(frame) catch |failure| {
            self.failed(failure);
            return failure;
        };
        errdefer self.store.dropBatchRecord(frame);
        var observed = record;
        var receipt: ?durable.Receipt = null;
        if (self.receipts) |admission| if (record.kind == .data) {
            const identity = self.receiptIdentity(record, admission);
            const key = receiptKey(identity);
            if (self.candidate_receipt) |candidate| {
                if (!std.mem.eql(u8, &candidate.identity, &key)) {
                    self.park();
                    return error.RestoreRequired;
                }
            } else self.candidate_receipt = .{ .identity = key, .time = try admission.clock(admission.clock_context) };
            const reserved = self.store.reserveReceiptStep(identity, self.candidate_receipt.?.time, self.revision) catch |failure| {
                const cause = if (failure == error.ReceiptAlreadyCommitted) error.ConcurrentWriter else failure;
                self.failed(cause);
                return cause;
            };
            observed.receipt_time = reserved.time;
            receipt = .{ .time = reserved.time, .generation = admission.generation };
            try self.admitClock(true);
        };
        const prepared = self.processor.prepare(observed, self.processor.context) catch |failure| {
            self.prepareFailed(failure, observed.receipt_time);
            return failure;
        };
        defer prepared.release(prepared.context);
        try self.admitClock(true);
        const result = self.store.closeBatchRecord(frame, self.storeRecord(record, prepared, receipt)) catch |err| {
            if (err == error.StaleCheckpoint or err == error.StaleConsumerCheckpoint) self.ready = false;
            self.failed(err);
            return err;
        };
        if (result == .already_committed) {
            self.ready = false;
            self.failed(error.ConcurrentWriter);
            return error.ConcurrentWriter;
        }
        self.candidate_receipt = null;
        self.revision += 1;
        malformed.* += @intFromBool(prepared.malformedBody());
        prepared.publish(prepared.context);
    }

    fn acknowledgeAdmitted(self: *Pipeline, record: records.Record) !void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.detect) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        if (try self.alreadyAdmitted(record)) return;
        var observed = record;
        var receipt: ?durable.Receipt = null;
        if (self.receipts) |admission| if (record.kind == .data) {
            const identity = self.receiptIdentity(record, admission);
            const key = receiptKey(identity);
            if (self.candidate_receipt) |candidate| {
                if (!std.mem.eql(u8, &candidate.identity, &key)) {
                    self.park();
                    return error.RestoreRequired;
                }
            } else self.candidate_receipt = .{ .identity = key, .time = try admission.clock(admission.clock_context) };
            const saved = self.store.beginReceipt(identity, self.candidate_receipt.?.time, self.revision) catch |failure| {
                const cause = if (failure == error.ReceiptAlreadyCommitted) error.ConcurrentWriter else failure;
                self.failed(cause);
                return cause;
            };
            self.candidate_receipt = null;
            observed.receipt_time = saved;
            receipt = .{ .time = saved, .generation = admission.generation };
            try self.admit();
        };
        const prepared = self.processor.prepare(observed, self.processor.context) catch |failure| {
            self.prepareFailed(failure, observed.receipt_time);
            return failure;
        };
        defer prepared.release(prepared.context);
        try self.admit();
        const decided = self.store.ban_counts.decided;
        const result = self.store.commitRecord(self.storeRecord(record, prepared, receipt)) catch |err| {
            if (err == error.StaleCheckpoint or err == error.StaleConsumerCheckpoint) self.ready = false;
            self.failed(err);
            return err;
        };
        self.decisions +|= self.store.ban_counts.decided -| decided;
        if (result == .already_committed) {
            self.ready = false;
            self.failed(error.ConcurrentWriter);
            return error.ConcurrentWriter;
        }
        self.revision += 1;
        self.unreported_malformed +|= @intFromBool(prepared.malformedBody());
        prepared.publish(prepared.context);
        if (self.gate) |gate| gate.committed();
    }

    fn storeRecord(self: *const Pipeline, record: records.Record, prepared: Prepared, receipt: ?durable.Receipt) durable.Record {
        return .{
            .jail = self.jail,
            .source = record.source,
            .source_path = record.source_path,
            .occurrence = record.occurrence,
            .cursor = record.cursor,
            .raw_hash = record.raw_hash,
            .event_time = prepared.event_time,
            .timestamp_us = record.timestamp_us,
            .receipt = receipt,
            .native_time_outcome = prepared.native_time,
            .zone_provenance = prepared.zone_provenance,
            .effects_clock = prepared.effects_clock,
            .native_detection = prepared.native_detection,
            .native_detections = prepared.native_detections,
            .native_retry = prepared.native_retry,
            .retry_suspended = prepared.retry_suspended,
            .retry_evidence = prepared.retry_evidence,
            .expected_revision = self.revision,
            .disposition = prepared.disposition,
            .checkpoint = prepared.checkpoint,
            .consumers = prepared.consumers,
            .consumer_manifest = prepared.consumer_manifest,
        };
    }

    fn alreadyAdmitted(self: *Pipeline, record: records.Record) !bool {
        const exists = self.store.hasRecord(self.jail, record.source, record.occurrence, record.raw_hash) catch |failure| {
            self.failed(failure);
            return failure;
        };
        if (!exists) return false;
        if (self.receipts) |admission| if (record.kind == .data) {
            const saved = self.store.committedReceipt(self.receiptIdentity(record, admission)) catch |failure| {
                self.failed(failure);
                return failure;
            };
            if (saved == null) {
                self.failed(error.RestoreRequired);
                return error.RestoreRequired;
            }
        };
        const revision = self.store.revision(self.jail) catch |failure| {
            self.failed(failure);
            return failure;
        };
        if (revision != self.revision) {
            self.ready = false;
            self.failed(error.RestoreRequired);
            return error.RestoreRequired;
        }
        if (self.receipts) |admission| if (self.candidate_receipt) |candidate| {
            if (std.mem.eql(u8, &candidate.identity, &receiptKey(self.receiptIdentity(record, admission)))) self.candidate_receipt = null;
        };
        return true;
    }

    fn receiptIdentity(self: *const Pipeline, record: records.Record, admission: ReceiptAdmission) durable.ReceiptIdentity {
        return .{ .jail = self.jail, .source = record.source, .occurrence = record.occurrence, .cursor = record.cursor, .raw_hash = record.raw_hash, .generation = admission.generation };
    }

    fn receiptKey(identity: durable.ReceiptIdentity) [32]u8 {
        var hash = std.crypto.hash.sha2.Sha256.init(.{});
        hash.update("fail2zig-receipt-candidate-v1\x00");
        for ([_][]const u8{ identity.jail, identity.source, identity.occurrence, &identity.raw_hash, &identity.generation }) |part| {
            var length: [8]u8 = undefined;
            std.mem.writeInt(u64, &length, part.len, .little);
            hash.update(&length);
            hash.update(part);
        }
        var result: [32]u8 = undefined;
        hash.final(&result);
        return result;
    }
};
