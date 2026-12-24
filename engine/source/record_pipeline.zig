// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Commits source progress with its decisions and keeps the first receipt of a waiting entry.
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
// Holds: The jail owns these totals across session rebuilds, including a commit whose response was lost.
pub const JailTotals = struct {
    failures: u64 = 0,
    ignored: u64 = 0,
    decisions: u64 = 0,
    evictions: u64 = 0,
    unreported_evictions: u64 = 0,
    warned_us: ?i64 = null,
    pending: ?durable.RecordDelta = null,

    const eviction_warn_interval_us = 60 * std.time.us_per_s;

    fn add(self: *JailTotals, jail: []const u8, delta: durable.RecordDelta) void {
        self.failures +|= delta.failures;
        self.ignored +|= delta.ignored;
        self.decisions +|= delta.decisions;
        if (delta.evictions == 0) return;
        self.evictions +|= delta.evictions;
        self.unreported_evictions +|= delta.evictions;
        if (self.warned_us) |last| if (delta.last_eviction_us - last < eviction_warn_interval_us) return;
        std.log.warn("native: jail={f} tracking pool full: evicted {d} idle subjects", .{ shared.types.fmtEscapes(jail), self.unreported_evictions });
        self.unreported_evictions = 0;
        self.warned_us = delta.last_eviction_us;
    }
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
    totals: *JailTotals,
    unreported_malformed: u64 = 0,

    // Why: Only the restored revision can distinguish a lost commit response from a rollback.
    fn settleIntake(self: *Pipeline) void {
        const delta = self.totals.pending orelse return;
        self.totals.pending = null;
        if (delta.revision != self.revision) return;
        self.totals.add(self.jail, delta);
        self.unreported_malformed +|= delta.malformed;
        if (self.gate) |gate| gate.committed(delta.records);
    }

    pub fn admit(self: *Pipeline) !void {
        try self.admitClock(null);
    }

    fn admitClock(self: *Pipeline, clocks: ?*const durable.ClockFloors) !void {
        if (self.gate) |gate| try gate.admit(self.recovery_generation);
        if (!self.ready) {
            self.park();
            return error.RestoreRequired;
        }
        if (self.store.schema_version >= 7) if (self.receipts) |admission| {
            const floor = if (clocks) |staged| staged.maximum() else self.store.admissionClock() catch |failure| {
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
        self.settleIntake();
        if (self.gate) |gate| self.recovery_generation = gate.snapshot().generation;
        self.ready = true;
    }

    pub const commitBlocked = @import("source_repair.zig").commitBlocked;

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
        return cause == error.ConsumerExpired or cause == error.ConsumerPending or cause == error.EffectExpired or commitBlocked(cause) or sourceLocalIntervention(cause);
    }

    pub fn acknowledgeBatch(batch: []const records.Record, acknowledged: *usize, context: ?*anyopaque) anyerror!void {
        const self: *Pipeline = @ptrCast(@alignCast(context orelse return error.MissingPipeline));
        acknowledged.* = 0;
        if (batch.len == 0) return;
        try self.admit();
        self.beginDiagnostics();
        self.acknowledgeFrame(batch, acknowledged) catch |failure| {
            if (self.gate != null and !retainsAdmission(failure)) self.park();
            return failure;
        };
    }

    const FileProgress = struct {
        const counter_bytes = @import("source_processor.zig").checkpoint_bytes;

        source: []const u8,
        path: ?[]const u8,
        cursor: []const u8,
        incarnation: [16]u8,
        offset: u64,
        generation: [32]u8,
        counters: [counter_bytes]u8,

        fn capture(record: records.Record, prepared: Prepared, generation: [32]u8) ?FileProgress {
            const detection = prepared.native_detection orelse return null;
            const outcome = prepared.native_time orelse return null;
            if (record.oversized_bytes != null or outcome != .eligible or detection.kind != .no_match or
                prepared.consumers != null or prepared.consumer_manifest != null or prepared.retry_suspended or
                prepared.retry_evidence.text != null or prepared.checkpoint.len != counter_bytes) return null;
            return .{
                .source = record.source,
                .path = record.source_path,
                .cursor = record.cursor,
                .incarnation = record.file_incarnation orelse return null,
                .offset = record.byte_end orelse return null,
                .generation = generation,
                // Why: The batch owns the cursor, but preparing the next line overwrites the processor's counter bytes.
                .counters = prepared.checkpoint[0..counter_bytes].*,
            };
        }

        fn checkpoint(self: *const FileProgress, jail: []const u8, id: *[128]u8) !group_commit.FileCheckpoint {
            return .{ .generation = self.generation, .marker = .{
                .jail = jail,
                .source = self.source,
                .source_path = self.path,
                .occurrence = try records.fileCheckpointId(id, self.incarnation, self.offset),
                .cursor = self.cursor,
                .raw_hash = @splat(0),
                .disposition = "source-checkpoint",
                .checkpoint = &self.counters,
            } };
        }
    };

    fn acknowledgeFrame(self: *Pipeline, batch: []const records.Record, acknowledged: *usize) !void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.detect) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        if (batch.len > group_commit.max_batch_records) return error.InvalidRecord;
        var frame = self.store.beginBatch() catch |failure| {
            self.failed(failure);
            return failure;
        };
        var staged: usize = 0;
        var tail: ?FileProgress = null;
        const refusal: ?anyerror = for (batch) |record| {
            self.stageInFrame(&frame, &tail, batch[0..staged], record) catch |cause| break cause;
            staged += 1;
        } else null;
        if (frame.cause) |broken| {
            self.store.rollback();
            const first = refusal orelse broken;
            return self.frameFailed(if (retainsAdmission(first)) broken else first);
        }
        if (staged == 0 and !frame.pending_receipt) {
            self.store.rollback();
            if (refusal) |cause| return cause;
            return;
        }
        var id: [128]u8 = undefined;
        const marker = if (tail) |*last| last.checkpoint(self.jail, &id) catch |failure| {
            self.store.rollback();
            return self.frameFailed(failure);
        } else null;
        self.store.commitBatch(&frame, marker, &self.totals.pending) catch |failure| return self.frameFailed(failure);
        self.settleIntake();
        acknowledged.* = staged;
        if (refusal) |cause| return cause;
    }

    fn stageInFrame(self: *Pipeline, frame: *group_commit.Frame, tail: *?FileProgress, prior: []const records.Record, record: records.Record) !void {
        if (tail.*) |*last| if (!std.mem.eql(u8, last.source, record.source)) return error.InvalidRecord;
        const saved_revision = self.revision - frame.position.unwritten;
        if (try self.alreadyAdmitted(record, saved_revision)) return;
        // Why: An earlier line in this bounded batch can be covered by a checkpoint without an occurrence row.
        if (record.file_incarnation != null) for (prior) |earlier| {
            if (earlier.byte_start != record.byte_start or !std.mem.eql(u8, earlier.occurrence, record.occurrence) or
                !std.mem.eql(u8, earlier.source, record.source)) continue;
            if (!std.mem.eql(u8, &earlier.raw_hash, &record.raw_hash)) return error.OccurrenceConflict;
            return;
        };
        self.store.openBatchRecord(frame) catch |failure| {
            self.failed(failure);
            return failure;
        };
        errdefer self.store.dropBatchRecord(frame);
        // Why: Only a successful savepoint release publishes this line's times to the next line.
        var clocks = frame.clocks;
        var observed = record;
        var receipt: ?durable.Receipt = null;
        var new_receipt: ?group_commit.Reservation = null;
        if (self.receipts) |admission| if (record.kind == .data) {
            const identity = self.receiptIdentity(record, admission);
            const key = receiptKey(identity);
            if (self.candidate_receipt) |candidate| {
                if (!std.mem.eql(u8, &candidate.identity, &key)) {
                    self.park();
                    return error.RestoreRequired;
                }
            } else self.candidate_receipt = .{ .identity = key, .time = try admission.clock(admission.clock_context) };
            const reserved = self.store.reserveReceiptStep(identity, self.candidate_receipt.?.time, saved_revision, &clocks) catch |failure| {
                const cause = if (failure == error.ReceiptAlreadyCommitted) error.ConcurrentWriter else failure;
                self.failed(cause);
                return cause;
            };
            observed.receipt_time = reserved.time;
            if (reserved.reserved) new_receipt = .{ .identity = identity, .first = reserved.time };
            receipt = .{ .time = reserved.time, .generation = admission.generation };
            try self.admitClock(&clocks);
        };
        const prepared = self.processor.prepare(observed, self.processor.context) catch |failure| {
            // Why: A context can expire during a restart, so keep the first receipt before any record or checkpoint write.
            if (failure == error.ContextCapacity) if (new_receipt) |reservation| {
                self.store.restoreReceipt(frame, reservation.identity, reservation.first) catch |err| {
                    self.failed(err);
                    return err;
                };
            };
            self.prepareFailed(failure, observed.receipt_time);
            return failure;
        };
        defer prepared.release(prepared.context);
        try self.admitClock(&clocks);
        const progress = if (new_receipt) |fresh| FileProgress.capture(record, prepared, fresh.identity.generation) else null;
        const stored = self.storeRecord(record, prepared, receipt);
        const result = self.store.closeBatchRecord(frame, &clocks, stored, new_receipt, progress != null) catch |err| {
            if (err == error.RetryCapacity) if (new_receipt) |reservation| {
                self.store.restoreReceipt(frame, reservation.identity, reservation.first) catch |failure| {
                    self.failed(failure);
                    return failure;
                };
            };
            if (err == error.StaleCheckpoint or err == error.StaleConsumerCheckpoint) self.ready = false;
            self.failed(err);
            return err;
        };
        if (result == .already_committed) {
            self.ready = false;
            self.failed(error.ConcurrentWriter);
            return error.ConcurrentWriter;
        }
        tail.* = progress;
        self.candidate_receipt = null;
        self.revision += 1;
        // Why: The next record can finish a correlation started by this one, before the outer commit.
        prepared.publish(prepared.context);
    }

    fn acknowledgeAdmitted(self: *Pipeline, record: records.Record) !void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.detect) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        if (try self.alreadyAdmitted(record, self.revision)) return;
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
        const result = self.store.commitRecord(self.storeRecord(record, prepared, receipt), &self.totals.pending) catch |err| {
            if (err == error.StaleCheckpoint or err == error.StaleConsumerCheckpoint) self.ready = false;
            self.failed(err);
            return err;
        };
        if (result == .already_committed) {
            self.ready = false;
            self.failed(error.ConcurrentWriter);
            return error.ConcurrentWriter;
        }
        self.revision += 1;
        prepared.publish(prepared.context);
        self.settleIntake();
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

    fn alreadyAdmitted(self: *Pipeline, record: records.Record, saved_revision: u64) !bool {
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
        if (revision != saved_revision) {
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
