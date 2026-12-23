// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Validates a source record and commits it with its detections, ban decision, checkpoint, cursor and receipt in one transaction.
// Holds: A replayed occurrence with the stored raw hash returns already_committed unwritten; a different hash fails OccurrenceConflict.

const std = @import("std");
const native_record = @import("../time/time_record.zig");
const detection = @import("../detect/detection_record.zig");
const budget = @import("budget.zig");
const group_commit = @import("group_commit.zig");
const Position = group_commit.Position;
const store = @import("store.zig");
const Error = store.Error;
const Limits = store.Limits;
const Record = store.Record;
const CommitResult = store.CommitResult;
const latest_schema = store.latest_schema;
const max_native_detections = store.max_native_detections;

pub fn Methods(comptime Store: type) type {
    return struct {
        const recordGeneration = Store.recordGeneration;
        fn recordDetections(record: *const Record) Error![]const detection.Outcome {
            if (record.native_detections) |values| {
                if (record.native_detection != null or values.len == 0 or values.len > max_native_detections) return error.InvalidRecord;
                for (values, 0..) |value, i| if (value.subject) |subject| {
                    for (values[0..i]) |prior| if (prior.subject) |previous| {
                        if (std.meta.eql(subject, previous)) return error.InvalidRecord;
                    };
                };
                return values;
            }
            if (record.native_detection) |*value| return @as(*const [1]detection.Outcome, @ptrCast(value));
            return &.{};
        }
        pub fn commitRecord(self: *Store, record: Record, pending: *?store.RecordDelta) Error!CommitResult {
            try self.usable();
            const detections = try validateRecord(&record);
            try self.beginIntakeWrite(budget.record_pages);
            errdefer self.rollback();
            var position: Position = .{};
            const result = try self.commitRecordStep(&record, detections, &position, null);
            if (result == .already_committed) {
                try self.commitTransaction();
                return .already_committed;
            }
            if (position.previous) |range| try self.releasePreviousRecords(range);
            try self.commitRecordTransaction(pending);
            return .committed;
        }
        pub fn validateRecord(record: *const Record) Error![]const detection.Outcome {
            const detections = try recordDetections(record);
            if (record.jail.len == 0 or record.source.len == 0 or record.occurrence.len == 0 or record.cursor.len == 0 or
                record.jail.len > 4096 or record.source.len > Limits.source_bytes or record.occurrence.len > 16384 or record.cursor.len > Limits.cursor_bytes or
                record.checkpoint.len > Limits.checkpoint_bytes or record.disposition.len > 64) return error.InvalidRecord;
            if (record.source_path) |path| if (path.len > Limits.source_bytes or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidRecord;
            if (record.event_time) |time| if (!std.math.isFinite(time)) return error.InvalidRecord;
            try record.retry_evidence.validate();
            if (record.retry_evidence.text != null and record.native_retry == null) return error.InvalidRecord;
            if (record.consumers) |batch| try batch.validate();
            return detections;
        }
        pub fn commitRecordStep(
            self: *Store,
            record: *const Record,
            detections: []const detection.Outcome,
            position: *Position,
            progress: ?group_commit.Reservation,
        ) Error!CommitResult {
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 2 or schema > latest_schema) return error.UnsupportedSchema;
            self.schema_version = schema;
            const source_generation = if (schema >= 14) try recordGeneration(record) else null;
            if (schema >= 9) {
                const registered = try self.readRetryPolicy(record.jail);
                if ((registered != null) != (record.native_retry != null)) return error.RetryAdmissionRequired;
                if (registered) |saved| {
                    const supplied = record.native_retry.?;
                    if (!std.mem.eql(u8, &saved.generation, &supplied.generation) or !try Store.retryPoliciesEqual(saved.policy, supplied.policy)) return error.RetryGenerationMismatch;
                    if (record.receipt) |receipt| {
                        if (!std.mem.eql(u8, &receipt.generation, &supplied.generation) or detections.len == 0 or
                            (supplied.processing_us orelse return error.InvalidRecord) < receipt.time.us) return error.InvalidRecord;
                    } else if (detections.len != 0 or supplied.processing_us != null) return error.InvalidRecord;
                }
            } else if (record.native_retry != null) return error.RetryStorageRequired;
            const native_values: ?native_record.Stored = if (record.native_time_outcome) |outcome| blk: {
                if (schema < 4 or record.event_time != null) return error.InvalidRecord;
                const receipt = record.receipt orelse return error.ReceiptRequired;
                if (!std.mem.eql(u8, outcome.disposition(), record.disposition)) return error.InvalidRecord;
                var values = native_record.Stored.fromOutcome(outcome, receipt.time) catch return error.InvalidRecord;
                if (record.zone_provenance) |zone| {
                    if (schema < 11) return error.EffectStorageRequired;
                    values.zone = zone;
                    _ = values.outcome(receipt.time) catch return error.InvalidRecord;
                }
                if (values.inferred_year != null and schema < 5) return error.InferenceStorageRequired;
                break :blk values;
            } else if (record.zone_provenance != null) return error.InvalidRecord else null;
            if (record.native_detections != null and schema < 12) return error.DetectionStorageRequired;
            for (detections) |value| {
                if (schema < 6) return error.DetectionStorageRequired;
                if (schema < 8 and @backingInt(value.kind) >= 7) return error.DetectionStorageRequired;
                const outcome = record.native_time_outcome orelse return error.InvalidRecord;
                value.validate(outcome) catch return error.InvalidRecord;
                switch (value.kind) {
                    .candidate => self.ban_delta.intake.failures += @intFromBool(record.native_retry != null and !record.retry_suspended),
                    .ignored => self.ban_delta.intake.ignored += 1,
                    .malformed_body => self.ban_delta.intake.malformed += @intFromBool(detections.len == 1),
                    else => {},
                }
            }
            if (self.schema_version >= 3) {
                if (record.receipt) |receipt| {
                    const identity = store.ReceiptIdentity{
                        .jail = record.jail,
                        .source = record.source,
                        .occurrence = record.occurrence,
                        .cursor = record.cursor,
                        .raw_hash = record.raw_hash,
                        .generation = receipt.generation,
                    };
                    const first = if (progress) |fresh| blk: {
                        if (!identity.sameRecord(fresh.identity)) return error.ReceiptConflict;
                        break :blk fresh.first;
                    } else try self.pendingReceipt(identity) orelse try self.committedReceipt(identity) orelse return error.ReceiptRequired;
                    if (first.us != receipt.time.us) return error.ReceiptConflict;
                } else {
                    if (progress != null) return error.ReceiptRequired;
                    var pending = try self.statement("SELECT 1 FROM pending_receipts WHERE jail=?1 AND source=?2;");
                    defer pending.deinit();
                    try pending.text(1, record.jail);
                    try pending.text(2, record.source);
                    if (try pending.row()) return error.ReceiptRequired;
                }
            } else if (record.receipt != null) return error.ReceiptStorageRequired;
            if (schema >= 12) {
                if (try self.manifestExists(record.jail, record.source) != (record.consumer_manifest != null)) return error.ConsumerManifestRequired;
                if (record.consumer_manifest) |manifest| {
                    if (!std.mem.eql(u8, manifest.jail, record.jail) or !std.mem.eql(u8, manifest.source, record.source)) return error.ConsumerManifestMismatch;
                    const status = try self.checkManifest(manifest);
                    for (manifest.required) |requirement| try self.checkRequiredState(requirement, status == .first_use);
                    if (record.receipt) |receipt| if (!std.mem.eql(u8, &receipt.generation, &manifest.source_generation)) return error.ConsumerManifestMismatch;
                }
            }
            {
                var prior = try self.statement("SELECT raw_hash FROM records WHERE jail=?1 AND source=?2 AND occurrence=?3;");
                defer prior.deinit();
                try prior.text(1, record.jail);
                try prior.text(2, record.source);
                try prior.text(3, record.occurrence);
                if (try prior.row()) {
                    if (!std.mem.eql(u8, try prior.boundedBytes(0, 32), &record.raw_hash)) return error.OccurrenceConflict;
                    if (schema >= 11 and !std.meta.eql(try self.readTimeProvenance(record.jail, record.source, record.occurrence), record.zone_provenance)) return error.OccurrenceConflict;
                    if (schema >= 14) if (try self.recordSequence(record.jail, record.source, record.occurrence)) |ordered| {
                        const supplied = source_generation orelse return error.OccurrenceConflict;
                        if (!std.mem.eql(u8, &supplied, &ordered.generation)) return error.OccurrenceConflict;
                    };
                    return .already_committed;
                }
            }
            const expected = record.expected_revision;
            if (expected >= std.math.maxInt(i64) or (try self.revision(record.jail)) + position.unwritten != expected)
                return error.StaleCheckpoint;
            if (schema >= 12) {
                if (record.consumer_manifest) |manifest| {
                    if (record.receipt == null and detections.len != 0) return error.ReceiptRequired;
                    const batch = record.consumers orelse return error.ConsumerManifestRequired;
                    try self.checkManifestBatch(manifest, batch, true);
                } else if (record.consumers != null) return error.ConsumerManifestRequired;
            } else if (record.consumer_manifest != null) return error.ConsumerStorageRequired;
            if (record.consumers) |batch| {
                if (schema < 10) return error.ConsumerStorageRequired;
                try self.checkConsumerBatch(batch);
            }
            position.unwritten += 1;
            if (progress == null) try writeAnchor(self, record, source_generation, native_values, position);
            if (record.native_retry) |admission| {
                if (!record.retry_suspended) try self.commitDetections(record, detections, admission);
            }
            if (progress == null) try writeCheckpoint(self, record, position);
            if (record.receipt != null and progress == null) {
                var pending = try self.statement("DELETE FROM pending_receipts WHERE jail=?1 AND source=?2;");
                defer pending.deinit();
                try pending.text(1, record.jail);
                try pending.text(2, record.source);
                try pending.done();
                if (self.api.changes(self.db) != 1) return error.ReceiptRequired;
                try self.fault(.after_receipt_delete);
            }
            try self.fault(.before_commit);
            if (record.consumers) |batch| try self.commitConsumerClock(batch);
            if (record.effects_clock) |clock| {
                if (schema < 11) return error.EffectStorageRequired;
                _ = try self.commitEffectClock(clock);
            }
            self.ban_delta.intake.revision = record.expected_revision + 1;
            self.ban_delta.intake.records += 1;
            return .committed;
        }

        pub fn writeFileCheckpoint(self: *Store, tail: *const group_commit.FileCheckpoint, position: *Position) Error!void {
            _ = try validateRecord(&tail.marker);
            try writeAnchor(self, &tail.marker, tail.generation, null, position);
            try writeCheckpoint(self, &tail.marker, position);
        }

        fn writeAnchor(
            self: *Store,
            record: *const Record,
            source_generation: ?[32]u8,
            native_values: ?native_record.Stored,
            position: *Position,
        ) Error!void {
            const schema = self.schema_version;
            const count = position.unwritten;
            if (count == 0) return error.InvalidRecord;
            {
                var stmt = try self.statement(if (record.receipt != null)
                    "INSERT INTO records(jail,source,occurrence,raw_hash,cursor,event_time,timestamp_us,disposition,receipt_us,receipt_generation) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);"
                else
                    "INSERT INTO records(jail,source,occurrence,raw_hash,cursor,event_time,timestamp_us,disposition) VALUES(?1,?2,?3,?4,?5,?6,?7,?8);");
                defer stmt.deinit();
                try stmt.text(1, record.jail);
                try stmt.text(2, record.source);
                try stmt.text(3, record.occurrence);
                try stmt.blob(4, &record.raw_hash);
                try stmt.blob(5, record.cursor);
                // Why: Both time buffers must outlive the insert because SQLite borrows their bytes (sqlite3.h, SQLITE_STATIC).
                var time_bits: [8]u8 = undefined;
                if (record.event_time) |time| {
                    std.mem.writeInt(u64, &time_bits, @bitCast(time), .big);
                    try stmt.blob(6, &time_bits);
                } else try self.check(self.api.bind_null(stmt.ptr, 6));
                var timestamp_buffer: [20]u8 = undefined;
                if (record.timestamp_us) |timestamp| {
                    const encoded = std.fmt.bufPrint(&timestamp_buffer, "{d}", .{timestamp}) catch return error.InvalidRecord;
                    try stmt.text(7, encoded);
                } else try self.check(self.api.bind_null(stmt.ptr, 7));
                try stmt.text(8, record.disposition);
                if (record.receipt) |receipt| {
                    try stmt.int(9, receipt.time.us);
                    try stmt.blob(10, &receipt.generation);
                }
                try stmt.done();
            }
            if (source_generation) |value| {
                const previous = try self.advanceSourceSequence(record, value, count);
                if (position.previous == null) position.previous = previous;
            }
            try self.fault(.after_record);
            if (native_values) |values| {
                var row = try self.statement(if (schema >= 5)
                    "UPDATE records SET native_time_kind=?4,original_us=?5,effective_us=?6,inferred_year=?7 WHERE jail=?1 AND source=?2 AND occurrence=?3;"
                else
                    "UPDATE records SET native_time_kind=?4,original_us=?5,effective_us=?6 WHERE jail=?1 AND source=?2 AND occurrence=?3;");
                defer row.deinit();
                try row.text(1, record.jail);
                try row.text(2, record.source);
                try row.text(3, record.occurrence);
                try row.int(4, @backingInt(values.kind));
                if (values.original_us) |value| try row.int(5, value) else try self.check(self.api.bind_null(row.ptr, 5));
                if (values.effective_us) |value| try row.int(6, value) else try self.check(self.api.bind_null(row.ptr, 6));
                if (schema >= 5) {
                    if (values.inferred_year) |year| try row.int(7, year) else try self.check(self.api.bind_null(row.ptr, 7));
                }
                try row.done();
            }
            if (record.zone_provenance) |zone| {
                var row = try self.statement("UPDATE records SET zone_digest=?4,zone_offset_seconds=?5,zone_ambiguity=?6,zone_fold=?7 WHERE jail=?1 AND source=?2 AND occurrence=?3;");
                defer row.deinit();
                try row.text(1, record.jail);
                try row.text(2, record.source);
                try row.text(3, record.occurrence);
                try row.blob(4, &zone.zone_digest);
                try row.int(5, zone.offset_seconds);
                try row.int(6, @backingInt(zone.ambiguity));
                try row.int(7, @intFromBool(zone.fold_selected));
                try row.done();
            }
        }

        // Holds: The cursor and processor checkpoint advance together through exactly the completed prefix.
        fn writeCheckpoint(self: *Store, record: *const Record, position: *Position) Error!void {
            {
                var stmt = try self.statement("INSERT INTO checkpoints VALUES(?1,?2,?3) ON CONFLICT(jail) DO UPDATE SET payload=excluded.payload,revision=checkpoints.revision+excluded.revision;");
                defer stmt.deinit();
                try stmt.text(1, record.jail);
                try stmt.blob(2, record.checkpoint);
                try stmt.int(3, position.unwritten);
                try stmt.done();
            }
            try self.fault(.after_checkpoint);
            if (record.consumers) |batch| try self.writeConsumerBatch(batch);
            if (record.consumer_manifest) |manifest| try self.readyManifest(manifest);
            {
                var stmt = try self.statement("INSERT INTO source_cursors VALUES(?1,?2,?3,?4,?5) ON CONFLICT(jail,source) DO UPDATE SET cursor=excluded.cursor,occurrence=excluded.occurrence,path=excluded.path;");
                defer stmt.deinit();
                try stmt.text(1, record.jail);
                try stmt.text(2, record.source);
                try stmt.blob(3, record.cursor);
                try stmt.text(4, record.occurrence);
                if (record.source_path) |path| try stmt.text(5, path) else try self.check(self.api.bind_null(stmt.ptr, 5));
                try stmt.done();
            }
            position.unwritten = 0;
        }
    };
}
