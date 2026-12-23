// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Loads and saves intake clock floors and reserves, reads and validates pending source receipts.
// Holds: A receipt is reserved only at the jail's expected checkpoint revision, under the pending limit, for an uncommitted occurrence.

const std = @import("std");
const native_time = @import("../time/time.zig");
const native_record = @import("../time/time_record.zig");
const store = @import("store.zig");
const Frame = @import("group_commit.zig").Frame;
const Error = store.Error;
const Limits = store.Limits;
const ReceiptIdentity = store.ReceiptIdentity;
const latest_schema = store.latest_schema;
const hashColumn = store.hashColumn;

// Holds: Only advances that survive the record savepoint contribute to the transaction's final floors.
pub const ClockFloors = struct {
    receipt: ?i64 = null,
    retry: ?i64 = null,
    consumer: ?i64 = null,
    effect: ?i64 = null,
    maintenance: ?i64 = null,

    pub fn maximum(self: ClockFloors) ?native_time.Timestamp {
        var highest = self.receipt;
        inline for (.{ self.retry, self.consumer, self.effect, self.maintenance }) |value| {
            if (value) |us| highest = if (highest) |prior| @max(prior, us) else us;
        }
        return if (highest) |us| .{ .us = us } else null;
    }

    fn noteReceipt(self: *ClockFloors, first: native_time.Timestamp) void {
        self.receipt = if (self.receipt) |prior| @max(prior, first.us) else first.us;
    }

    // Why: Maintenance owns its own transaction and both revision counters can change without a time advance.
    pub fn flush(self: *const ClockFloors, db: *store.Store, original: *const ClockFloors) Error!void {
        if (self.receipt) |us| if (us != original.receipt) try writeReceipt(db, us);
        if (self.retry) |us| if (us != original.retry) {
            var row = try db.statement("UPDATE retry_clock SET floor_us=?1 WHERE id=1;");
            defer row.deinit();
            try row.int(1, us);
            try row.done();
            if (db.api.changes(db.db) != 1) return error.InvalidRetryState;
        };
        if (self.consumer) |us| if (us != original.consumer) try db.writeConsumerClock(us);
        if (self.effect) |us| if (us != original.effect) try db.writeEffectClock(us);
    }

    fn writeReceipt(db: *store.Store, us: i64) Error!void {
        var row = try db.statement("UPDATE receipt_clock SET floor_us=?1 WHERE id=1;");
        defer row.deinit();
        try row.int(1, us);
        try row.done();
        if (db.api.changes(db.db) != 1) return error.DatabaseFailure;
    }
};

pub fn Methods(comptime Store: type) type {
    return struct {
        fn readRetryClock(self: *Store) Error!?i64 {
            var row = try self.statement("SELECT id,floor_us FROM retry_clock ORDER BY id;");
            defer row.deinit();
            if (!try row.row() or try row.signed(0) != 1) return error.InvalidRetryState;
            const floor = try row.optionalSigned(1);
            if (try row.row()) return error.InvalidRetryState;
            return floor;
        }
        pub fn admissionClock(self: *Store) Error!?native_time.Timestamp {
            try self.beginRead();
            errdefer self.rollback();
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 7 or schema > latest_schema) return error.UnsupportedSchema;
            const value = try self.readAdmissionClock(schema);
            try self.commitTransaction();
            return value;
        }
        pub fn readAdmissionClock(self: *Store, schema: i64) Error!?native_time.Timestamp {
            return (try self.readClockFloors(schema)).maximum();
        }
        pub fn readClockFloors(self: *Store, schema: i64) Error!ClockFloors {
            var floors: ClockFloors = .{};
            if (schema >= 7) if (try self.readReceiptClock()) |first| {
                floors.receipt = first.us;
            };
            if (schema >= 9) floors.retry = try readRetryClock(self);
            if (schema >= 10) {
                var row = try self.statement("SELECT id,floor_us FROM consumer_clock ORDER BY id;");
                defer row.deinit();
                if (!try row.row() or try row.signed(0) != 1) return error.InvalidConsumer;
                floors.consumer = try row.optionalSigned(1);
                if (try row.row()) return error.InvalidConsumer;
            }
            if (schema >= 11) {
                var row = try self.statement("SELECT singleton,floor_us,revision FROM effect_clock ORDER BY singleton;");
                defer row.deinit();
                if (!try row.row() or try row.signed(0) != 1 or try row.signed(2) < 0) return error.InvalidEffect;
                floors.effect = try row.optionalSigned(1);
                if (try row.row()) return error.InvalidEffect;
            }
            if (schema >= 15) {
                var row = try self.statement("SELECT revision,floor_us FROM maintenance_clock WHERE id=1;");
                defer row.deinit();
                if (!try row.row() or try row.signed(0) < 0) return error.InvalidMaintenanceState;
                floors.maintenance = try row.optionalSigned(1);
            }
            return floors;
        }
        pub fn readReceiptClock(self: *Store) Error!?native_time.Timestamp {
            var row = try self.statement("SELECT id,floor_us FROM receipt_clock ORDER BY id;");
            defer row.deinit();
            if (!try row.row() or try row.signed(0) != 1) return error.DatabaseFailure;
            const floor = try row.optionalSigned(1);
            if (try row.row()) return error.DatabaseFailure;
            return if (floor) |value| .{ .us = value } else null;
        }

        pub fn readTimeProvenance(self: *Store, jail: []const u8, source: []const u8, occurrence: ?[]const u8) Error!?native_record.Provenance {
            var row = try self.statement("SELECT zone_digest,zone_offset_seconds,zone_ambiguity,zone_fold,native_time_kind,original_us FROM records WHERE jail=?1 AND source=?2 AND occurrence=COALESCE(?3,(SELECT occurrence FROM source_cursors WHERE jail=?1 AND source=?2));");
            defer row.deinit();
            try row.text(1, jail);
            try row.text(2, source);
            if (occurrence) |value| try row.text(3, value);
            if (!try row.row()) return null;
            if (self.api.column_type(row.ptr, 0) == 5) {
                if (try row.optionalSigned(1) != null or try row.optionalSigned(2) != null or try row.optionalSigned(3) != null) return error.InvalidRecord;
                return null;
            }
            if (try row.optionalSigned(4) == null or try row.optionalSigned(5) == null) return error.InvalidRecord;
            const ambiguity = std.enums.fromInt(@FieldType(native_record.Provenance, "ambiguity"), try row.signed(2)) orelse return error.InvalidRecord;
            const fold = try row.signed(3);
            if (fold < 0 or fold > 1) return error.InvalidRecord;
            const result = native_record.Provenance{
                .zone_digest = try Store.effectBlob(&row, 0, 32),
                .offset_seconds = std.math.cast(i32, try row.signed(1)) orelse return error.InvalidRecord,
                .ambiguity = ambiguity,
                .fold_selected = fold == 1,
            };
            result.validate() catch return error.InvalidRecord;
            return result;
        }

        pub fn pendingReceipt(self: *Store, identity: ReceiptIdentity) Error!?native_time.Timestamp {
            try Store.validateReceiptIdentity(identity);
            if (self.schema_version < 3) return error.ReceiptStorageRequired;
            var row = try self.statement("SELECT generation,occurrence,raw_hash,cursor,receipt_us FROM pending_receipts WHERE jail=?1 AND source=?2;");
            defer row.deinit();
            try row.text(1, identity.jail);
            try row.text(2, identity.source);
            if (!try row.row()) return null;
            const generation = try hashColumn(&row, 0) orelse return error.ReceiptConflict;
            const raw_hash = try hashColumn(&row, 2) orelse return error.ReceiptConflict;
            const saved = ReceiptIdentity{
                .jail = identity.jail,
                .source = identity.source,
                .occurrence = try row.boundedBytes(1, 16384),
                .cursor = try row.boundedBytes(3, Limits.cursor_bytes),
                .raw_hash = raw_hash,
                .generation = generation,
            };
            if (!identity.sameRecord(saved)) return error.ReceiptConflict;
            return .{ .us = try row.signed(4) };
        }

        pub fn pendingReceiptCount(self: *Store) Error!usize {
            if (self.schema_version < 3) return error.ReceiptStorageRequired;
            return std.math.cast(usize, try self.integer("SELECT count(*) FROM pending_receipts;")) orelse error.DatabaseFailure;
        }

        pub fn committedReceipt(self: *Store, identity: ReceiptIdentity) Error!?native_time.Timestamp {
            try Store.validateReceiptIdentity(identity);
            if (self.schema_version < 3) return error.ReceiptStorageRequired;
            var row = try self.statement("SELECT raw_hash,cursor,receipt_generation,receipt_us FROM records WHERE jail=?1 AND source=?2 AND occurrence=?3;");
            defer row.deinit();
            try row.text(1, identity.jail);
            try row.text(2, identity.source);
            try row.text(3, identity.occurrence);
            if (!try row.row()) return null;
            const raw_hash = try hashColumn(&row, 0) orelse return error.ReceiptConflict;
            const generation = try hashColumn(&row, 2) orelse return error.ReceiptConflict;
            const saved = ReceiptIdentity{
                .jail = identity.jail,
                .source = identity.source,
                .occurrence = identity.occurrence,
                .cursor = try row.boundedBytes(1, Limits.cursor_bytes),
                .raw_hash = raw_hash,
                .generation = generation,
            };
            if (!identity.sameRecord(saved)) return error.ReceiptConflict;
            return .{ .us = try row.signed(3) };
        }

        pub fn validateReceiptGeneration(self: *Store, jail: []const u8, generation: [32]u8) Error!void {
            if (self.receipt_limit == null) return error.ReceiptStorageRequired;
            var row = try self.statement("SELECT 1 FROM pending_receipts WHERE jail=?1 AND (typeof(generation)!='blob' OR generation!=?2) LIMIT 1;");
            defer row.deinit();
            try row.text(1, jail);
            try row.blob(2, &generation);
            if (try row.row()) return error.ReceiptConflict;
        }

        pub const ReceiptStep = struct { time: native_time.Timestamp, reserved: bool };
        pub fn beginReceipt(self: *Store, identity: ReceiptIdentity, proposed: native_time.Timestamp, expected_revision: u64) Error!native_time.Timestamp {
            try self.beginWrite();
            errdefer self.rollback();
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 3 or schema > latest_schema) return error.UnsupportedSchema;
            self.schema_version = schema;
            var original: ClockFloors = .{};
            if (schema >= 7) if (try self.readReceiptClock()) |first| {
                original.receipt = first.us;
            };
            var clocks = original;
            const step = try self.reserveReceiptStep(identity, proposed, expected_revision, &clocks);
            if (step.reserved) {
                try clocks.flush(self, &original);
                try writePendingReceipt(self, identity, step.time);
                try self.fault(.before_receipt_commit);
            }
            try self.commitTransaction();
            if (step.reserved) try self.fault(.after_receipt_commit);
            return step.time;
        }
        // Holds: The writer keeps its lock through completion or storing the first receipt for a wait.
        pub fn reserveReceiptStep(
            self: *Store,
            identity: ReceiptIdentity,
            proposed: native_time.Timestamp,
            expected_revision: u64,
            clocks: *ClockFloors,
        ) Error!ReceiptStep {
            try Store.validateReceiptIdentity(identity);
            const maximum = self.receipt_limit orelse return error.ReceiptStorageRequired;
            if (self.schema_version < 3) return error.UnsupportedSchema;
            if (expected_revision >= std.math.maxInt(i64) or try self.revision(identity.jail) != expected_revision) return error.StaleCheckpoint;
            try self.validateReceiptGeneration(identity.jail, identity.generation);
            if (try self.hasRecord(identity.jail, identity.source, identity.occurrence, identity.raw_hash)) return error.ReceiptAlreadyCommitted;
            if (try self.pendingReceipt(identity)) |saved| return .{ .time = saved, .reserved = false };
            if (try self.pendingReceiptCount() >= maximum) return error.ReceiptLimit;
            if (self.schema_version >= 7) clocks.noteReceipt(proposed);
            return .{ .time = proposed, .reserved = true };
        }

        pub fn restoreReceipt(self: *Store, frame: *Frame, identity: ReceiptIdentity, first: native_time.Timestamp) Error!void {
            // Why: Rewinding restores the exact state in which this writer admitted the receipt, including the limit and revision.
            try frame.rewind(self);
            try writePendingReceipt(self, identity, first);
            try frame.release(self, .receipt);
            if (self.schema_version >= 7) frame.clocks.noteReceipt(first);
        }

        pub fn writePendingReceipt(self: *Store, identity: ReceiptIdentity, first: native_time.Timestamp) Error!void {
            var row = try self.statement("INSERT INTO pending_receipts VALUES(?1,?2,?3,?4,?5,?6,?7);");
            defer row.deinit();
            try row.text(1, identity.jail);
            try row.text(2, identity.source);
            try row.blob(3, &identity.generation);
            try row.text(4, identity.occurrence);
            try row.blob(5, &identity.raw_hash);
            try row.blob(6, identity.cursor);
            try row.int(7, first.us);
            try row.done();
        }
    };
}
