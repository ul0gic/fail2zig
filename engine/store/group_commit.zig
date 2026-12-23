// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Commits up to 64 intake records in one write transaction, each record under its own savepoint.
// Holds: A dropped record rolls back to its savepoint and restores the noted and ban counts; a batch whose savepoint failed never commits.

const store = @import("store.zig");
const budget = @import("budget.zig");
const Error = store.Error;

pub const max_batch_records = 64;

comptime {
    if (max_batch_records * store.max_native_detections > @import("std").math.maxInt(u16))
        @compileError("a full record batch must fit in the intake counters");
}

pub const RecordSavepoint = struct {
    noted_count: u8,
    noted_ambiguous: bool,
    ban_delta: store.ban_records.Counts,

    pub fn begin(db: *store.Store) Error!RecordSavepoint {
        try db.exec("SAVEPOINT batch_record;");
        return .{ .noted_count = db.noted_count, .noted_ambiguous = db.noted_ambiguous, .ban_delta = db.ban_delta };
    }

    pub fn release(db: *store.Store) Error!void {
        try db.exec("RELEASE batch_record;");
    }

    fn rewind(saved: RecordSavepoint, db: *store.Store) Error!void {
        db.noted_count = saved.noted_count;
        db.noted_ambiguous = saved.noted_ambiguous;
        db.ban_delta = saved.ban_delta;
        try db.exec("ROLLBACK TO batch_record;");
    }

    pub fn rollback(saved: RecordSavepoint, db: *store.Store) Error!void {
        try saved.rewind(db);
        try release(db);
    }
};

pub const Position = struct {
    unwritten: u16 = 0,
    previous: ?store.Store.SourceRange = null,
};

pub const Reservation = struct {
    identity: store.ReceiptIdentity,
    first: @import("../time/time.zig").Timestamp,
};

pub const FileCheckpoint = struct {
    marker: store.Record,
    generation: [32]u8,
};

pub const Frame = struct {
    original: store.ClockFloors,
    clocks: store.ClockFloors,
    cause: ?Error = null,
    open: ?RecordSavepoint = null,
    position: Position = .{},
    pending_receipt: bool = false,

    // Holds: The savepoint stays open after undoing the record so a late refusal can keep just its receipt.
    pub fn rewind(self: *Frame, db: *store.Store) Error!void {
        const saved = self.open orelse return error.InvalidRecord;
        saved.rewind(db) catch |failure| {
            self.cause = failure;
            return failure;
        };
    }

    pub fn release(self: *Frame, db: *store.Store, kept: enum { record, receipt }) Error!void {
        try db.assertIntake();
        RecordSavepoint.release(db) catch |failure| {
            self.cause = failure;
            return failure;
        };
        self.open = null;
        self.pending_receipt = kept == .receipt;
    }
};

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn beginBatch(self: *Store) Error!Frame {
            try self.beginIntakeWrite(budget.record_pages);
            errdefer self.rollback();
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 2 or schema > store.latest_schema) return error.UnsupportedSchema;
            self.schema_version = schema;
            const floors = try self.readClockFloors(schema);
            return .{ .original = floors, .clocks = floors };
        }

        pub fn openBatchRecord(self: *Store, frame: *Frame) Error!void {
            if (frame.cause != null or frame.open != null or self.ban_delta.intake.records >= max_batch_records) return error.InvalidRecord;
            frame.open = try RecordSavepoint.begin(self);
        }

        pub fn closeBatchRecord(
            self: *Store,
            frame: *Frame,
            clocks: *store.ClockFloors,
            record: store.Record,
            fresh: ?Reservation,
            progress_only: bool,
        ) Error!store.CommitResult {
            if (frame.open == null) return error.InvalidRecord;
            const detections = try Store.validateRecord(&record);
            if (progress_only and fresh == null) return error.ReceiptRequired;
            if (!progress_only) if (fresh) |reservation| try self.writePendingReceipt(reservation.identity, reservation.first);
            var position = frame.position;
            const result = try self.commitRecordStep(&record, detections, &position, clocks, if (progress_only) fresh else null);
            if (result == .already_committed) return .already_committed;
            try frame.release(self, .record);
            frame.position = position;
            frame.clocks = clocks.*;
            return .committed;
        }

        pub fn dropBatchRecord(self: *Store, frame: *Frame) void {
            const saved = frame.open orelse return;
            if (frame.cause != null) return;
            frame.open = null;
            saved.rollback(self) catch |failure| {
                frame.cause = failure;
            };
        }

        pub fn commitBatch(self: *Store, frame: *Frame, tail: ?FileCheckpoint, pending: *?store.RecordDelta) Error!void {
            errdefer self.rollback();
            if (frame.cause != null or frame.open != null) return error.DatabaseFailure;
            if (tail) |*progress| try self.writeFileCheckpoint(progress, &frame.position);
            if (frame.position.unwritten != 0) return error.InvalidRecord;
            if (frame.position.previous) |range| try self.releasePreviousRecords(range);
            try frame.clocks.flush(self, &frame.original);
            if (frame.pending_receipt and self.ban_delta.intake.records == 0) return self.commitTransaction();
            try self.commitRecordTransaction(pending);
        }
    };
}
