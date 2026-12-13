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

pub const Frame = struct {
    cause: ?Error = null,
    open: ?RecordSavepoint = null,
    previous: ?store.Store.SourceRange = null,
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
            return .{};
        }

        pub fn openBatchRecord(self: *Store, frame: *Frame) Error!void {
            if (frame.cause != null or frame.open != null or self.ban_delta.intake.records >= max_batch_records) return error.InvalidRecord;
            frame.open = try RecordSavepoint.begin(self);
        }

        pub fn closeBatchRecord(self: *Store, frame: *Frame, record: store.Record) Error!store.CommitResult {
            if (frame.open == null) return error.InvalidRecord;
            const detections = try Store.validateRecord(&record);
            const result = try self.commitRecordStep(&record, detections);
            if (result == .already_committed) return .already_committed;
            if (frame.previous == null) frame.previous = try self.previousRange(&record);
            try frame.release(self, .record);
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

        pub fn commitBatch(self: *Store, frame: *Frame, pending: *?store.RecordDelta) Error!void {
            errdefer self.rollback();
            if (frame.cause != null or frame.open != null) return error.DatabaseFailure;
            if (frame.previous) |range| try self.releasePreviousRecords(range);
            if (frame.pending_receipt and self.ban_delta.intake.records == 0) return self.commitTransaction();
            try self.commitRecordTransaction(pending);
        }
    };
}
