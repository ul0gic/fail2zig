// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Commits up to 64 intake records in one write transaction, each record under its own savepoint.
// Holds: A dropped record rolls back to its savepoint and restores the noted counters; a batch whose savepoint failed never commits.

const store = @import("store.zig");
const budget = @import("budget.zig");
const Error = store.Error;

pub const max_batch_records = 64;

pub const RecordSavepoint = struct {
    noted_count: u8,
    noted_ambiguous: bool,
    detail_releases: @import("retry_details.zig").Releases.Mark,

    pub fn begin(db: *store.Store) Error!RecordSavepoint {
        try db.exec("SAVEPOINT batch_record;");
        return .{ .noted_count = db.noted_count, .noted_ambiguous = db.noted_ambiguous, .detail_releases = db.retry_detail_releases.mark() };
    }

    pub fn release(db: *store.Store) Error!void {
        try db.exec("RELEASE batch_record;");
    }

    pub fn rollback(saved: RecordSavepoint, db: *store.Store) Error!void {
        db.row_tallies = .{};
        db.noted_count = saved.noted_count;
        db.noted_ambiguous = saved.noted_ambiguous;
        db.retry_detail_releases.restore(saved.detail_releases);
        try db.exec("ROLLBACK TO batch_record;");
        try release(db);
    }
};

pub const Frame = struct {
    records: u16 = 0,
    effect_changed: bool = false,
    broken: bool = false,
    cause: ?Error = null,
    open: ?RecordSavepoint = null,
    previous: ?store.Store.SourceRange = null,
};

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn beginBatch(self: *Store) Error!Frame {
            try self.beginIntakeWrite(budget.record_pages);
            return .{};
        }

        pub fn openBatchRecord(self: *Store, frame: *Frame) Error!void {
            if (frame.broken or frame.open != null or frame.records >= max_batch_records) return error.InvalidRecord;
            frame.open = try RecordSavepoint.begin(self);
        }

        pub fn closeBatchRecord(self: *Store, frame: *Frame, record: store.Record) Error!store.CommitResult {
            if (frame.open == null) return error.InvalidRecord;
            const detections = try Store.validateRecord(&record);
            const step = self.commitRecordStep(&record, detections) catch |cause| return store.recordRefusal(cause, frame.records != 0);
            if (step.result == .already_committed) return .already_committed;
            try self.assertIntake();
            if (frame.previous == null) frame.previous = try self.previousRange(&record);
            try RecordSavepoint.release(self);
            frame.open = null;
            frame.records += 1;
            frame.effect_changed = frame.effect_changed or step.effect_changed;
            return .committed;
        }

        pub fn dropBatchRecord(self: *Store, frame: *Frame) void {
            const saved = frame.open orelse return;
            frame.open = null;
            saved.rollback(self) catch |failure| {
                frame.broken = true;
                frame.cause = failure;
            };
        }

        pub fn commitBatch(self: *Store, frame: *Frame) Error!void {
            errdefer self.rollback();
            if (frame.broken or frame.open != null) return error.DatabaseFailure;
            if (frame.previous) |range| try self.releasePreviousRecords(range);
            try self.commitEffectTransaction(frame.effect_changed);
        }
    };
}
