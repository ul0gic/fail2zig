// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs one bounded record-shedding step under capacity pressure and owns the maintenance clock revision and its cleanup floor.
// Holds: A cleanup clock reading below the prepared time or the admission floor is refused, and the revision stays below maxInt(i64).

const std = @import("std");
const effects = @import("../effect/effect.zig");
const health = @import("../platform/storage_health.zig");
const store = @import("store.zig");
const Error = store.Error;

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn adminRevision(self: *Store) Error!u64 {
            if (self.schema_version < 22) return error.AdminStorageRequired;
            const value = try self.integer("SELECT mutation_revision FROM admin_revision WHERE id=1;");
            if (value < 0) return error.DatabaseFailure;
            return @intCast(value);
        }

        pub fn maintenanceRevision(self: *Store) Error!u64 {
            if (self.schema_version < 15) return error.MaintenanceStorageRequired;
            var row = try self.statement("SELECT revision FROM maintenance_clock WHERE id=1;");
            defer row.deinit();
            if (!try row.row()) return error.InvalidMaintenanceState;
            const value = try row.signed(0);
            if (value < 0 or value == std.math.maxInt(i64)) return error.InvalidMaintenanceState;
            return @intCast(value);
        }
        pub fn maintenanceConsumerRevision(self: *Store) Error!u64 {
            return self.consumerRevision();
        }
        pub fn maintenanceEffectRevision(self: *Store) Error!u64 {
            const value = try self.integer("SELECT revision FROM effect_clock WHERE singleton=1;");
            if (value < 0) return error.InvalidEffect;
            return @intCast(value);
        }
        pub fn cleanupClock(self: *Store, clock: effects.Clock) Error!i64 {
            const now = clock.read(clock.context);
            if (now < clock.prepared_us) return error.ReceiptClockReversed;
            if (try self.readAdmissionClock(self.schema_version)) |floor| if (now < floor.us) return error.ReceiptClockReversed;
            return now;
        }
        pub fn finishCleanupClock(self: *Store, clock: effects.Clock, initial: i64) Error!void {
            const now = try self.cleanupClock(clock);
            if (now < initial) return error.ReceiptClockReversed;
            _ = try self.maintenanceRevision();
            // Why: The bound keeps revision+1 below maxInt(i64), which maintenanceRevision rejects as invalid.
            var row = try self.statement("UPDATE maintenance_clock SET floor_us=?1,revision=revision+1 WHERE id=1 AND revision<9223372036854775806;");
            defer row.deinit();
            try row.int(1, now);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.StorageLimit;
        }
        pub const MaintenanceRequest = struct { shed: ?*ShedCounts = null };
        pub const ShedCounts = struct {
            records: u64 = 0,
            // Does:  The end of the newest ban record shed for room so far; null while none has been.
            records_through_us: ?i64 = null,
        };
        pub fn maintenanceStep(self: *Store, request: MaintenanceRequest) Error!health.MaintenanceOutcome {
            const outcome = try maintenanceStepInner(self, request);
            self.maintenance_operation = null;
            return outcome;
        }
        fn maintenanceStepInner(self: *Store, request: MaintenanceRequest) Error!health.MaintenanceOutcome {
            const counts = request.shed orelse return .idle;
            if (!self.intake_closed) return .idle;
            return self.shedStep(counts);
        }
        // Does:  Sheds the oldest page of ban records, counting what it removed; idle when nothing is held for room.
        pub fn shedStep(self: *Store, counts: *ShedCounts) Error!health.MaintenanceOutcome {
            // Why: Ban records are shed only while a record frame would still be refused.
            self.maintenance_operation = .history_prefix;
            const shed = try self.shedRecords() orelse return .idle;
            counts.records +|= shed.removed;
            counts.records_through_us = shed.through_us;
            return .{ .progress = .history_prefix };
        }
    };
}
