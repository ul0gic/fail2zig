// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads the record a schema 23 to 24 migration left behind, and holds the migration options schema preparation takes.
// Holds: A recorded migration reads as complete only when its phase is complete and its completion time is set, and never otherwise.

const std = @import("std");
const store_mod = @import("store.zig");
const Error = store_mod.Error;
pub const runtime_schema: i64 = 25;

pub const Phase = enum(u8) {
    live_counter = 1,
    detail_columns,
    detail_sequence_index,
    detail_age_index,
    detail_subject_index,
    detail_evidence_index,
    targets_reclaim,
    targets_copy,
    targets_swap,
    observations_copy,
    observations_swap,
    intents_reclaim,
    revisions_reclaim,
    spent_index,
    pending_intent_index,
    events_copy,
    events_swap,
    markers,
    details,
    candidates,
    validate,
    verify,
    complete = 99,
};

pub const Options = struct {
    state_path: []const u8,
    now_us: i64,
    history_max_matches: u16,
};

pub const Progress = struct { phase: Phase, cursor: i64 };

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn loadRepairProgress(self: *Store) Error!Progress {
            var row = try self.statement("SELECT phase,cursor,completed_us IS NOT NULL FROM load_repair_migration WHERE id=1;");
            defer row.deinit();
            if (!try row.row()) return error.LoadRepairInvalidState;
            const phase = std.enums.fromInt(Phase, try row.signed(0)) orelse return error.LoadRepairInvalidState;
            const cursor = try row.signed(1);
            if (cursor < 0 or (try row.signed(2) == 1) != (phase == .complete)) return error.LoadRepairInvalidState;
            return .{ .phase = phase, .cursor = cursor };
        }
    };
}
