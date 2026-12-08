// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Records migration runs and steps, stages imported owners and history, places or excludes staged owners, and retires them.
// Holds: A staged owner becomes a placement only through the run's own placer, and rollback retires only that placer's placements.

const std = @import("std");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const rule_scope = @import("../firewall/scope.zig");
const Error = @import("store.zig").Error;
const budget = @import("budget.zig");
const ban_records = @import("ban_records.zig");

pub fn Methods(comptime Store: type) type {
    return struct {
        const effectBlob = Store.effectBlob;
        pub const MigrationState = enum(u8) { planned = 1, validated, recovery_point, quiesced, staged, activating, complete, rolled_back, failed };
        pub const MigrationStep = enum(u8) { validate_plan = 1, check_drift, capture_recovery_point, quiesce_source, stage_destination, activate_owners, verify_protection, complete, rollback };
        pub const MigrationOutcome = enum(u8) { pending = 0, success, incompatible, validation_failed, operational_failure, uncertain, rollback_failed, partial };
        pub const MigrationRun = struct {
            run_id: [32]u8,
            host_id: [32]u8,
            source_db_fp: [32]u8,
            source_cfg_fp: [32]u8,
            plan_fp: [32]u8,
            recovery_point: []const u8,
            generation: [32]u8,
            state: MigrationState,
            created_us: i64,
            updated_us: i64,
        };
        pub const MigrationStepRow = struct { seq: u64, step: MigrationStep, outcome: MigrationOutcome, started_us: i64, finished_us: ?i64 };

        pub fn createMigrationRun(self: *Store, run: MigrationRun) Error!void {
            if (run.recovery_point.len > 4096 or run.created_us < 0 or run.updated_us < run.created_us) return error.InvalidMigrationRow;
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            {
                var exists = try self.statement("SELECT 1 FROM migration_runs WHERE run_id=?1;");
                defer exists.deinit();
                try exists.blob(1, &run.run_id);
                if (try exists.row()) return error.MigrationRunExists;
            }
            var insert = try self.statement("INSERT INTO migration_runs VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);");
            defer insert.deinit();
            try insert.blob(1, &run.run_id);
            try insert.blob(2, &run.host_id);
            try insert.blob(3, &run.source_db_fp);
            try insert.blob(4, &run.source_cfg_fp);
            try insert.blob(5, &run.plan_fp);
            try insert.text(6, run.recovery_point);
            try insert.blob(7, &run.generation);
            try insert.int(8, @backingInt(run.state));
            try insert.int(9, run.created_us);
            try insert.int(10, run.updated_us);
            try insert.done();
            try self.commitTransaction();
        }

        pub fn migrationRun(self: *Store, allocator: std.mem.Allocator, run_id: [32]u8) Error!?MigrationRun {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            try self.beginRead();
            errdefer self.rollback();
            var row = try self.statement("SELECT host_id,source_db_fp,source_cfg_fp,plan_fp,recovery_point,generation,state,created_us,updated_us FROM migration_runs WHERE run_id=?1;");
            defer row.deinit();
            try row.blob(1, &run_id);
            if (!try row.row()) {
                try self.commitTransaction();
                return null;
            }
            const recovery = try allocator.dupe(u8, try row.boundedBytes(4, 4096));
            errdefer allocator.free(recovery);
            const state = std.enums.fromInt(MigrationState, try row.signed(6)) orelse return error.InvalidMigrationRow;
            const run = MigrationRun{
                .run_id = run_id,
                .host_id = try effectBlob(&row, 0, 32),
                .source_db_fp = try effectBlob(&row, 1, 32),
                .source_cfg_fp = try effectBlob(&row, 2, 32),
                .plan_fp = try effectBlob(&row, 3, 32),
                .recovery_point = recovery,
                .generation = try effectBlob(&row, 5, 32),
                .state = state,
                .created_us = try row.signed(7),
                .updated_us = try row.signed(8),
            };
            try self.commitTransaction();
            return run;
        }

        pub fn beginMigrationStep(self: *Store, run_id: [32]u8, step: MigrationStep, intent: []const u8, now_us: i64) Error!u64 {
            if (intent.len > 4096 or now_us < 0) return error.InvalidMigrationRow;
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            {
                var exists = try self.statement("SELECT 1 FROM migration_runs WHERE run_id=?1;");
                defer exists.deinit();
                try exists.blob(1, &run_id);
                if (!try exists.row()) return error.MigrationRunMissing;
            }
            var pending_step = try self.statement("SELECT seq FROM migration_steps WHERE run_id=?1 AND outcome=0;");
            defer pending_step.deinit();
            try pending_step.blob(1, &run_id);
            if (try pending_step.row()) return error.MigrationStepOpen;
            var last = try self.statement("SELECT coalesce(max(seq),0) FROM migration_steps WHERE run_id=?1;");
            defer last.deinit();
            try last.blob(1, &run_id);
            if (!try last.row()) return error.DatabaseFailure;
            const next_seq = std.math.add(i64, try last.signed(0), 1) catch return error.InvalidMigrationRow;
            const seq = std.math.cast(u64, next_seq) orelse return error.InvalidMigrationRow;
            {
                var insert = try self.statement("INSERT INTO migration_steps VALUES(?1,?2,?3,?4,0,zeroblob(0),?5,NULL);");
                defer insert.deinit();
                try insert.blob(1, &run_id);
                try insert.int(2, @intCast(seq));
                try insert.int(3, @backingInt(step));
                try insert.blob(4, intent);
                try insert.int(5, now_us);
                try insert.done();
            }
            try touchMigrationRunTx(self, run_id, null, now_us);
            try self.fault(.after_migration_step_intent);
            try self.commitTransaction();
            return seq;
        }

        pub fn finishMigrationStep(self: *Store, run_id: [32]u8, seq: u64, outcome: MigrationOutcome, detail: []const u8, state: ?MigrationState, now_us: i64) Error!void {
            if (outcome == .pending or detail.len > 4096 or now_us < 0 or seq == 0 or seq > std.math.maxInt(i64)) return error.InvalidMigrationRow;
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            // Why: Activation writes its exclusion list while the step is open, and closing the step must not erase that record.
            var update = try self.statement("UPDATE migration_steps SET outcome=?3,detail=CASE WHEN length(detail)=0 THEN ?4 ELSE detail END,finished_us=?5 WHERE run_id=?1 AND seq=?2 AND outcome=0 AND started_us<=?5;");
            defer update.deinit();
            try update.blob(1, &run_id);
            try update.int(2, @intCast(seq));
            try update.int(3, @backingInt(outcome));
            try update.blob(4, detail);
            try update.int(5, now_us);
            try update.done();
            if (self.api.changes(self.db) != 1) return error.MigrationStepMissing;
            try touchMigrationRunTx(self, run_id, state, now_us);
            try self.fault(.after_migration_step_outcome);
            try self.commitTransaction();
        }

        fn touchMigrationRunTx(self: *Store, run_id: [32]u8, state: ?MigrationState, now_us: i64) Error!void {
            var update = try self.statement(if (state != null) "UPDATE migration_runs SET state=?2,updated_us=max(updated_us,?3) WHERE run_id=?1;" else "UPDATE migration_runs SET updated_us=max(updated_us,?3) WHERE run_id=?1;");
            defer update.deinit();
            try update.blob(1, &run_id);
            if (state) |value| try update.int(2, @backingInt(value));
            try update.int(3, now_us);
            try update.done();
            if (self.api.changes(self.db) != 1) return error.MigrationRunMissing;
        }

        pub fn migrationSteps(self: *Store, run_id: [32]u8, output: []MigrationStepRow) Error!usize {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            try self.beginRead();
            errdefer self.rollback();
            var row = try self.statement("SELECT seq,step,outcome,started_us,finished_us FROM migration_steps WHERE run_id=?1 ORDER BY seq LIMIT ?2;");
            defer row.deinit();
            try row.blob(1, &run_id);
            try row.int(2, @intCast(output.len));
            var count: usize = 0;
            while (try row.row()) {
                output[count] = .{
                    .seq = std.math.cast(u64, try row.signed(0)) orelse return error.InvalidMigrationRow,
                    .step = std.enums.fromInt(MigrationStep, try row.signed(1)) orelse return error.InvalidMigrationRow,
                    .outcome = std.enums.fromInt(MigrationOutcome, try row.signed(2)) orelse return error.InvalidMigrationRow,
                    .started_us = try row.signed(3),
                    .finished_us = try row.optionalSigned(4),
                };
                count += 1;
            }
            try self.commitTransaction();
            return count;
        }

        pub const StagedOwnerRow = struct { jail: []const u8, scope: [canonical_scope_bytes]u8, lease_kind: u8, deadline_us: ?i64, source_event_us: i64, source_row: u64 };
        pub const StagedHistoryRow = struct { jail: []const u8, scope: [canonical_scope_bytes]u8, event_kind: u8, event_us: i64, bancount: i64, source_row: u64 };
        pub const canonical_scope_bytes = rule_scope.encoded_bytes;

        pub fn stageMigrationRows(self: *Store, run_id: [32]u8, owners: []const StagedOwnerRow, history: []const StagedHistoryRow) Error!void {
            if (owners.len > 200_000 or history.len > 200_000) return error.InvalidMigrationRow;
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            for ([_][:0]const u8{ "DELETE FROM migration_staged_owners WHERE run_id=?1;", "DELETE FROM migration_staged_history WHERE run_id=?1;" }) |sql| {
                var delete = try self.statement(sql);
                defer delete.deinit();
                try delete.blob(1, &run_id);
                try delete.done();
            }
            for (owners, 1..) |owner, seq| {
                if (owner.jail.len == 0 or owner.jail.len > 64 or owner.lease_kind < 1 or owner.lease_kind > 2 or (owner.lease_kind == 1) != (owner.deadline_us != null)) return error.InvalidMigrationRow;
                var insert = try self.statement("INSERT INTO migration_staged_owners VALUES(?1,?2,?3,?4,?5,?6,?7,?8);");
                defer insert.deinit();
                try insert.blob(1, &run_id);
                try insert.int(2, @intCast(seq));
                try insert.text(3, owner.jail);
                try insert.blob(4, &owner.scope);
                try insert.int(5, owner.lease_kind);
                if (owner.deadline_us) |deadline| try insert.int(6, deadline);
                try insert.int(7, owner.source_event_us);
                try insert.int(8, @intCast(owner.source_row));
                try insert.done();
            }
            for (history, 1..) |event, seq| {
                if (event.jail.len == 0 or event.jail.len > 64 or event.event_kind < 1 or event.event_kind > 3 or event.bancount < 0) return error.InvalidMigrationRow;
                var insert = try self.statement("INSERT INTO migration_staged_history VALUES(?1,?2,?3,?4,?5,?6,?7,?8);");
                defer insert.deinit();
                try insert.blob(1, &run_id);
                try insert.int(2, @intCast(seq));
                try insert.text(3, event.jail);
                try insert.blob(4, &event.scope);
                try insert.int(5, event.event_kind);
                try insert.int(6, event.event_us);
                try insert.int(7, event.bancount);
                try insert.int(8, @intCast(event.source_row));
                try insert.done();
            }
            try self.commitTransaction();
        }

        pub const StagedCounts = struct { owners: u64, history: u64 };
        pub fn stagedMigrationCounts(self: *Store, run_id: [32]u8) Error!StagedCounts {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            try self.beginRead();
            errdefer self.rollback();
            var owners = try self.statement("SELECT count(*) FROM migration_staged_owners WHERE run_id=?1;");
            defer owners.deinit();
            try owners.blob(1, &run_id);
            if (!try owners.row()) return error.DatabaseFailure;
            const owner_count: u64 = @intCast(try owners.signed(0));
            var history = try self.statement("SELECT count(*) FROM migration_staged_history WHERE run_id=?1;");
            defer history.deinit();
            try history.blob(1, &run_id);
            if (!try history.row()) return error.DatabaseFailure;
            const history_count: u64 = @intCast(try history.signed(0));
            try self.commitTransaction();
            return .{ .owners = owner_count, .history = history_count };
        }

        // Does:  Asks the destination whether its policy for a jail excludes a scope, and why; null means the owner may become live.
        pub const MigrationExclusion = struct {
            context: *anyopaque,
            reason: *const fn (context: *anyopaque, jail: []const u8, scope: ban_scope.Scope) ?[]const u8,
        };
        // Does:  Whether this start holds standing sets, and the standing ceiling an activation's permanent bans are counted against.
        pub const StandingRoom = struct { available: bool, ceiling: u64 };
        // Does:  Why an activation wrote nothing: its eligible permanent bans need standing that is unavailable, or pass the ceiling.
        pub const StandingRefusal = union(enum) {
            unavailable: u64,
            ceiling: struct { held: i64, ceiling: u64, needed: u64 },
        };
        // Does:  What an activation did: placements made, of them standing ones, owners excluded, or the refusal that wrote nothing.
        pub const Activation = struct { activated: u64, excluded: u64, standing: u64 = 0, refusal: ?StandingRefusal = null };
        // Does:  Makes each eligible staged owner a placement of origin import placed by the run: standing when permanent, else active.
        // Holds: One transaction; exclusions apply first, then standing and the active cap are counted, and a refusal rolls it all back.
        pub fn activateStagedOwners(self: *Store, run_id: [32]u8, jails: []const []const u8, exclusion: MigrationExclusion, room: StandingRoom, now: i64) Error!Activation {
            try self.beginClassWrite(.intake);
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            {
                var state = try self.statement("SELECT state FROM migration_runs WHERE run_id=?1;");
                defer state.deinit();
                try state.blob(1, &run_id);
                if (!try state.row()) return error.MigrationRunMissing;
                const current = try state.signed(0);
                if (current != @backingInt(MigrationState.staged) and current != @backingInt(MigrationState.activating)) return error.InvalidMigrationState;
            }
            {
                var mark = try self.statement("UPDATE migration_runs SET state=?2,updated_us=max(updated_us,?3) WHERE run_id=?1;");
                defer mark.deinit();
                try mark.blob(1, &run_id);
                try mark.int(2, @backingInt(MigrationState.activating));
                try mark.int(3, @max(0, now));
                try mark.done();
            }
            const Staged = struct { seq: u64, jail: [64]u8, jail_len: u8, scope: [canonical_scope_bytes]u8, lease_kind: u8, deadline_us: ?i64, decided_us: i64 };
            var held = std.ArrayListUnmanaged(Staged).empty;
            defer held.deinit(self.allocator);
            {
                var rows = try self.statement("SELECT seq,jail,scope,lease_kind,deadline_us,source_event_us FROM migration_staged_owners WHERE run_id=?1 ORDER BY seq;");
                defer rows.deinit();
                try rows.blob(1, &run_id);
                while (try rows.row()) {
                    if (held.items.len == limits.active_cap) return error.EffectCapacity;
                    var item = Staged{
                        .seq = std.math.cast(u64, try rows.signed(0)) orelse return error.InvalidMigrationRow,
                        .jail = undefined,
                        .jail_len = 0,
                        .scope = try effectBlob(&rows, 2, canonical_scope_bytes),
                        .lease_kind = std.math.cast(u8, try rows.signed(3)) orelse return error.InvalidMigrationRow,
                        .deadline_us = try rows.optionalSigned(4),
                        .decided_us = try rows.signed(5),
                    };
                    const jail = try rows.boundedBytes(1, 64);
                    @memcpy(item.jail[0..jail.len], jail);
                    item.jail_len = @intCast(jail.len);
                    try held.append(self.allocator, item);
                }
            }
            try self.admitIntake(budget.activationPages(held.items.len));
            const placer = try self.placerId(.import_run, &runName(run_id));
            var activated: u64 = 0;
            var excluded: u64 = 0;
            var skips = ExclusionRecord{};
            const ledger = self.schema_version >= @import("store.zig").load_repair_schema;
            const Placing = struct { scope: ban_scope.Scope, deadline_us: i64 };
            var placing = std.ArrayListUnmanaged(Placing).empty;
            defer placing.deinit(self.allocator);
            var standing = std.ArrayListUnmanaged(ban_scope.Scope).empty;
            defer standing.deinit(self.allocator);
            for (held.items) |item| {
                const ban = try stagedScope(&item.scope);
                // Why: With the activation ledger a rerun skips rows already activated, so it cannot reinstate a ban since retired.
                if (ledger and !try recordMigrationActivationTx(self, run_id, item.seq, now)) {
                    const live = if (item.lease_kind == 2) try runStandingState(self, placer, ban) != null else try runPlacementLive(self, placer, ban, now);
                    if (live) activated += 1;
                    continue;
                }
                if (item.lease_kind != 2 and (item.deadline_us orelse return error.InvalidMigrationRow) <= now) continue;
                const jail = item.jail[0..item.jail_len];
                for (jails) |candidate| {
                    if (std.mem.eql(u8, candidate, jail)) break;
                } else return error.MigrationJailUnknown;
                if (exclusion.reason(exclusion.context, jail, ban)) |reason| {
                    try excludeStagedOwnerTx(self, run_id, item.seq, ledger);
                    skips.add(jail, ban, reason);
                    excluded += 1;
                    continue;
                }
                if (item.lease_kind == 2) {
                    try standing.append(self.allocator, ban);
                    continue;
                }
                try placing.append(self.allocator, .{ .scope = ban, .deadline_us = item.deadline_us orelse return error.InvalidMigrationRow });
            }
            std.mem.sort(ban_scope.Scope, standing.items, {}, struct {
                fn less(_: void, a: ban_scope.Scope, b: ban_scope.Scope) bool {
                    return encodedOrder(a, b) == .lt;
                }
            }.less);
            var permanent: usize = 0;
            for (standing.items) |item| {
                if (permanent != 0 and encodedOrder(standing.items[permanent - 1], item) == .eq) continue;
                standing.items[permanent] = item;
                permanent += 1;
            }
            if (permanent != 0) {
                const entries = self.currentBanCounts().standing;
                if (entries < 0) return error.InvalidEffect;
                const refusal: ?StandingRefusal = if (!room.available)
                    .{ .unavailable = permanent }
                else if (@as(u64, @intCast(entries)) + permanent > room.ceiling)
                    .{ .ceiling = .{ .held = entries, .ceiling = room.ceiling, .needed = permanent } }
                else
                    null;
                if (refusal) |value| {
                    self.rollback();
                    return .{ .activated = 0, .excluded = excluded, .refusal = value };
                }
            }
            // Why: Two staged bans of one scope from different jails are the same placement of the run, kept at the later deadline.
            std.mem.sort(Placing, placing.items, {}, struct {
                fn less(_: void, a: Placing, b: Placing) bool {
                    const order = encodedOrder(a.scope, b.scope);
                    return order == .lt or (order == .eq and a.deadline_us > b.deadline_us);
                }
            }.less);
            var distinct: usize = 0;
            for (placing.items) |item| {
                if (distinct != 0 and encodedOrder(placing.items[distinct - 1].scope, item.scope) == .eq) continue;
                placing.items[distinct] = item;
                distinct += 1;
            }
            if (self.currentBanCounts().active + @as(i64, @intCast(distinct)) > limits.active_cap) return error.RetryCapacity;
            const longest_us = @as(i64, limits.max_active_term_s) * std.time.us_per_s;
            for (placing.items[0..distinct]) |item| {
                const cut = item.deadline_us - now > longest_us;
                _ = try self.placeActive(.{
                    .origin = .import,
                    .placer = placer,
                    .scope = item.scope,
                    .flags = .{ .cut = cut },
                    .deadline_us = if (cut) now + longest_us else item.deadline_us,
                    .cut_from_us = if (cut) item.deadline_us else null,
                }, now);
                activated += 1;
            }
            for (standing.items[0..permanent]) |scope| _ = try self.placeStanding(.{ .origin = .import, .placer = placer, .scope = scope }, now);
            activated += permanent;
            if (excluded != 0) try recordExclusionsTx(self, run_id, skips.text());
            try self.fault(.before_migration_activation_commit);
            try self.commitEffectTransaction(distinct != 0);
            return .{ .activated = activated, .excluded = excluded, .standing = permanent };
        }

        // Does:  The placer name of an import run: its 32-byte id in lowercase hex.
        fn runName(run_id: [32]u8) [64]u8 {
            return std.fmt.bytesToHex(run_id, .lower);
        }

        // Does:  Returns the run's placer id, or null when it never placed a ban.
        fn runPlacer(self: *Store, run_id: [32]u8) Error!?i64 {
            var row = try self.statement("SELECT id FROM placer WHERE kind=?1 AND name=?2;");
            defer row.deinit();
            try row.int(1, @backingInt(placement.PlacerKind.import_run));
            try row.text(2, &runName(run_id));
            if (!try row.row()) return null;
            const id = try row.signed(0);
            try row.done();
            return id;
        }

        // Does:  Tells whether the run holds an active placement on exactly the scope whose deadline is after now.
        fn runPlacementLive(self: *Store, placer: i64, scope: ban_scope.Scope, now: i64) Error!bool {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.placer=?2 AND p.origin=5 AND p.state=1 AND p.deadline_us>?3;");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            try row.int(2, placer);
            try row.int(3, now);
            const live = try row.row();
            try row.reset();
            return live;
        }

        // Does:  Returns the state of the run's standing placement on exactly the scope: pending, in force, or null with none.
        fn runStandingState(self: *Store, placer: i64, scope: ban_scope.Scope) Error!?placement.State {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("SELECT max(p.state) FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.placer=?2 AND p.origin=5 AND p.state IN (2,3);");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            try row.int(2, placer);
            if (!try row.row()) return error.DatabaseFailure;
            const state = try row.optionalSigned(0);
            try row.reset();
            const value = state orelse return null;
            return if (value == @backingInt(placement.State.standing)) .standing else .standing_pending;
        }

        // Does:  Ends an excluded staged owner: its staged and ledger rows go, so no later step can make it live or release it.
        fn excludeStagedOwnerTx(self: *Store, run_id: [32]u8, seq: u64, ledger: bool) Error!void {
            const seq_value = std.math.cast(i64, seq) orelse return error.InvalidMigrationRow;
            if (ledger) {
                var forget = try self.statement("DELETE FROM migration_activations WHERE run_id=?1 AND seq=?2;");
                defer forget.deinit();
                try forget.blob(1, &run_id);
                try forget.int(2, seq_value);
                try forget.done();
            }
            var delete = try self.statement("DELETE FROM migration_staged_owners WHERE run_id=?1 AND seq=?2;");
            defer delete.deinit();
            try delete.blob(1, &run_id);
            try delete.int(2, seq_value);
            try delete.done();
            if (self.api.changes(self.db) != 1) return error.InvalidMigrationRow;
        }

        // Holds: The list goes to the open activate_owners step in the activation transaction, so it exists exactly with the skips.
        fn recordExclusionsTx(self: *Store, run_id: [32]u8, text: []const u8) Error!void {
            var update = try self.statement("UPDATE migration_steps SET detail=?2 WHERE run_id=?1 AND outcome=0 AND step=?3;");
            defer update.deinit();
            try update.blob(1, &run_id);
            try update.blob(2, text);
            try update.int(3, @backingInt(MigrationStep.activate_owners));
            try update.done();
            if (self.api.changes(self.db) != 1) return error.MigrationStepMissing;
        }

        // Does:  Collects one "excluded" line (jail, address, reason) per skipped owner and a final count of lines that did not fit.
        const ExclusionRecord = struct {
            bytes: [exclusion_detail_bytes]u8 = undefined,
            len: usize = 0,
            omitted: u64 = 0,

            // Why: The step detail column holds at most 4096 bytes (schema CHECK); 32 are kept for the omitted-count line.
            const exclusion_detail_bytes = 4096;
            const reserve = 32;

            fn add(self: *ExclusionRecord, jail: []const u8, scope: ban_scope.Scope, reason: []const u8) void {
                const address = scope.address();
                const room = self.bytes[self.len .. self.bytes.len - reserve];
                const line = (if (!scope.range())
                    std.fmt.bufPrint(room, "excluded\t{s}\t{f}\t{s}\n", .{ jail, address, reason })
                else
                    std.fmt.bufPrint(room, "excluded\t{s}\t{f}/{d}\t{s}\n", .{ jail, address, scope.prefix, reason })) catch {
                    self.omitted += 1;
                    return;
                };
                self.len += line.len;
            }

            fn text(self: *ExclusionRecord) []const u8 {
                if (self.omitted == 0) return self.bytes[0..self.len];
                const tail = std.fmt.bufPrint(self.bytes[self.len..], "omitted\t{d}\n", .{self.omitted}) catch return self.bytes[0..self.len];
                return self.bytes[0 .. self.len + tail.len];
            }
        };

        // Does:  Returns the details every step of one kind recorded for a run, joined in step order and cut at output.len.
        pub fn migrationStepDetail(self: *Store, run_id: [32]u8, step: MigrationStep, output: []u8) Error![]const u8 {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            try self.beginRead();
            errdefer self.rollback();
            var rows = try self.statement("SELECT detail FROM migration_steps WHERE run_id=?1 AND step=?2 ORDER BY seq;");
            defer rows.deinit();
            try rows.blob(1, &run_id);
            try rows.int(2, @backingInt(step));
            var len: usize = 0;
            while (try rows.row()) {
                const detail = try rows.boundedBytes(0, ExclusionRecord.exclusion_detail_bytes);
                const take = @min(detail.len, output.len - len);
                @memcpy(output[len..][0..take], detail[0..take]);
                len += take;
                // Why: Each step's detail starts on its own line, so one step's text never joins the next step's first line.
                if (len < output.len and take != 0 and output[len - 1] != '\n') {
                    output[len] = '\n';
                    len += 1;
                }
            }
            try self.commitTransaction();
            return output[0..len];
        }

        fn recordMigrationActivationTx(self: *Store, run_id: [32]u8, seq: u64, now: i64) Error!bool {
            var insert = try self.statement("INSERT INTO migration_activations VALUES(?1,?2,?3) ON CONFLICT(run_id,seq) DO NOTHING;");
            defer insert.deinit();
            try insert.blob(1, &run_id);
            try insert.int(2, std.math.cast(i64, seq) orelse return error.InvalidMigrationRow);
            try insert.int(3, @max(0, now));
            try insert.done();
            return self.api.changes(self.db) == 1;
        }
        // Does:  Reads a staged row's 92-byte scope as the ban scope it names; one narrowed by protocol, port or interface is refused.
        fn stagedScope(bytes: *const [canonical_scope_bytes]u8) Error!ban_scope.Scope {
            return rule_scope.decode(bytes) catch error.InvalidMigrationRow;
        }

        fn encodedOrder(a: ban_scope.Scope, b: ban_scope.Scope) std.math.Order {
            var left: [18]u8 = undefined;
            var right: [18]u8 = undefined;
            return std.mem.order(u8, a.encode(&left), b.encode(&right));
        }

        pub const MigrationDeltaKind = enum(u8) { ban = 1, unban = 2, conflict = 3 };
        pub const MigrationCarryBack = enum(u8) { mapped = 1, unsupported = 2, expired = 3 };
        pub const MigrationDelta = struct {
            kind: MigrationDeltaKind,
            jail: [64]u8,
            jail_len: u8,
            scope: [canonical_scope_bytes]u8,
            lease_kind: u8,
            deadline_us: ?i64,
            decided_us: i64,
            carry_back: MigrationCarryBack,
            pub fn jailName(self: *const MigrationDelta) []const u8 {
                return self.jail[0..self.jail_len];
            }
        };
        // Does:  Lists what a rollback carries back: the bans the destination holds now in the selected jails, and staged bans it dropped.
        // Holds: A staged ban the run still holds live is the source's own and is never listed.
        pub fn planMigrationDeltas(self: *Store, run_id: [32]u8, jails: []const []const u8, now_us: i64, output: []MigrationDelta) Error!usize {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            const placer = try runPlacer(self, run_id);
            var count: usize = 0;
            var staged = try self.statement("SELECT jail,scope,lease_kind,deadline_us FROM migration_staged_owners WHERE run_id=?1 ORDER BY seq;");
            defer staged.deinit();
            try staged.blob(1, &run_id);
            var native = try self.statement("SELECT p.deadline_us,p.placed_us FROM membership m JOIN placement p ON p.id=m.placement JOIN placer r ON r.id=p.placer " ++
                "WHERE m.scope=?1 AND r.kind=1 AND r.name=?2 AND p.state=1 AND p.deadline_us>?3 ORDER BY p.deadline_us DESC LIMIT 1;");
            defer native.deinit();
            while (try staged.row()) {
                const jail = try staged.boundedBytes(0, 64);
                const scope_bytes = try effectBlob(&staged, 1, canonical_scope_bytes);
                const ban = try stagedScope(&scope_bytes);
                if (placer) |id| if (try runPlacementLive(self, id, ban, now_us)) continue;
                if (count == output.len) return error.EffectCapacity;
                var delta = MigrationDelta{
                    .kind = .unban,
                    .jail = undefined,
                    .jail_len = @intCast(jail.len),
                    .scope = scope_bytes,
                    .lease_kind = 0,
                    .deadline_us = null,
                    .decided_us = now_us,
                    .carry_back = .mapped,
                };
                @memcpy(delta.jail[0..jail.len], jail);
                var encoded: [18]u8 = undefined;
                try native.blob(1, ban.encode(&encoded));
                try native.text(2, jail);
                try native.int(3, now_us);
                if (try native.row()) {
                    delta.kind = .ban;
                    delta.lease_kind = 1;
                    delta.deadline_us = try native.optionalSigned(0) orelse return error.InvalidEffect;
                    delta.decided_us = try native.signed(1);
                } else {
                    const staged_kind = std.math.cast(u8, try staged.signed(2)) orelse return error.InvalidMigrationRow;
                    if (staged_kind == 1 and (try staged.optionalSigned(3) orelse 0) <= now_us) delta.carry_back = .expired;
                }
                try native.reset();
                output[count] = delta;
                count += 1;
            }
            var unstaged = try self.statement("SELECT 1 FROM migration_staged_owners WHERE run_id=?1 AND jail=?2 AND scope IN(?3,?4);");
            defer unstaged.deinit();
            for (jails) |jail| {
                // Why: The jail's live bans are found among the active placements, at most active_cap rows, which is examine_rows.
                var owners = try self.statement("SELECT p.scope,p.deadline_us,p.placed_us FROM placement p INDEXED BY placement_work JOIN placer r ON r.id=p.placer " ++
                    "WHERE p.state<>3 AND p.state=1 AND r.kind=1 AND r.name=?1 AND p.deadline_us>?2 ORDER BY p.scope,p.deadline_us DESC;");
                defer owners.deinit();
                try owners.text(1, jail);
                try owners.int(2, now_us);
                var last: ?ban_scope.Scope = null;
                while (try owners.row()) {
                    const ban = ban_scope.Scope.decode(try owners.bytes(0)) catch return error.InvalidEffect;
                    if (last) |previous| if (encodedOrder(previous, ban) == .eq) continue;
                    last = ban;
                    // Why: A staged row holds the 92-byte form, so a live ban is compared with the staged table in that form.
                    const scope_bytes = rule_scope.encode(ban);
                    const legacy_bytes = rule_scope.legacyFullPrefix(ban);
                    try unstaged.blob(1, &run_id);
                    try unstaged.text(2, jail);
                    try unstaged.blob(3, &scope_bytes);
                    try unstaged.blob(4, &legacy_bytes);
                    const is_staged = try unstaged.row();
                    try unstaged.reset();
                    if (is_staged) continue;
                    if (count == output.len) return error.EffectCapacity;
                    var delta = MigrationDelta{
                        .kind = .ban,
                        .jail = undefined,
                        .jail_len = @intCast(jail.len),
                        .scope = scope_bytes,
                        .lease_kind = 1,
                        .deadline_us = try owners.optionalSigned(1) orelse return error.InvalidEffect,
                        .decided_us = try owners.signed(2),
                        .carry_back = .mapped,
                    };
                    @memcpy(delta.jail[0..jail.len], jail);
                    output[count] = delta;
                    count += 1;
                }
            }
            return count;
        }
        pub fn recordMigrationDeltas(self: *Store, run_id: [32]u8, deltas: []const MigrationDelta, applied: bool, now_us: i64) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            {
                var stale = try self.statement("DELETE FROM migration_deltas WHERE run_id=?1 AND kind IN (1,2) AND applied=0;");
                defer stale.deinit();
                try stale.blob(1, &run_id);
                try stale.done();
            }
            var last = try self.statement("SELECT coalesce(max(seq),0) FROM migration_deltas WHERE run_id=?1;");
            defer last.deinit();
            try last.blob(1, &run_id);
            if (!try last.row()) return error.DatabaseFailure;
            var seq: i64 = try last.signed(0);
            for (deltas) |delta| {
                seq += 1;
                var insert = try self.statement("INSERT INTO migration_deltas VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10);");
                defer insert.deinit();
                try insert.blob(1, &run_id);
                try insert.int(2, seq);
                try insert.int(3, @backingInt(delta.kind));
                try insert.blob(4, &delta.scope);
                try insert.text(5, delta.jailName());
                try insert.int(6, delta.lease_kind);
                if (delta.lease_kind == 1) try insert.int(7, delta.deadline_us orelse return error.InvalidMigrationRow) else try self.check(self.api.bind_null(insert.ptr, 7));
                try insert.int(8, @backingInt(delta.carry_back));
                try insert.int(9, @intFromBool(applied));
                try insert.int(10, @max(0, now_us));
                try insert.done();
            }
            try self.commitTransaction();
        }
        // Does:  Retires the run's active, then standing, placements as an import rollback, a page of 64 a commit, then retires its placer.
        // Holds: Only placements the run placed are retired; every other claim on the same scopes stays.
        pub fn retireMigrationPlacements(self: *Store, run_id: [32]u8, now_us: i64) Error!u64 {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            const placer = try runPlacer(self, run_id) orelse return 0;
            var retired: u64 = 0;
            while (true) {
                try self.beginWrite();
                errdefer self.rollback();
                const Held = struct { id: i64, scope: ban_scope.Scope };
                var held: [64]Held = undefined;
                var count: usize = 0;
                {
                    // Why: The run's placements are found among the active ones, at most active_cap rows, which is examine_rows.
                    var row = try self.statement("SELECT id,scope FROM placement INDEXED BY placement_work WHERE state<>3 AND state=1 AND origin=5 AND placer=?1 ORDER BY id LIMIT ?2;");
                    defer row.deinit();
                    try row.int(1, placer);
                    try row.int(2, held.len);
                    while (try row.row()) {
                        held[count] = .{ .id = try row.signed(0), .scope = ban_scope.Scope.decode(try row.bytes(1)) catch return error.InvalidEffect };
                        count += 1;
                    }
                }
                for (held[0..count]) |item| try self.retireActive(item.id, item.scope, .import_rollback, now_us);
                retired += count;
                try self.commitEffectTransaction(count != 0);
                if (count < held.len) break;
            }
            var after: i64 = 0;
            while (true) {
                try self.beginWrite();
                errdefer self.rollback();
                const page = try retireRunStandingPageTx(self, run_id, placer, after, now_us);
                retired += page.retired;
                after = page.after;
                if (page.done) {
                    var row = try self.statement("UPDATE placer SET retired_us=?2 WHERE id=?1 AND retired_us IS NULL;");
                    defer row.deinit();
                    try row.int(1, placer);
                    try row.int(2, now_us);
                    try row.done();
                }
                try self.commitTransaction();
                if (page.done) return retired;
            }
        }

        // Does:  Retires the run's standing placements on one page of 64 of its staged permanent bans after the sequence number.
        // Holds: Runs inside the caller's write transaction; each range family a retired placement left gets one wanted_gen raise.
        fn retireRunStandingPageTx(self: *Store, run_id: [32]u8, placer: i64, after: i64, now_us: i64) Error!struct { after: i64, retired: u64, done: bool } {
            const page_rows = 64;
            var scopes: [page_rows]ban_scope.Scope = undefined;
            var count: usize = 0;
            var last = after;
            {
                // Why: Standing placements are outside placement_work, so the run's are found by membership from its staged permanent bans.
                var staged = try self.statement("SELECT seq,scope FROM migration_staged_owners WHERE run_id=?1 AND lease_kind=2 AND seq>?2 ORDER BY seq LIMIT ?3;");
                defer staged.deinit();
                try staged.blob(1, &run_id);
                try staged.int(2, after);
                try staged.int(3, page_rows);
                while (try staged.row()) {
                    last = try staged.signed(0);
                    scopes[count] = try stagedScope(&try effectBlob(&staged, 1, canonical_scope_bytes));
                    count += 1;
                }
            }
            var retired: u64 = 0;
            var ranges: [2]bool = .{ false, false };
            for (scopes[0..count]) |scope| {
                var encoded: [18]u8 = undefined;
                var row = try self.statement("UPDATE placement SET state=5,ended_us=?3,end_reason=?4 WHERE id IN (SELECT placement FROM membership WHERE scope=?1) " ++
                    "AND origin=5 AND placer=?2 AND state=?5 AND scope IS NOT NULL RETURNING id;");
                defer row.deinit();
                var changed: u64 = 0;
                var pending: u64 = 0;
                // Why: RETURNING reports a row as the update left it, so each old state is updated on its own to count the pending ones.
                for ([_]placement.State{ .standing_pending, .standing }) |state| {
                    try row.blob(1, scope.encode(&encoded));
                    try row.int(2, placer);
                    try row.int(3, now_us);
                    try row.int(4, @backingInt(placement.EndReason.import_rollback));
                    try row.int(5, @backingInt(state));
                    while (try row.row()) {
                        changed += 1;
                        if (state == .standing_pending) pending += 1;
                    }
                    try row.reset();
                }
                self.ban_delta.addSingles(scope, -@as(i64, @intCast(changed)), -@as(i64, @intCast(pending)));
                retired += changed;
                if (changed != 0) if (ban_records.rangeSet(scope)) |set| {
                    ranges[@intFromBool(set == .ranges6)] = true;
                };
            }
            if (ranges[0]) try self.raiseWantedGen(.ranges4);
            if (ranges[1]) try self.raiseWantedGen(.ranges6);
            return .{ .after = last, .retired = retired, .done = count < page_rows };
        }

        // Does:  Counts the run's placements that are not yet records: active ones and retiring ones whose removal is unconfirmed.
        pub fn migrationOwnersRemaining(self: *Store, run_id: [32]u8) Error!usize {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            const placer = try runPlacer(self, run_id) orelse return 0;
            var row = try self.statement("SELECT count(*) FROM placement INDEXED BY placement_work WHERE state<>3 AND origin=5 AND placer=?1;");
            defer row.deinit();
            try row.int(1, placer);
            if (!try row.row()) return error.DatabaseFailure;
            const remaining = std.math.cast(usize, try row.signed(0)) orelse return error.DatabaseFailure;
            try row.done();
            return remaining;
        }

        pub const PendingStep = struct { seq: u64, step: MigrationStep };
        pub fn pendingMigrationStep(self: *Store, run_id: [32]u8) Error!?PendingStep {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            var row = try self.statement("SELECT seq,step FROM migration_steps WHERE run_id=?1 AND outcome=0;");
            defer row.deinit();
            try row.blob(1, &run_id);
            if (!try row.row()) return null;
            const step = std.enums.fromInt(MigrationStep, try row.signed(1)) orelse return error.InvalidMigrationRow;
            return .{ .seq = std.math.cast(u64, try row.signed(0)) orelse return error.InvalidMigrationRow, .step = step };
        }
        pub fn migrationStagedScopes(self: *Store, run_id: [32]u8, output: []ban_scope.Scope) Error!usize {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            var count: usize = 0;
            var staged = try self.statement("SELECT scope FROM migration_staged_owners WHERE run_id=?1 ORDER BY seq;");
            defer staged.deinit();
            try staged.blob(1, &run_id);
            while (try staged.row()) {
                if (count == output.len) return error.EffectCapacity;
                output[count] = try stagedScope(&try effectBlob(&staged, 0, canonical_scope_bytes));
                count += 1;
            }
            return count;
        }
        pub fn markMigrationDeltasApplied(self: *Store, run_id: [32]u8) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            var update = try self.statement("UPDATE migration_deltas SET applied=1 WHERE run_id=?1 AND kind IN (1,2);");
            defer update.deinit();
            try update.blob(1, &run_id);
            try update.done();
            try self.commitTransaction();
        }
        pub fn migrationStepSucceeded(self: *Store, run_id: [32]u8, step: MigrationStep) Error!bool {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            var row = try self.statement("SELECT 1 FROM migration_steps WHERE run_id=?1 AND step=?2 AND outcome=?3;");
            defer row.deinit();
            try row.blob(1, &run_id);
            try row.int(2, @backingInt(step));
            try row.int(3, @backingInt(MigrationOutcome.success));
            return try row.row();
        }

        // Does:  What the run holds of its staged bans still due: active scopes listed, standing ones counted and those of them in force.
        pub const ActivatedScopes = struct { expected: u64, found: usize, standing: u64 = 0, published: u64 = 0 };
        // Does:  Counts the staged bans still due, lists the scopes the run holds live in active, and counts its standing placements.
        pub fn migrationActivatedScopes(self: *Store, run_id: [32]u8, now_us: i64, output: []ban_scope.Scope) Error!ActivatedScopes {
            if (self.schema_version < 23) return error.MigrationStorageRequired;
            const placer = try runPlacer(self, run_id);
            var report = ActivatedScopes{ .expected = 0, .found = 0 };
            var staged = try self.statement("SELECT scope,lease_kind FROM migration_staged_owners WHERE run_id=?1 AND (lease_kind=2 OR deadline_us>?2) ORDER BY seq;");
            defer staged.deinit();
            try staged.blob(1, &run_id);
            try staged.int(2, now_us);
            while (try staged.row()) {
                report.expected += 1;
                const ban = try stagedScope(&try effectBlob(&staged, 0, canonical_scope_bytes));
                const id = placer orelse continue;
                if (try staged.signed(1) == 2) {
                    const state = try runStandingState(self, id, ban) orelse continue;
                    report.standing += 1;
                    report.published += @intFromBool(state == .standing);
                    continue;
                }
                if (!try runPlacementLive(self, id, ban, now_us)) continue;
                if (report.found == output.len) return error.EffectCapacity;
                output[report.found] = ban;
                report.found += 1;
            }
            return report;
        }
    };
}
