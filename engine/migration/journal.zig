// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Records a migration run's steps durably and decides whether an interrupted run resumes, repeats, rolls back or is refused.
// Holds: A run reopens only with the host, source database, source configuration, plan and generation it was created with.

const std = @import("std");
const shared = @import("shared");
const durable = @import("../store/store.zig");

pub const Store = durable.Store;
pub const State = Store.MigrationState;
pub const Step = Store.MigrationStep;
pub const Outcome = Store.MigrationOutcome;
pub const StepRow = Store.MigrationStepRow;
pub const StagedCounts = Store.StagedCounts;

pub const report_version: u32 = 1;
pub const max_steps: usize = 64;
pub const max_detail_bytes: usize = 4096;
pub const max_recovery_point_bytes: usize = 4096;

pub const Error = durable.Error || error{
    AlreadyExists,
    RunMissing,
    StepOpen,
    StepMissing,
    NoPendingStep,
    ClockReversed,
    DetailTooLarge,
    IncompatibleHost,
    IncompatibleSourceDb,
    IncompatibleSourceConfig,
    IncompatiblePlan,
    IncompatibleGeneration,
    TooManySteps,
    ObserverFailed,
};

pub const Identity = struct {
    host_id: [32]u8,
    source_db_fp: [32]u8,
    source_cfg_fp: [32]u8,
    plan_fp: [32]u8,
    recovery_point: []const u8,
    generation: [32]u8,
};

pub fn hostId(machine_id: []const u8, hostname: []const u8) [32]u8 {
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    hasher.update("fail2zig-migration-host-v1");
    // Why: /etc/machine-id ends in a newline (machine-id(5)), so whitespace is trimmed before hashing.
    hasher.update(std.mem.trim(u8, machine_id, " \r\n\t"));
    hasher.update(&[_]u8{0});
    hasher.update(std.mem.trim(u8, hostname, " \r\n\t"));
    return hasher.finalResult();
}

pub fn localHostId() [32]u8 {
    var machine: [64]u8 = undefined;
    const machine_id = blk: {
        const io = shared.runtime.io();
        const file = std.Io.Dir.openFileAbsolute(io, "/etc/machine-id", .{}) catch break :blk "";
        defer file.close(io);
        const n = file.readPositionalAll(io, &machine, 0) catch break :blk "";
        break :blk machine[0..n];
    };
    var name_buffer: [std.posix.HOST_NAME_MAX]u8 = undefined;
    const hostname = std.posix.gethostname(&name_buffer) catch "";
    return hostId(machine_id, hostname);
}

pub const Protection = enum { present, absent, partial, uncertain, unknown };

pub const Observation = struct {
    destination: Protection = .unknown,
    source: Protection = .unknown,
    detail: []const u8 = "",
};

pub const Observer = struct {
    ctx: ?*anyopaque,
    observe: *const fn (ctx: ?*anyopaque, step: Step, run: *const Store.MigrationRun, staged: StagedCounts) anyerror!Observation,
};

pub const Refusal = struct { reason: []const u8, step: ?Step };

pub const Resume = union(enum) {
    continue_from: Step,
    repeat_step: Step,
    refuse: Refusal,
    rollback_required: Refusal,
    complete,
    rolled_back,
};

pub const Pending = struct { seq: u64, step: Step, started_us: i64 };

pub const Journal = struct {
    store: *Store,
    allocator: std.mem.Allocator,
    run: Store.MigrationRun,
    last_observation: Observation = .{},

    pub fn create(allocator: std.mem.Allocator, store: *Store, run_id: [32]u8, identity: Identity, now_us: i64) Error!Journal {
        if (identity.recovery_point.len > max_recovery_point_bytes) return error.DetailTooLarge;
        if (now_us < 0) return error.ClockReversed;
        const recovery_point = try allocator.dupe(u8, identity.recovery_point);
        errdefer allocator.free(recovery_point);
        const run = Store.MigrationRun{
            .run_id = run_id,
            .host_id = identity.host_id,
            .source_db_fp = identity.source_db_fp,
            .source_cfg_fp = identity.source_cfg_fp,
            .plan_fp = identity.plan_fp,
            .recovery_point = recovery_point,
            .generation = identity.generation,
            .state = .planned,
            .created_us = now_us,
            .updated_us = now_us,
        };
        store.createMigrationRun(run) catch |err| return switch (err) {
            error.MigrationRunExists => error.AlreadyExists,
            else => err,
        };
        return .{ .store = store, .allocator = allocator, .run = run };
    }

    pub fn open(allocator: std.mem.Allocator, store: *Store, run_id: [32]u8, identity: Identity) Error!Journal {
        const run = (try store.migrationRun(allocator, run_id)) orelse return error.RunMissing;
        errdefer allocator.free(run.recovery_point);
        if (!std.mem.eql(u8, &run.host_id, &identity.host_id)) return error.IncompatibleHost;
        if (!std.mem.eql(u8, &run.source_db_fp, &identity.source_db_fp)) return error.IncompatibleSourceDb;
        if (!std.mem.eql(u8, &run.source_cfg_fp, &identity.source_cfg_fp)) return error.IncompatibleSourceConfig;
        if (!std.mem.eql(u8, &run.plan_fp, &identity.plan_fp)) return error.IncompatiblePlan;
        if (!std.mem.eql(u8, &run.generation, &identity.generation)) return error.IncompatibleGeneration;
        if (run.updated_us < run.created_us) return error.ClockReversed;
        return .{ .store = store, .allocator = allocator, .run = run };
    }

    pub fn deinit(self: *Journal) void {
        self.allocator.free(self.run.recovery_point);
        self.* = undefined;
    }

    pub fn state(self: *const Journal) State {
        return self.run.state;
    }

    pub fn begin(self: *Journal, step: Step, intent: []const u8, now_us: i64) Error!Pending {
        if (intent.len > max_detail_bytes) return error.DetailTooLarge;
        if (now_us < 0 or now_us < self.run.updated_us) return error.ClockReversed;
        const seq = self.store.beginMigrationStep(self.run.run_id, step, intent, now_us) catch |err| return switch (err) {
            error.MigrationStepOpen => error.StepOpen,
            error.MigrationRunMissing => error.RunMissing,
            else => err,
        };
        self.run.updated_us = now_us;
        return .{ .seq = seq, .step = step, .started_us = now_us };
    }

    pub fn finish(self: *Journal, pending: Pending, outcome: Outcome, detail: []const u8, new_state: ?State, now_us: i64) Error!void {
        if (outcome == .pending) return error.InvalidMigrationRow;
        if (detail.len > max_detail_bytes) return error.DetailTooLarge;
        if (now_us < pending.started_us) return error.ClockReversed;
        self.store.finishMigrationStep(self.run.run_id, pending.seq, outcome, detail, new_state, now_us) catch |err| return switch (err) {
            error.MigrationStepMissing => error.StepMissing,
            error.MigrationRunMissing => error.RunMissing,
            else => err,
        };
        if (new_state) |value| self.run.state = value;
        self.run.updated_us = @max(self.run.updated_us, now_us);
    }

    pub fn steps(self: *Journal, output: *[max_steps]StepRow) Error![]StepRow {
        const count = try self.store.migrationSteps(self.run.run_id, output);
        return output[0..count];
    }

    pub fn pendingStep(self: *Journal) Error!?Pending {
        var rows: [max_steps]StepRow = undefined;
        const listed = try self.steps(&rows);
        // Why: migrationSteps stops at the buffer size, so a full buffer may hide later steps, an open one among them.
        if (listed.len == max_steps) return error.TooManySteps;
        for (listed) |row| if (row.outcome == .pending) return .{ .seq = row.seq, .step = row.step, .started_us = row.started_us };
        return null;
    }

    pub fn classify(self: *Journal, observer: Observer, now_us: i64) Error!Resume {
        var rows: [max_steps]StepRow = undefined;
        const listed = try self.steps(&rows);
        if (listed.len == max_steps) return error.TooManySteps;

        var open_step: ?StepRow = null;
        var last_settled: ?StepRow = null;
        for (listed) |row| {
            if (row.outcome == .pending) open_step = row else last_settled = row;
        }

        if (open_step) |row| return self.settleInterrupted(row, observer, now_us);

        switch (self.run.state) {
            .complete => return .complete,
            .rolled_back => return .rolled_back,
            .failed => return .{ .refuse = .{ .reason = "run-failed", .step = if (last_settled) |s| s.step else null } },
            else => {},
        }
        const last = last_settled orelse return .{ .continue_from = .validate_plan };
        return switch (last.outcome) {
            .success => if (nextStep(last.step)) |next| .{ .continue_from = next } else .complete,
            .partial => .{ .rollback_required = .{ .reason = "partial-effect-recorded", .step = last.step } },
            .rollback_failed => .{ .refuse = .{ .reason = "rollback-failed-manual-recovery", .step = last.step } },
            .uncertain => .{ .refuse = .{ .reason = "uncertain-effect-recorded", .step = last.step } },
            // Why: The daemon refuses an activation that standing cannot hold before writing anything, so the run stays staged for a retry.
            .incompatible => if (last.step == .activate_owners and self.run.state == .staged)
                .{ .repeat_step = .activate_owners }
            else
                .{ .refuse = .{ .reason = "prior-step-failed", .step = last.step } },
            .validation_failed, .operational_failure => .{ .refuse = .{ .reason = "prior-step-failed", .step = last.step } },
            .pending => error.InvalidMigrationRow,
        };
    }

    fn settleInterrupted(self: *Journal, row: StepRow, observer: Observer, now_us: i64) Error!Resume {
        const pending_step = Pending{ .seq = row.seq, .step = row.step, .started_us = row.started_us };
        if (now_us < row.started_us) return error.ClockReversed;
        switch (row.step) {
            .validate_plan, .check_drift, .capture_recovery_point, .verify_protection => {
                try self.finish(pending_step, .operational_failure, "interrupted-before-outcome", null, now_us);
                return .{ .repeat_step = row.step };
            },
            .stage_destination => {
                const staged = try self.store.stagedMigrationCounts(self.run.run_id);
                // Why: stageMigrationRows writes every row in one transaction, so any staged row means the step committed.
                if (staged.owners != 0 or staged.history != 0) {
                    try self.finish(pending_step, .success, "staged-rows-present-after-interruption", .staged, now_us);
                    return .{ .continue_from = .activate_owners };
                }
                try self.finish(pending_step, .operational_failure, "no-staged-rows-after-interruption", null, now_us);
                return .{ .repeat_step = .stage_destination };
            },
            .quiesce_source, .activate_owners, .complete, .rollback => {
                const staged = try self.store.stagedMigrationCounts(self.run.run_id);
                const observed = observer.observe(observer.ctx, row.step, &self.run, staged) catch return error.ObserverFailed;
                if (observed.detail.len > max_detail_bytes) return error.DetailTooLarge;
                self.last_observation = observed;
                return self.settleObserved(pending_step, observed, now_us);
            },
        }
    }

    // Holds: Activation, completion and rollback succeed only when observed present; uncertain or unknown is logged uncertain and refused.
    fn settleObserved(self: *Journal, pending_step: Pending, observed: Observation, now_us: i64) Error!Resume {
        const step = pending_step.step;
        const relevant: Protection = switch (step) {
            .quiesce_source, .rollback => observed.source,
            else => observed.destination,
        };
        switch (step) {
            .quiesce_source => switch (relevant) {
                .present, .partial => {
                    try self.finish(pending_step, .success, observed.detail, .quiesced, now_us);
                    return .{ .continue_from = .stage_destination };
                },
                .absent, .unknown, .uncertain => {
                    try self.finish(pending_step, .operational_failure, observed.detail, null, now_us);
                    return .{ .repeat_step = .quiesce_source };
                },
            },
            .activate_owners => switch (relevant) {
                .present => {
                    try self.finish(pending_step, .success, observed.detail, .activating, now_us);
                    return .{ .continue_from = .verify_protection };
                },
                .absent => {
                    try self.finish(pending_step, .operational_failure, observed.detail, null, now_us);
                    return .{ .repeat_step = .activate_owners };
                },
                .partial => {
                    try self.finish(pending_step, .partial, observed.detail, null, now_us);
                    return .{ .rollback_required = .{ .reason = "activation-partial", .step = step } };
                },
                .uncertain, .unknown => {
                    try self.finish(pending_step, .uncertain, observed.detail, null, now_us);
                    return .{ .refuse = .{ .reason = "activation-uncertain-inspect-before-retry", .step = step } };
                },
            },
            .complete => switch (relevant) {
                .present => {
                    try self.finish(pending_step, .success, observed.detail, .complete, now_us);
                    return .complete;
                },
                else => {
                    try self.finish(pending_step, .uncertain, observed.detail, null, now_us);
                    return .{ .refuse = .{ .reason = "completion-unverified", .step = step } };
                },
            },
            .rollback => switch (relevant) {
                .present => {
                    try self.finish(pending_step, .success, observed.detail, .rolled_back, now_us);
                    return .rolled_back;
                },
                .absent, .partial => {
                    try self.finish(pending_step, .rollback_failed, observed.detail, .failed, now_us);
                    return .{ .refuse = .{ .reason = "rollback-failed-manual-recovery", .step = step } };
                },
                .uncertain, .unknown => {
                    try self.finish(pending_step, .uncertain, observed.detail, null, now_us);
                    return .{ .refuse = .{ .reason = "rollback-unverified", .step = step } };
                },
            },
            else => return error.InvalidMigrationRow,
        }
    }

    pub fn report(self: *Journal, allocator: std.mem.Allocator, blockers: []const []const u8) Error!Report {
        var rows: [max_steps]StepRow = undefined;
        const listed = try self.steps(&rows);
        const owned = try allocator.alloc(ReportStep, listed.len);
        errdefer allocator.free(owned);
        var overall: Outcome = .pending;
        for (listed, 0..) |row, i| {
            owned[i] = .{ .seq = row.seq, .step = row.step, .outcome = row.outcome, .started_us = row.started_us, .finished_us = row.finished_us };
            overall = row.outcome;
        }
        const buffer = try allocator.alloc(u8, max_steps * max_detail_bytes);
        errdefer allocator.free(buffer);
        const details = try self.store.migrationStepDetail(self.run.run_id, .activate_owners, buffer);
        return .{
            .exclusions = .{ .buffer = buffer, .text = details },
            .run_id_hex = std.fmt.bytesToHex(self.run.run_id, .lower),
            .state = self.run.state,
            .steps = owned,
            .truncated = listed.len == max_steps,
            .outcome = overall,
            .observed_protection = .{ .destination = self.last_observation.destination, .source = self.last_observation.source },
            .blockers = blockers,
            .created_us = self.run.created_us,
            .updated_us = self.run.updated_us,
        };
    }
};

pub fn nextStep(step: Step) ?Step {
    return switch (step) {
        .validate_plan => .check_drift,
        .check_drift => .capture_recovery_point,
        .capture_recovery_point => .quiesce_source,
        .quiesce_source => .stage_destination,
        .stage_destination => .activate_owners,
        .activate_owners => .verify_protection,
        .verify_protection => .complete,
        .complete, .rollback => null,
    };
}

pub fn mutates(step: Step) bool {
    return switch (step) {
        .validate_plan, .check_drift, .verify_protection => false,
        .capture_recovery_point, .quiesce_source, .stage_destination, .activate_owners, .complete, .rollback => true,
    };
}

pub const ReportStep = struct {
    seq: u64,
    step: Step,
    outcome: Outcome,
    started_us: i64,
    finished_us: ?i64,
};

pub const ObservedProtection = struct { destination: Protection, source: Protection };

// Does:  Reads the activation's exclusion record: one line per imported ban skipped because this host excludes its address.
pub const Exclusions = struct {
    buffer: []u8,
    text: []const u8,

    pub const Entry = struct { jail: []const u8, address: []const u8, reason: []const u8 };

    pub fn iterator(self: *const Exclusions) Iterator {
        return .{ .lines = std.mem.splitScalar(u8, self.text, '\n') };
    }

    // Holds: The total counts every skipped owner, the listed lines plus those the bounded record could only count.
    pub fn total(self: *const Exclusions) u64 {
        var sum: u64 = 0;
        var it = self.iterator();
        while (it.next()) |_| sum += 1;
        return sum + self.unlisted();
    }

    pub fn unlisted(self: *const Exclusions) u64 {
        var sum: u64 = 0;
        var lines = std.mem.splitScalar(u8, self.text, '\n');
        while (lines.next()) |line| {
            if (!std.mem.startsWith(u8, line, "omitted\t")) continue;
            sum +|= std.fmt.parseInt(u64, line["omitted\t".len..], 10) catch continue;
        }
        return sum;
    }

    pub const Iterator = struct {
        lines: std.mem.SplitIterator(u8, .scalar),

        pub fn next(self: *Iterator) ?Entry {
            while (self.lines.next()) |line| {
                var fields = std.mem.splitScalar(u8, line, '\t');
                if (!std.mem.eql(u8, fields.next() orelse continue, "excluded")) continue;
                const jail = fields.next() orelse continue;
                const address = fields.next() orelse continue;
                const reason = fields.next() orelse continue;
                return .{ .jail = jail, .address = address, .reason = reason };
            }
            return null;
        }
    };
};

pub const Report = struct {
    report_version: u32 = report_version,
    run_id_hex: [64]u8,
    state: State,
    steps: []const ReportStep,
    truncated: bool,
    outcome: Outcome,
    observed_protection: ObservedProtection,
    blockers: []const []const u8,
    created_us: i64,
    updated_us: i64,
    exclusions: Exclusions,

    pub fn deinit(self: *Report, allocator: std.mem.Allocator) void {
        allocator.free(self.steps);
        allocator.free(self.exclusions.buffer);
        self.* = undefined;
    }

    pub fn writeJson(self: *const Report, writer: *std.Io.Writer) !void {
        var out: std.json.Stringify = .{ .writer = writer };
        try out.beginObject();
        try out.objectField("report_version");
        try out.write(self.report_version);
        try out.objectField("run_id");
        try out.write(&self.run_id_hex);
        try out.objectField("state");
        try out.write(@tagName(self.state));
        try out.objectField("outcome");
        try out.write(@tagName(self.outcome));
        try out.objectField("created_us");
        try out.write(self.created_us);
        try out.objectField("updated_us");
        try out.write(self.updated_us);
        try out.objectField("steps");
        try out.beginArray();
        for (self.steps) |step| {
            try out.beginObject();
            try out.objectField("seq");
            try out.write(step.seq);
            try out.objectField("step");
            try out.write(@tagName(step.step));
            try out.objectField("outcome");
            try out.write(@tagName(step.outcome));
            try out.objectField("started_us");
            try out.write(step.started_us);
            try out.objectField("finished_us");
            try out.write(step.finished_us);
            try out.endObject();
        }
        try out.endArray();
        try out.objectField("steps_truncated");
        try out.write(self.truncated);
        try out.objectField("observed_protection");
        try out.beginObject();
        try out.objectField("destination");
        try out.write(@tagName(self.observed_protection.destination));
        try out.objectField("source");
        try out.write(@tagName(self.observed_protection.source));
        try out.endObject();
        try out.objectField("blockers");
        try out.beginArray();
        for (self.blockers) |blocker| try out.write(blocker);
        try out.endArray();
        try out.objectField("skipped_excluded");
        try out.beginObject();
        try out.objectField("total");
        try out.write(self.exclusions.total());
        try out.objectField("entries");
        try out.beginArray();
        var it = self.exclusions.iterator();
        while (it.next()) |entry| try out.write(entry);
        try out.endArray();
        try out.objectField("not_listed");
        try out.write(self.exclusions.unlisted());
        try out.endObject();
        try out.endObject();
    }
};
