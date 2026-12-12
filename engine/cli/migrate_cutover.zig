// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs, reports and rolls back a fail2ban migration cutover as journalled steps, checking standing room before the stop prompt.
// Holds: Staging imports only the hash-checked recovery point, and only while every classified filter and action matches the plan.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const cli = @import("cli");
const durable = @import("../store/store.zig");
const plan_mod = @import("../migration/plan.zig");
const journal = @import("../migration/journal.zig");
const import_mod = @import("../migration/import.zig");
const continuity = @import("../migration/continuity.zig");
const snapshot = @import("../migration/sqlite_snapshot.zig");
const fail2ban_db = @import("../migration/fail2ban_db.zig");
const ban_scope = @import("../ban/scope.zig");
const rule_scope = @import("../firewall/scope.zig");

pub const ExitClass = shared.ExitClass;
pub const Output = enum { json, table };

pub const run_deadline_ns: u64 = 30 * std.time.ns_per_min;
pub const quiesce_window_ns: u64 = 2 * std.time.ns_per_s;
const daemon_timeout_ms: u64 = 30_000;

pub const Options = struct {
    plan_path: []const u8,
    state_file: []const u8,
    staging_dir: []const u8,
    backend: import_mod.Backend,
    socket_path: []const u8,
    run_id: ?[32]u8,
    output: Output,
    source_verified: bool = false,
};

pub fn recoveryPointName(buffer: []u8, run_id: [32]u8) []const u8 {
    const hex = std.fmt.bytesToHex(run_id, .lower);
    return std.fmt.bufPrint(buffer, "recovery-point-{s}.sqlite3", .{hex[0..16]}) catch buffer[0..0];
}

const Context = struct {
    allocator: std.mem.Allocator,
    store: *durable.Store,
    loaded: *plan_mod.Plan,
    options: *const Options,
    run_id: [32]u8,
    started: shared.clock.Timer,
    stderr_buffer: std.Io.Writer.Allocating,
};

pub fn exitFor(outcome: journal.Outcome, state: journal.State) ExitClass {
    return switch (outcome) {
        .success => if (state == .complete or state == .rolled_back) .success else .unavailable,
        .partial => .partial,
        .uncertain => .uncertain,
        .rollback_failed => .partial,
        .pending => .unavailable,
        .incompatible, .validation_failed, .operational_failure => .rejected,
    };
}

pub fn runCutover(allocator: std.mem.Allocator, options: Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitClass {
    var loaded = plan_mod.readPlanFile(allocator, options.plan_path) catch |err| {
        stderr.print("migrate cutover: {s}: {s}\n", .{ options.plan_path, @errorName(err) }) catch {};
        return .usage;
    };
    defer loaded.deinit();
    if (loaded.doc.snapshot == null or loaded.doc.source_db == null) {
        stderr.writeAll("migrate cutover: the plan carries no source database snapshot; rebuild it with --source-db\n") catch {};
        return .rejected;
    }
    if (loaded.doc.blockers.len != 0) {
        stderr.writeAll("migrate cutover: the plan has blockers; resolve them and plan again\n") catch {};
        return .rejected;
    }
    snapshot.verifyStagingDir(options.staging_dir) catch |err| {
        stderr.print("migrate cutover: staging dir {s}: {s}\n", .{ options.staging_dir, @errorName(err) }) catch {};
        return .usage;
    };
    var open_diagnostic: durable.OpenDiagnostic = .{};
    var store = durable.Store.openExistingDetailed(allocator, options.state_file, &open_diagnostic) catch |err| {
        if (open_diagnostic.stage == .file_stat and open_diagnostic.posix_cause == .file_not_found) {
            stderr.writeAll("migrate cutover: the destination state has not been initialised by the daemon; start fail2zig once, stop it, then rerun\n") catch {};
            return .rejected;
        }
        stderr.print("migrate cutover: state {s}: {s}\n", .{ options.state_file, @errorName(err) }) catch {};
        return .usage;
    };
    defer store.close();
    store.configurePageLimit() catch |err| {
        stderr.print("migrate cutover: state {s}: {s}\n", .{ options.state_file, @errorName(err) }) catch {};
        return .usage;
    };
    if (store.schema_version < durable.latest_schema) {
        stderr.writeAll("migrate cutover: the destination state has not been initialised by the daemon; start fail2zig once, stop it, then rerun\n") catch {};
        return .rejected;
    }
    const identity = identityFor(&loaded, options.staging_dir) catch {
        stderr.writeAll("migrate cutover: the plan's snapshot fingerprint is malformed\n") catch {};
        return .usage;
    };
    var run_id: [32]u8 = undefined;
    if (options.run_id) |given| run_id = given else shared.runtime.io().random(&run_id);
    const now = shared.clock.microTimestamp();
    var log = if (options.run_id != null)
        journal.Journal.open(allocator, &store, run_id, identity) catch |err| {
            stderr.print("migrate cutover: run {s}: {s}\n", .{ &std.fmt.bytesToHex(run_id, .lower), @errorName(err) }) catch {};
            return .rejected;
        }
    else
        journal.Journal.create(allocator, &store, run_id, identity, now) catch |err| {
            stderr.print("migrate cutover: cannot record the run: {s}\n", .{@errorName(err)}) catch {};
            return .rejected;
        };
    defer log.deinit();
    var ctx = Context{
        .allocator = allocator,
        .store = &store,
        .loaded = &loaded,
        .options = &options,
        .run_id = run_id,
        .started = shared.clock.Timer.start() catch return .usage,
        .stderr_buffer = .init(allocator),
    };
    defer ctx.stderr_buffer.deinit();
    stderr.print("migrate cutover: run {s}\n", .{&std.fmt.bytesToHex(run_id, .lower)}) catch {};

    var exit: ExitClass = .rejected;
    if (try_pending_rollback(&log)) {
        stderr.writeAll("migrate cutover: a rollback is in progress for this run; continue with `migrate rollback --run-id`\n") catch {};
        return .rejected;
    }
    var iterations: u32 = 0;
    while (iterations < 32) : (iterations += 1) {
        const decision = log.classify(.{ .ctx = &ctx, .observe = observe }, shared.clock.microTimestamp()) catch |err| {
            stderr.print("migrate cutover: journal: {s}\n", .{@errorName(err)}) catch {};
            exit = .uncertain;
            break;
        };
        const step: journal.Step = switch (decision) {
            .complete => {
                exit = .success;
                break;
            },
            .rolled_back => {
                exit = .success;
                break;
            },
            .refuse => |refusal| {
                stderr.print("migrate cutover: refused: {s}\n", .{refusal.reason}) catch {};
                exit = exitFor(lastOutcome(&log), log.state());
                break;
            },
            .rollback_required => |refusal| {
                stderr.print("migrate cutover: rollback required: {s}; restore the recovery point under {s}\n", .{ refusal.reason, options.staging_dir }) catch {};
                exit = .partial;
                break;
            },
            .continue_from => |next| next,
            .repeat_step => |again| again,
        };
        if (ctx.started.read() > run_deadline_ns) {
            stderr.writeAll("migrate cutover: the 30 minute run budget is exhausted; rerun with --run-id\n") catch {};
            exit = if (journal.mutates(step)) .uncertain else .rejected;
            break;
        }
        const control = executeStep(&ctx, &log, step, stderr) catch |err| {
            stderr.print("migrate cutover: {s}: {s}\n", .{ @tagName(step), @errorName(err) }) catch {};
            exit = if (journal.mutates(step)) .uncertain else .rejected;
            break;
        };
        switch (control) {
            .next => {},
            .stop => |class| {
                exit = class;
                break;
            },
        }
    }
    var fresh = journal.Journal.open(allocator, &store, run_id, identity) catch |err| {
        stderr.print("migrate cutover: report: {s}\n", .{@errorName(err)}) catch {};
        return exit;
    };
    defer fresh.deinit();
    var report = fresh.report(allocator, &.{}) catch |err| {
        stderr.print("migrate cutover: report: {s}\n", .{@errorName(err)}) catch {};
        return exit;
    };
    defer report.deinit(allocator);
    writeReport(&report, options.output, stdout) catch {};
    return exit;
}

pub fn runStatus(allocator: std.mem.Allocator, options: Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitClass {
    const run_id = options.run_id orelse {
        stderr.writeAll("error: migrate status requires --run-id <hex>\n") catch {};
        return .usage;
    };
    var loaded = plan_mod.readPlanFile(allocator, options.plan_path) catch |err| {
        stderr.print("migrate status: {s}: {s}\n", .{ options.plan_path, @errorName(err) }) catch {};
        return .usage;
    };
    defer loaded.deinit();
    var store = durable.Store.openReadOnly(allocator, options.state_file) catch |err| {
        stderr.print("migrate status: state {s}: {s}\n", .{ options.state_file, @errorName(err) }) catch {};
        return .usage;
    };
    defer store.close();
    const identity = identityFor(&loaded, options.staging_dir) catch return .usage;
    var log = journal.Journal.open(allocator, &store, run_id, identity) catch |err| {
        stderr.print("migrate status: run {s}: {s}\n", .{ &std.fmt.bytesToHex(run_id, .lower), @errorName(err) }) catch {};
        return .rejected;
    };
    defer log.deinit();
    var report = log.report(allocator, &.{}) catch |err| {
        stderr.print("migrate status: report: {s}\n", .{@errorName(err)}) catch {};
        return .uncertain;
    };
    defer report.deinit(allocator);
    writeReport(&report, options.output, stdout) catch return .usage;
    return exitFor(report.outcome, report.state);
}

fn writeReport(report: *const journal.Report, output: Output, stdout: *std.Io.Writer) !void {
    switch (output) {
        .json => {
            try report.writeJson(stdout);
            try stdout.writeAll("\n");
        },
        .table => {
            try stdout.print(
                "run\t{s}\nstate\t{s}\noutcome\t{s}\ndestination\t{s}\nsource\t{s}\n",
                .{ &report.run_id_hex, @tagName(report.state), @tagName(report.outcome), @tagName(report.observed_protection.destination), @tagName(report.observed_protection.source) },
            );
            for (report.steps) |step| try stdout.print("step\t{d}\t{s}\t{s}\n", .{ step.seq, @tagName(step.step), @tagName(step.outcome) });
            const skipped = report.exclusions.total();
            if (skipped != 0) {
                try stdout.print("skipped_excluded\t{d}\n", .{skipped});
                var it = report.exclusions.iterator();
                while (it.next()) |entry| try stdout.print("skipped\t{s}\t{s}\t{s}\n", .{ entry.jail, entry.address, entry.reason });
                const unlisted = report.exclusions.unlisted();
                if (unlisted != 0) try stdout.print("skipped\tand {d} more\n", .{unlisted});
            }
        },
    }
}

fn lastOutcome(log: *journal.Journal) journal.Outcome {
    var rows: [journal.max_steps]journal.StepRow = undefined;
    const listed = log.steps(&rows) catch return .uncertain;
    if (listed.len == 0) return .pending;
    return listed[listed.len - 1].outcome;
}

fn identityFor(loaded: *const plan_mod.Plan, staging_dir: []const u8) !journal.Identity {
    var source_db_fp: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&source_db_fp, loaded.doc.snapshot.?.recorded_sha256);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update("fail2zig-migration-source-config-v1");
    for (loaded.doc.drift.files) |file| {
        hash.update(file.path);
        hash.update(&[_]u8{0});
        hash.update(file.sha256);
        hash.update("\n");
    }
    var source_cfg_fp: [32]u8 = undefined;
    hash.final(&source_cfg_fp);
    return .{
        .host_id = journal.localHostId(),
        .source_db_fp = source_db_fp,
        .source_cfg_fp = source_cfg_fp,
        .plan_fp = loaded.plan_fp orelse return error.PlanFingerprintMissing,
        .recovery_point = staging_dir,
        .generation = @as([32]u8, @splat(0)),
    };
}

const Control = union(enum) { next, stop: ExitClass };

fn try_pending_rollback(log: *journal.Journal) bool {
    const open = log.pendingStep() catch return false;
    return open != null and open.?.step == .rollback;
}

fn faultAfterIntent(step: journal.Step) void {
    faultNamed(@tagName(step));
}
// Does:  Exits with status 137 (128 + SIGKILL) when F2Z_MIGRATE_FAULT names this point, to rehearse resuming an interrupted run.
fn faultNamed(name: []const u8) void {
    const wanted = sys.getenv("F2Z_MIGRATE_FAULT") orelse return;
    if (std.mem.eql(u8, wanted, name)) std.process.exit(137);
}

fn executeStep(ctx: *Context, log: *journal.Journal, step: journal.Step, stderr: *std.Io.Writer) !Control {
    const now = shared.clock.microTimestamp();
    switch (step) {
        .validate_plan => {
            const pending = try log.begin(step, "", now);
            faultAfterIntent(step);
            var validation = try plan_mod.validate(ctx.allocator, ctx.loaded, .{ .now_us = now, .snapshot_path = ctx.loaded.doc.snapshot.?.path });
            defer validation.deinit();
            if (validation.outcome != .valid) {
                try log.finish(pending, .validation_failed, @tagName(validation.outcome), .failed, shared.clock.microTimestamp());
                for (validation.reasons) |reason| stderr.print("migrate cutover: plan {s}: {s}\n", .{ @tagName(validation.outcome), reason }) catch {};
                stderr.print("migrate cutover: the plan is {s}; plan again\n", .{@tagName(validation.outcome)}) catch {};
                return .{ .stop = .rejected };
            }
            try log.finish(pending, .success, "valid", .validated, shared.clock.microTimestamp());
            return .next;
        },
        .check_drift => {
            const pending = try log.begin(step, "", now);
            faultAfterIntent(step);
            const rows = try continuity.readLogs(ctx.allocator, ctx.loaded.doc.snapshot.?.path);
            defer continuity.freeLogs(ctx.allocator, rows);
            var boundary = try continuity.evaluate(ctx.allocator, .{ .doc = &ctx.loaded.doc, .logs = rows, .cutover_us = now });
            defer boundary.deinit();
            if (boundary.outcome == .blocked) {
                try log.finish(pending, .validation_failed, "continuity blocked", .failed, shared.clock.microTimestamp());
                stderr.writeAll("migrate cutover: source continuity is blocked for the requested mode:\n") catch {};
                continuity.writeBoundaryJson(&boundary, stderr) catch {};
                stderr.writeAll("\n") catch {};
                return .{ .stop = .rejected };
            }
            if (boundary.outcome == .non_lossless) stderr.writeAll("migrate cutover: continuity is not lossless; the accepted replay window applies (see docs/operations/migration-continuity.md)\n") catch {};
            try log.finish(pending, .success, @tagName(boundary.outcome), null, shared.clock.microTimestamp());
            return .next;
        },
        .capture_recovery_point => {
            const pending = try log.begin(step, ctx.options.staging_dir, now);
            faultAfterIntent(step);
            var captured = snapshot.capture(ctx.allocator, ctx.loaded.doc.source_db.?, ctx.options.staging_dir) catch |err| {
                try log.finish(pending, .operational_failure, @errorName(err), null, shared.clock.microTimestamp());
                return err;
            };
            defer captured.deinit(ctx.allocator);
            if (!std.mem.eql(u8, &log.run.source_db_fp, &captured.destination_sha256)) {
                try log.finish(pending, .validation_failed, "source database changed since the plan snapshot", .failed, shared.clock.microTimestamp());
                stderr.writeAll("migrate cutover: the source database changed since the plan was made; plan again\n") catch {};
                return .{ .stop = .rejected };
            }
            var name_buffer: [64]u8 = undefined;
            const name = recoveryPointName(&name_buffer, ctx.run_id);
            const io = shared.runtime.io();
            var dir = try std.Io.Dir.openDirAbsolute(io, ctx.options.staging_dir, .{});
            defer dir.close(io);
            try dir.rename(std.fs.path.basename(captured.destination_path), dir, name, io);
            try log.finish(pending, .success, name, .recovery_point, shared.clock.microTimestamp());
            return .next;
        },
        .quiesce_source => {
            // Why: A refusal before fail2ban is stopped costs a configuration change; one at activation costs protection until rollback.
            if (standingShortfall(ctx, stderr)) |class| return .{ .stop = class };
            const pending = try log.begin(step, "", now);
            faultAfterIntent(step);
            const quiet = try sourceQuiesced(ctx);
            if (!quiet.stopped) {
                try log.finish(pending, .operational_failure, quiet.reason, null, shared.clock.microTimestamp());
                stderr.print("migrate cutover: the source writer is still active ({s}); stop fail2ban and rerun with --run-id\n", .{quiet.reason}) catch {};
                return .{ .stop = .rejected };
            }
            try log.finish(pending, .success, "writer stopped; database stable", .quiesced, shared.clock.microTimestamp());
            return .next;
        },
        .stage_destination => {
            const pending = try log.begin(step, "", now);
            faultAfterIntent(step);
            // Why: The source can accept a final change between capture and shutdown, including a commit in its WAL.
            const stopped_source = sourceFingerprint(ctx) catch |err| {
                try log.finish(pending, .operational_failure, @errorName(err), null, shared.clock.microTimestamp());
                return err;
            };
            if (!std.mem.eql(u8, &log.run.source_db_fp, &stopped_source)) {
                try log.finish(pending, .validation_failed, "source database changed before staging", .failed, shared.clock.microTimestamp());
                stderr.writeAll("migrate cutover: the stopped source database differs from the plan; plan again\n") catch {};
                return .{ .stop = .rejected };
            }
            {
                // Why: A resumed run reaches staging without repeating validate_plan, so filters and actions are checked again here.
                var scratch = std.heap.ArenaAllocator.init(ctx.allocator);
                defer scratch.deinit();
                const changed = try plan_mod.assetDrift(scratch.allocator(), ctx.loaded, ctx.loaded.doc.source_dir);
                if (changed.len != 0) {
                    try log.finish(pending, .validation_failed, "filter or action changed since planning", .failed, shared.clock.microTimestamp());
                    for (changed) |reason| stderr.print("migrate cutover: refused: {s}; the plan's classification is stale, plan again\n", .{reason}) catch {};
                    return .{ .stop = .rejected };
                }
            }
            var name_buffer: [64]u8 = undefined;
            const recovery_path = try std.fs.path.join(ctx.allocator, &.{ ctx.options.staging_dir, recoveryPointName(&name_buffer, ctx.run_id) });
            defer ctx.allocator.free(recovery_path);
            // Why: The recovery point is the copy whose hash matched the plan, so the import reads exactly the bytes that were checked.
            var staging = try import_mod.import(ctx.allocator, .{ .snapshot_path = recovery_path, .document = &ctx.loaded.doc, .backend = ctx.options.backend, .now_us = now });
            defer staging.deinit();
            if (staging.report.blocked()) {
                try log.finish(pending, .validation_failed, "import blockers", .failed, shared.clock.microTimestamp());
                for (staging.report.blockers) |blocker| stderr.print("migrate cutover: import blocker {s}: {s}\n", .{ blocker.group, blocker.reason }) catch {};
                return .{ .stop = .rejected };
            }
            import_mod.stage(ctx.store, ctx.run_id, &staging) catch |err| {
                try log.finish(pending, .operational_failure, @errorName(err), null, shared.clock.microTimestamp());
                return err;
            };
            var detail: [128]u8 = undefined;
            const text = std.fmt.bufPrint(
                &detail,
                "owners={d} history={d} expired={d} deduplicated={d}",
                .{ staging.report.imported_owners, staging.report.imported_history, staging.report.skipped_expired, staging.report.double_count_avoided },
            ) catch "staged";
            try log.finish(pending, .success, text, .staged, shared.clock.microTimestamp());
            return .next;
        },
        .activate_owners, .verify_protection, .complete => return activateThroughDaemon(ctx, stderr),
        .rollback => {
            stderr.writeAll("migrate cutover: this run is being rolled back; use `fail2zig migrate rollback --run-id`\n") catch {};
            return .{ .stop = .rejected };
        },
    }
}

fn activateThroughDaemon(ctx: *Context, stderr: *std.Io.Writer) !Control {
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    ctx.stderr_buffer.clearRetainingCapacity();
    const hex = std.fmt.bytesToHex(ctx.run_id, .lower);
    const code = cli.doAdmin(
        ctx.allocator,
        .{ .socket_path = ctx.options.socket_path, .timeout_ms = 30_000, .output = .json, .color = false },
        &out.writer,
        &ctx.stderr_buffer.writer,
        .{ .kind = "migration_activate", .run_id = &hex },
    );
    switch (code) {
        .connection_failed => {
            stderr.print(
                "migrate cutover: staged; the daemon at {s} is not reachable. Start fail2zig, then rerun: fail2zig migrate cutover --run-id {s} ...\n",
                .{ ctx.options.socket_path, &hex },
            ) catch {};
            return .{ .stop = .unavailable };
        },
        .client_error => {
            stderr.print("migrate cutover: activation request failed: {s}\n", .{ctx.stderr_buffer.written()}) catch {};
            return .{ .stop = .uncertain };
        },
        else => {},
    }
    const Outcome = struct { outcome: []const u8, reasons: []const []const u8 = &.{} };
    const parsed = std.json.parseFromSlice(Outcome, ctx.allocator, out.written(), .{ .ignore_unknown_fields = true }) catch {
        stderr.print("migrate cutover: unreadable activation response: {s}\n", .{out.written()}) catch {};
        return .{ .stop = .uncertain };
    };
    defer parsed.deinit();
    for (parsed.value.reasons) |reason| stderr.print("migrate cutover: daemon: {s}\n", .{reason}) catch {};
    if (std.mem.eql(u8, parsed.value.outcome, "applied")) {
        const run = (try ctx.store.migrationRun(ctx.allocator, ctx.run_id)) orelse return .{ .stop = .uncertain };
        defer ctx.allocator.free(run.recovery_point);
        return .{ .stop = if (run.state == .complete) .success else .uncertain };
    }
    if (std.mem.eql(u8, parsed.value.outcome, "partial")) return .{ .stop = .partial };
    if (std.mem.eql(u8, parsed.value.outcome, "uncertain")) return .{ .stop = .uncertain };
    return .{ .stop = .rejected };
}

// Does:  Counts the distinct scopes of the staging's permanent owners: the standing entries activation needs before exclusions.
pub fn permanentScopes(allocator: std.mem.Allocator, staging: *const import_mod.Staging) error{OutOfMemory}!u64 {
    const Key = @FieldType(import_mod.StagedOwner, "encoded");
    var keys = std.ArrayListUnmanaged(Key).empty;
    defer keys.deinit(allocator);
    for (staging.owners) |owner| if (owner.lease_kind == .permanent) try keys.append(allocator, owner.encoded);
    std.mem.sort(Key, keys.items, {}, struct {
        fn less(_: void, a: Key, b: Key) bool {
            return std.mem.order(u8, &a, &b) == .lt;
        }
    }.less);
    var distinct: u64 = 0;
    for (keys.items, 0..) |key, index| distinct += @intFromBool(index == 0 or !std.mem.eql(u8, &keys.items[index - 1], &key));
    return distinct;
}

// Does:  Refuses the cutover before the stop prompt when the recovery point's permanent bans need standing the daemon cannot give.
// Holds: Reads only and journals nothing, so a rerun with the same run id checks again once room is made.
fn standingShortfall(ctx: *Context, stderr: *std.Io.Writer) ?ExitClass {
    const hex = std.fmt.bytesToHex(ctx.run_id, .lower);
    const permanent = permanent: {
        var name_buffer: [64]u8 = undefined;
        const recovery_path = std.fs.path.join(ctx.allocator, &.{ ctx.options.staging_dir, recoveryPointName(&name_buffer, ctx.run_id) }) catch |err| {
            stderr.print("migrate cutover: cannot count the permanent bans: {s}\n", .{@errorName(err)}) catch {};
            return .rejected;
        };
        defer ctx.allocator.free(recovery_path);
        var staging = import_mod.import(ctx.allocator, .{ .snapshot_path = recovery_path, .document = &ctx.loaded.doc, .backend = ctx.options.backend, .now_us = shared.clock.microTimestamp() }) catch |err| {
            stderr.print("migrate cutover: cannot count the permanent bans: {s}\n", .{@errorName(err)}) catch {};
            return .rejected;
        };
        defer staging.deinit();
        break :permanent permanentScopes(ctx.allocator, &staging) catch {
            stderr.writeAll("migrate cutover: cannot count the permanent bans: OutOfMemory\n") catch {};
            return .rejected;
        };
    };
    if (permanent == 0) return null;
    var diag: cli.socket.DiagBuf = .{};
    var client = cli.socket.connect(ctx.allocator, ctx.options.socket_path, daemon_timeout_ms, &diag) catch {
        stderr.print(
            "migrate cutover: {d} imported permanent bans need standing entries, and the daemon at {s} is not reachable to check the room ({s}); start fail2zig, then rerun with --run-id {s}\n",
            .{ permanent, ctx.options.socket_path, diag.message(), &hex },
        ) catch {};
        return .unavailable;
    };
    defer client.close();
    const response = client.sendCommand(.{ .status = {} }) catch {
        stderr.print("migrate cutover: cannot read the standing room from the daemon: {s}\n", .{client.errorMessage()}) catch {};
        return .unavailable;
    };
    defer response.deinit(ctx.allocator);
    const payload = switch (response) {
        .ok => |ok| ok.payload,
        .err => |failure| {
            stderr.print("migrate cutover: cannot read the standing room from the daemon: {s}\n", .{failure.message}) catch {};
            return .rejected;
        },
    };
    const Status = struct { standing: struct { available: bool, entries: ?u64, ceiling: u64 } };
    const status = std.json.parseFromSlice(Status, ctx.allocator, payload, .{ .ignore_unknown_fields = true }) catch {
        stderr.writeAll("migrate cutover: the daemon's status carries no standing entries, availability and ceiling\n") catch {};
        return .rejected;
    };
    defer status.deinit();
    const room = status.value.standing;
    if (!room.available) {
        stderr.print(
            "migrate cutover: refused before fail2ban is stopped: standing unavailable: ipset is not installed; {d} imported permanent bans need standing; install ipset, restart fail2zig, then rerun with --run-id {s}\n",
            .{ permanent, &hex },
        ) catch {};
        return .rejected;
    }
    const entries = room.entries orelse {
        stderr.print("migrate cutover: the daemon has not counted its standing entries yet; rerun with --run-id {s}\n", .{&hex}) catch {};
        return .unavailable;
    };
    if (entries +| permanent <= room.ceiling) return null;
    stderr.print(
        "migrate cutover: refused before fail2ban is stopped: standing ceiling reached: {d} of {d} entries; raise standing_ceiling; {d} imported permanent bans need standing before exclusions, {d} more than there is room for; reload fail2zig, then rerun with --run-id {s}\n",
        .{ entries, room.ceiling, permanent, entries +| permanent - room.ceiling, &hex },
    ) catch {};
    return .rejected;
}

const Quiesce = struct { stopped: bool, reason: []const u8 };

fn sourceQuiesced(ctx: *Context) !Quiesce {
    const socket_path = ctx.loaded.doc.drift.runtime_socket;
    if (socket_path.len != 0) {
        if (std.Io.Dir.cwd().statFile(shared.runtime.io(), socket_path, .{})) |_| {
            return .{ .stopped = false, .reason = "control socket present" };
        } else |err| if (err != error.FileNotFound) return .{ .stopped = false, .reason = "control socket unreadable" };
    }
    if (try processRunning("fail2ban-server")) return .{ .stopped = false, .reason = "fail2ban-server process present" };
    const first = try std.Io.Dir.cwd().statFile(shared.runtime.io(), ctx.loaded.doc.source_db.?, .{});
    shared.clock.sleep(quiesce_window_ns);
    const second = try std.Io.Dir.cwd().statFile(shared.runtime.io(), ctx.loaded.doc.source_db.?, .{});
    if (first.size != second.size or first.mtime.nanoseconds != second.mtime.nanoseconds) return .{ .stopped = false, .reason = "source database still changing" };
    return .{ .stopped = true, .reason = "" };
}

fn processRunning(comm: []const u8) !bool {
    const io = shared.runtime.io();
    var proc = std.Io.Dir.openDirAbsolute(io, "/proc", .{ .iterate = true }) catch return false;
    defer proc.close(io);
    var it = proc.iterate();
    var seen: u32 = 0;
    while (try it.next(io)) |entry| {
        seen += 1;
        if (seen > 65536) break;
        if (entry.kind != .directory or entry.name.len == 0 or !std.ascii.isDigit(entry.name[0])) continue;
        var path_buffer: [64]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buffer, "/proc/{s}/comm", .{entry.name}) catch continue;
        var name_buffer: [64]u8 = undefined;
        const name = std.Io.Dir.cwd().readFile(io, path, &name_buffer) catch continue;
        if (std.mem.eql(u8, std.mem.trimEnd(u8, name, "\n"), comm)) return true;
    }
    return false;
}

fn observe(raw: ?*anyopaque, step: journal.Step, _: *const durable.Store.MigrationRun, staged: journal.StagedCounts) anyerror!journal.Observation {
    const ctx: *Context = @ptrCast(@alignCast(raw.?));
    switch (step) {
        .quiesce_source => {
            const quiet = try sourceQuiesced(ctx);
            return .{ .source = if (quiet.stopped) .present else .unknown, .detail = quiet.reason };
        },
        .activate_owners, .verify_protection, .complete => {
            const scopes = try ctx.allocator.alloc(durable.ban_records.Scope, 4096);
            defer ctx.allocator.free(scopes);
            const report = try ctx.store.migrationActivatedScopes(ctx.run_id, shared.clock.microTimestamp(), scopes);
            const found = report.found + report.standing;
            const destination: journal.Protection = if (report.expected == 0)
                (if (staged.owners == 0) .present else .absent)
            else if (found == report.expected) .present else if (found == 0) .absent else .partial;
            return .{ .destination = destination };
        },
        .rollback => return .{ .source = .unknown },
        else => return .{},
    }
}

pub fn runRollback(allocator: std.mem.Allocator, options: Options, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitClass {
    const run_id = options.run_id orelse {
        stderr.writeAll("error: migrate rollback requires --run-id <hex>\n") catch {};
        return .usage;
    };
    var loaded = plan_mod.readPlanFile(allocator, options.plan_path) catch |err| {
        stderr.print("migrate rollback: {s}: {s}\n", .{ options.plan_path, @errorName(err) }) catch {};
        return .usage;
    };
    defer loaded.deinit();
    if (loaded.doc.snapshot == null or loaded.doc.source_db == null) {
        stderr.writeAll("migrate rollback: the plan carries no source database snapshot\n") catch {};
        return .rejected;
    }
    snapshot.verifyStagingDir(options.staging_dir) catch |err| {
        stderr.print("migrate rollback: staging dir {s}: {s}\n", .{ options.staging_dir, @errorName(err) }) catch {};
        return .usage;
    };
    var store = durable.Store.openExisting(allocator, options.state_file) catch |err| {
        stderr.print("migrate rollback: state {s}: {s}\n", .{ options.state_file, @errorName(err) }) catch {};
        return .usage;
    };
    defer store.close();
    store.configurePageLimit() catch |err| {
        stderr.print("migrate rollback: state {s}: {s}\n", .{ options.state_file, @errorName(err) }) catch {};
        return .usage;
    };
    const identity = identityFor(&loaded, options.staging_dir) catch return .usage;
    var log = journal.Journal.open(allocator, &store, run_id, identity) catch |err| {
        stderr.print("migrate rollback: run {s}: {s}\n", .{ &std.fmt.bytesToHex(run_id, .lower), @errorName(err) }) catch {};
        return .rejected;
    };
    defer log.deinit();
    var ctx = Context{
        .allocator = allocator,
        .store = &store,
        .loaded = &loaded,
        .options = &options,
        .run_id = run_id,
        .started = shared.clock.Timer.start() catch return .usage,
        .stderr_buffer = .init(allocator),
    };
    defer ctx.stderr_buffer.deinit();
    const exit = rollbackPhases(&ctx, &log, stderr) catch |err| {
        stderr.print("migrate rollback: {s}; the journal step stays open, inspect and rerun\n", .{@errorName(err)}) catch {};
        return .uncertain;
    };
    var fresh = journal.Journal.open(allocator, &store, run_id, identity) catch return exit;
    defer fresh.deinit();
    var report = fresh.report(allocator, &.{}) catch return exit;
    defer report.deinit(allocator);
    writeReport(&report, options.output, stdout) catch {};
    return exit;
}

const RestorePaths = struct {
    source: []const u8,
    derived: []u8,
    kept: []u8,
    marker: []u8,
    // Why: The restored hash is synced into owner-only staging beside the marker before the swap, so resume needs no store write mid-swap.
    record: []u8,
    fn init(ctx: *Context) !RestorePaths {
        const source = ctx.loaded.doc.source_db.?;
        const source_dir = std.fs.path.dirname(source) orelse ".";
        const base = std.fs.path.basename(source);
        var name_buffer: [64]u8 = undefined;
        const recovery = recoveryPointName(&name_buffer, ctx.run_id);
        // Why: Bytes 15 to 31 are the 16 hex characters that follow the recovery-point- prefix.
        const tag = recovery[15..31];
        return .{
            .source = source,
            .derived = try std.fmt.allocPrint(ctx.allocator, "{s}/.{s}.f2z-restore", .{ source_dir, base }),
            .kept = try std.fmt.allocPrint(ctx.allocator, "{s}.pre-rollback-{s}", .{ source, tag }),
            .marker = try std.fmt.allocPrint(ctx.allocator, "{s}/restored-{s}", .{ ctx.options.staging_dir, tag }),
            .record = try std.fmt.allocPrint(ctx.allocator, "{s}/restoring-{s}", .{ ctx.options.staging_dir, tag }),
        };
    }
    fn deinit(self: *RestorePaths, allocator: std.mem.Allocator) void {
        allocator.free(self.derived);
        allocator.free(self.kept);
        allocator.free(self.marker);
        allocator.free(self.record);
    }
    // Holds: Only FileNotFound reads as absent; any other failure to look is returned, so it never becomes evidence of a missing file.
    fn exists(path: []const u8) !bool {
        std.Io.Dir.accessAbsolute(shared.runtime.io(), path, .{}) catch |err| switch (err) {
            error.FileNotFound => return false,
            else => return err,
        };
        return true;
    }
};

// Does:  Refuses a resume whose rollback file could not be looked up, leaving the step open and recording nothing.
fn lookupFailed(path: []const u8, err: anyerror, stderr: *std.Io.Writer) ExitClass {
    stderr.print("migrate rollback: cannot look up {s}: {s}; the step stays open and nothing was recorded, fix access and rerun\n", .{ path, @errorName(err) }) catch {};
    return .rejected;
}

fn rollbackPhases(ctx: *Context, log: *journal.Journal, stderr: *std.Io.Writer) !ExitClass {
    const now = shared.clock.microTimestamp();
    var expected: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&expected, ctx.loaded.doc.snapshot.?.recorded_sha256);
    var paths = try RestorePaths.init(ctx);
    defer paths.deinit(ctx.allocator);
    if (try log.pendingStep()) |open| {
        if (open.step != .rollback) {
            stderr.print("migrate rollback: step {s} is still open; resume `migrate cutover --run-id` first\n", .{@tagName(open.step)}) catch {};
            return .rejected;
        }
        // Why: The marker is written only after the swap completes, so its presence means the source is already restored.
        const marker_present = RestorePaths.exists(paths.marker) catch |err| return lookupFailed(paths.marker, err, stderr);
        if (marker_present) {
            // Why: A run interrupted after the marker but before this flag would otherwise leave carried-back deltas unmarked.
            try ctx.store.markMigrationDeltasApplied(ctx.run_id);
            return releaseDestination(ctx, log, open, stderr);
        }
        return resumeRestore(ctx, log, open, expected, &paths, stderr);
    }
    switch (log.state()) {
        .complete, .activating => {},
        .rolled_back => {
            stderr.writeAll("migrate rollback: this run is already rolled back\n") catch {};
            return .success;
        },
        else => {
            stderr.print("migrate rollback: run is {s}; only an activated run needs rollback (a staged run is discarded by not activating it)\n", .{@tagName(log.state())}) catch {};
            return .rejected;
        },
    }
    const step = try log.begin(.rollback, "restore-source", now);
    faultNamed("rollback");
    return restoreSource(ctx, log, step, expected, &paths, stderr);
}

fn resumeRestore(ctx: *Context, log: *journal.Journal, step: journal.Pending, expected: [32]u8, paths: *RestorePaths, stderr: *std.Io.Writer) !ExitClass {
    const source_present = RestorePaths.exists(paths.source) catch |err| return lookupFailed(paths.source, err, stderr);
    if (!source_present) {
        const derived_present = RestorePaths.exists(paths.derived) catch |err| return lookupFailed(paths.derived, err, stderr);
        if (derived_present) {
            const derived_sha = try snapshot.sha256File(paths.derived);
            try finishSwap(ctx, paths);
            try writeDigest(paths.marker, derived_sha);
            try ctx.store.markMigrationDeltasApplied(ctx.run_id);
            stderr.print(
                "migrate rollback: completed the interrupted swap; source restored at {s}. Start the source service, verify it protects, then rerun with --source-verified\n",
                .{paths.source},
            ) catch {};
            return .unavailable;
        }
        const kept_present = RestorePaths.exists(paths.kept) catch |err| return lookupFailed(paths.kept, err, stderr);
        if (kept_present) {
            try moveDatabase(ctx.allocator, paths.kept, paths.source);
            try syncDirectory(std.fs.path.dirname(paths.source) orelse ".");
            return restoreSource(ctx, log, step, expected, paths, stderr);
        }
        try log.finish(step, .rollback_failed, "source missing with no derived or kept file", .failed, shared.clock.microTimestamp());
        stderr.print(
            "migrate rollback: {s} is missing and neither the derived nor the kept copy exists; restore the recovery point by hand and release the destination manually\n",
            .{paths.source},
        ) catch {};
        return .partial;
    }
    // Why: An absent or malformed record cannot prove the swap, so the run falls through to the snapshot check and its refusal.
    const recorded: ?[32]u8 = readDigest(paths.record) catch |err| switch (err) {
        error.FileNotFound, error.MalformedDigest => null,
        else => return lookupFailed(paths.record, err, stderr),
    };
    if (recorded) |restored| {
        const raw = snapshot.sha256File(paths.source) catch |err| {
            stderr.print("migrate rollback: cannot hash {s}: {s}; the step stays open, nothing is released\n", .{ paths.source, @errorName(err) }) catch {};
            return .uncertain;
        };
        if (std.mem.eql(u8, &raw, &restored)) {
            try writeDigest(paths.marker, restored);
            try ctx.store.markMigrationDeltasApplied(ctx.run_id);
            stderr.print("migrate rollback: {s} already holds the restored database; the interrupted swap is recorded as complete\n", .{paths.source}) catch {};
            return releaseDestination(ctx, log, step, stderr);
        }
    }
    const current = sourceFingerprint(ctx) catch |err| {
        stderr.print("migrate rollback: cannot fingerprint {s}: {s}; the step stays open, nothing is released\n", .{ paths.source, @errorName(err) }) catch {};
        return .uncertain;
    };
    if (std.mem.eql(u8, &current, &expected)) return restoreSource(ctx, log, step, expected, paths, stderr);
    try log.finish(step, .rollback_failed, "source changed without a completed restore", .failed, shared.clock.microTimestamp());
    stderr.print("migrate rollback: {s} differs from the snapshot but no restore completed; inspect it and the kept/derived copies before restoring by hand\n", .{paths.source}) catch {};
    return .partial;
}

fn restoreSource(ctx: *Context, log: *journal.Journal, step: journal.Pending, expected: [32]u8, paths: *RestorePaths, stderr: *std.Io.Writer) !ExitClass {
    const now = shared.clock.microTimestamp();
    var name_buffer: [64]u8 = undefined;
    const recovery_name = recoveryPointName(&name_buffer, ctx.run_id);
    const recovery_path = try std.fs.path.join(ctx.allocator, &.{ ctx.options.staging_dir, recovery_name });
    defer ctx.allocator.free(recovery_path);
    const recovery_sha = snapshot.sha256File(recovery_path) catch |err| {
        try log.finish(step, .operational_failure, "recovery point unreadable", null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: recovery point {s}: {s}; fix access and rerun\n", .{ recovery_path, @errorName(err) }) catch {};
        return .rejected;
    };
    if (!std.mem.eql(u8, &recovery_sha, &expected)) {
        try log.finish(step, .rollback_failed, "recovery point fingerprint mismatch", .failed, shared.clock.microTimestamp());
        stderr.writeAll("migrate rollback: the recovery point does not match the plan's snapshot; do not restore from it\n") catch {};
        return .partial;
    }
    const source_sha = sourceFingerprint(ctx) catch |err| {
        try log.finish(step, .operational_failure, "source unreadable", null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: source {s}: {s}; fix access and rerun\n", .{ paths.source, @errorName(err) }) catch {};
        return .rejected;
    };
    if (!std.mem.eql(u8, &source_sha, &expected)) {
        try log.finish(step, .rollback_failed, "source changed since quiescence", .failed, shared.clock.microTimestamp());
        stderr.print(
            "migrate rollback: {s} changed since the cutover quiesced it; nothing was written. Inspect it, then restore {s} by hand if that is what you want\n",
            .{ paths.source, recovery_path },
        ) catch {};
        return .partial;
    }
    if (ctx.loaded.doc.selection.len > 64) {
        try log.finish(step, .operational_failure, "more than 64 selected groups", null, shared.clock.microTimestamp());
        stderr.writeAll("migrate rollback: more than 64 selected groups is outside the supported rollback bound\n") catch {};
        return .rejected;
    }
    var jail_names: [64][]const u8 = undefined;
    for (ctx.loaded.doc.selection, 0..) |group, i| jail_names[i] = group;
    const deltas = try ctx.allocator.alloc(durable.Store.MigrationDelta, 4096);
    defer ctx.allocator.free(deltas);
    const delta_count = ctx.store.planMigrationDeltas(ctx.run_id, jail_names[0..ctx.loaded.doc.selection.len], now, deltas) catch |err| {
        try log.finish(step, .operational_failure, @errorName(err), null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: delta computation: {s} (the 4096-delta bound or storage); nothing was written\n", .{@errorName(err)}) catch {};
        return .rejected;
    };
    try ctx.store.recordMigrationDeltas(ctx.run_id, deltas[0..delta_count], false, now);
    const io = shared.runtime.io();
    const original = std.Io.Dir.openFileAbsolute(io, paths.source, .{}) catch |err| {
        try log.finish(step, .operational_failure, "source unreadable", null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: source {s}: {s}\n", .{ paths.source, @errorName(err) }) catch {};
        return .rejected;
    };
    const original_stat = try sys.fstat(original.handle);
    original.close(io);
    // Why: The copy stays owner-only until it takes the source's owner and mode once the deltas are written.
    std.Io.Dir.copyFileAbsolute(recovery_path, paths.derived, io, .{ .permissions = .fromMode(0o600) }) catch |err| {
        try log.finish(step, .operational_failure, "derived database not written", null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: cannot write {s}: {s}; free space or fix access and rerun\n", .{ paths.derived, @errorName(err) }) catch {};
        return .rejected;
    };
    var applied: usize = 0;
    var unsupported: usize = 0;
    {
        var derived_z: [std.fs.max_path_bytes]u8 = undefined;
        const path_z = std.fmt.bufPrintSentinel(&derived_z, "{s}", .{paths.derived}, 0) catch return error.PathTooLong;
        var conn = try fail2ban_db.Connection.open(path_z, fail2ban_db.open_flags.readwrite);
        defer conn.close();
        for (deltas[0..delta_count]) |delta| {
            switch (delta.carry_back) {
                .unsupported => {
                    unsupported += 1;
                    var text: [64]u8 = undefined;
                    const scope = try rule_scope.decode(&delta.scope);
                    stderr.print(
                        "migrate rollback: unsupported delta not carried back: jail {s} scope {s} (protocol/port restricted); re-create it on the source by hand\n",
                        .{ delta.jailName(), try scopeText(&text, scope) },
                    ) catch {};
                },
                .expired, .mapped => {
                    try carryBack(conn, delta, now);
                    applied += 1;
                },
            }
        }
    }
    {
        const derived_file = try std.Io.Dir.openFileAbsolute(io, paths.derived, .{});
        defer derived_file.close(io);
        // Why: The derived database reaches disk before the rename below makes it the source.
        try derived_file.sync(io);
        try derived_file.setOwner(io, original_stat.uid, original_stat.gid);
        try derived_file.setPermissions(io, .fromMode(@intCast(original_stat.mode & 0o7777)));
    }
    const derived_sha = try snapshot.sha256File(paths.derived);
    faultNamed("rollback_derived");
    const recheck = try sourceFingerprint(ctx);
    if (!std.mem.eql(u8, &recheck, &expected)) {
        std.Io.Dir.deleteFileAbsolute(io, paths.derived) catch {};
        try log.finish(step, .rollback_failed, "source changed during restore", .failed, shared.clock.microTimestamp());
        stderr.writeAll("migrate rollback: the source changed while the restore was prepared; nothing replaced\n") catch {};
        return .partial;
    }
    // Why: The source has not moved yet, so a failed record write is a preparation failure and a rerun classifies the source as unchanged.
    writeDigest(paths.record, derived_sha) catch |err| {
        stderr.print("migrate rollback: cannot record the restored hash in {s}: {s}; the source was not moved and the step stays open, free space or fix access and rerun\n", .{ paths.record, @errorName(err) }) catch {};
        return .rejected;
    };
    try moveDatabase(ctx.allocator, paths.source, paths.kept);
    faultNamed("rollback_swap");
    finishSwap(ctx, paths) catch |err| {
        moveDatabase(ctx.allocator, paths.kept, paths.source) catch {};
        try log.finish(step, .operational_failure, "restore rename failed", null, shared.clock.microTimestamp());
        stderr.print("migrate rollback: rename into place failed: {s}; the original is back at {s}, rerun after fixing the directory\n", .{ @errorName(err), paths.source }) catch {};
        return .rejected;
    };
    faultNamed("rollback_marker");
    try writeDigest(paths.marker, derived_sha);
    try ctx.store.markMigrationDeltasApplied(ctx.run_id);
    stderr.print(
        "migrate rollback: source database restored at {s} (previous kept at {s}); {d} deltas carried back, {d} unsupported. Start the source service, verify it protects, then run: fail2zig migrate rollback --run-id {s} --source-verified ...\n",
        .{ paths.source, paths.kept, applied, unsupported, &std.fmt.bytesToHex(ctx.run_id, .lower) },
    ) catch {};
    if (ctx.options.source_verified) stderr.writeAll("migrate rollback: --source-verified applies to the release invocation only; the source service was just restored and cannot be attested yet\n") catch {};
    return .unavailable;
}

fn finishSwap(ctx: *Context, paths: *RestorePaths) !void {
    _ = ctx;
    try std.Io.Dir.renameAbsolute(paths.derived, paths.source, shared.runtime.io());
    try syncDirectory(std.fs.path.dirname(paths.source) orelse ".");
}

// Why: A rename or a new entry is durable only once its directory is fsynced (fsync(2)).
fn syncDirectory(dir_path: []const u8) !void {
    const fd = try sys.open(dir_path, .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
    defer sys.close(fd);
    const rc = std.os.linux.fsync(fd);
    if (sys.linuxErrno(rc) != .SUCCESS) return error.DirectorySyncFailed;
}

fn moveDatabase(allocator: std.mem.Allocator, from: []const u8, to: []const u8) !void {
    try std.Io.Dir.renameAbsolute(from, to, shared.runtime.io());
    // Why: In WAL mode SQLite keeps uncheckpointed transactions in -wal and its index in -shm beside the database (sqlite.org/wal.html).
    inline for (.{ "-wal", "-shm" }) |suffix| {
        const from_side = try std.fmt.allocPrint(allocator, "{s}{s}", .{ from, suffix });
        defer allocator.free(from_side);
        const to_side = try std.fmt.allocPrint(allocator, "{s}{s}", .{ to, suffix });
        defer allocator.free(to_side);
        std.Io.Dir.renameAbsolute(from_side, to_side, shared.runtime.io()) catch |err| if (err != error.FileNotFound) return err;
    }
}

// Holds: The file and its directory entry are both synced before this returns.
fn writeDigest(path: []const u8, digest: [32]u8) !void {
    const io = shared.runtime.io();
    {
        var file = try std.Io.Dir.createFileAbsolute(io, path, .{ .permissions = .fromMode(0o600) });
        defer file.close(io);
        try file.writeStreamingAll(io, &std.fmt.bytesToHex(digest, .lower));
        try file.sync(io);
    }
    try syncDirectory(std.fs.path.dirname(path) orelse ".");
}

fn readDigest(path: []const u8) ![32]u8 {
    var buffer: [65]u8 = undefined;
    const text = try std.Io.Dir.cwd().readFile(shared.runtime.io(), path, &buffer);
    if (text.len != 64) return error.MalformedDigest;
    var digest: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&digest, text) catch return error.MalformedDigest;
    return digest;
}

fn releaseDestination(ctx: *Context, log: *journal.Journal, step: journal.Pending, stderr: *std.Io.Writer) !ExitClass {
    if (!ctx.options.source_verified) {
        stderr.writeAll("migrate rollback: the source is restored but destination ownership is still held; rerun with --source-verified once the source service protects again\n") catch {};
        return .unavailable;
    }
    const socket_path = ctx.loaded.doc.drift.runtime_socket;
    if (socket_path.len != 0) {
        _ = std.Io.Dir.cwd().statFile(shared.runtime.io(), socket_path, .{}) catch {
            stderr.print("migrate rollback: the source control socket {s} is absent; start the source service before releasing the destination\n", .{socket_path}) catch {};
            return .unavailable;
        };
    }
    if (!try processRunning("fail2ban-server")) {
        stderr.writeAll("migrate rollback: no fail2ban-server process is running; a stale socket is not a running service\n") catch {};
        return .unavailable;
    }
    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer out.deinit();
    const hex = std.fmt.bytesToHex(ctx.run_id, .lower);
    const code = cli.doAdmin(
        ctx.allocator,
        .{ .socket_path = ctx.options.socket_path, .timeout_ms = 30_000, .output = .json, .color = false },
        &out.writer,
        &ctx.stderr_buffer.writer,
        .{ .kind = "migration_rollback", .run_id = &hex },
    );
    switch (code) {
        .connection_failed => {
            stderr.print("migrate rollback: the daemon at {s} is not reachable; start it and rerun with --run-id {s} --source-verified\n", .{ ctx.options.socket_path, &hex }) catch {};
            return .unavailable;
        },
        .client_error => {
            stderr.print("migrate rollback: release request not accepted: {s}; nothing changed, rerun once resolved\n", .{ctx.stderr_buffer.written()}) catch {};
            return .unavailable;
        },
        else => {},
    }
    const Outcome = struct { outcome: []const u8, reasons: []const []const u8 = &.{} };
    const parsed = std.json.parseFromSlice(Outcome, ctx.allocator, out.written(), .{ .ignore_unknown_fields = true }) catch {
        stderr.print("migrate rollback: unreadable release response: {s}; the step stays open\n", .{out.written()}) catch {};
        return .uncertain;
    };
    defer parsed.deinit();
    for (parsed.value.reasons) |reason| stderr.print("migrate rollback: daemon: {s}\n", .{reason}) catch {};
    if (std.mem.eql(u8, parsed.value.outcome, "applied")) {
        try log.finish(step, .success, "destination released", .rolled_back, shared.clock.microTimestamp());
        return .success;
    }
    if (std.mem.eql(u8, parsed.value.outcome, "partial")) {
        stderr.writeAll("migrate rollback: the release is partial; the step stays open, rerun with --source-verified\n") catch {};
        return .partial;
    }
    if (std.mem.eql(u8, parsed.value.outcome, "uncertain")) {
        stderr.writeAll("migrate rollback: the release is uncertain; inspect the daemon, then rerun with --source-verified\n") catch {};
        return .uncertain;
    }
    for (parsed.value.reasons) |reason| if (std.mem.indexOf(u8, reason, "PersistenceUnavailable") != null) {
        stderr.writeAll("migrate rollback: the daemon's storage is not healthy right now; nothing changed, rerun with --source-verified once `status` reports healthy\n") catch {};
        return .unavailable;
    };
    stderr.writeAll("migrate rollback: the daemon refused the release; the step stays open\n") catch {};
    return .rejected;
}

fn sourceFingerprint(ctx: *Context) ![32]u8 {
    var captured = try snapshot.capture(ctx.allocator, ctx.loaded.doc.source_db.?, ctx.options.staging_dir);
    defer captured.deinit(ctx.allocator);
    std.Io.Dir.deleteFileAbsolute(shared.runtime.io(), captured.destination_path) catch {};
    return captured.destination_sha256;
}

fn carryBack(conn: fail2ban_db.Connection, delta: durable.Store.MigrationDelta, now_us: i64) !void {
    const scope = try rule_scope.decode(&delta.scope);
    var ip_buffer: [64]u8 = undefined;
    const ip = try scopeText(&ip_buffer, scope);
    switch (delta.kind) {
        .unban, .conflict => {
            var stmt = try conn.prepare("DELETE FROM bips WHERE jail=?1 AND ip=?2");
            defer stmt.finalize();
            try stmt.bindText(1, delta.jailName());
            try stmt.bindText(2, ip);
            _ = try stmt.step();
        },
        .ban => {
            const timeofban = @divFloor(delta.decided_us, std.time.us_per_s);
            // Why: Lease kind 2 is permanent, and bantime -1 is the value the import reads back as a permanent ban.
            const bantime: i64 = if (delta.lease_kind == 2) -1 else @max(1, @divFloor((delta.deadline_us orelse now_us) - delta.decided_us, std.time.us_per_s));
            // Why: bans keeps one row per ban while bips keeps one per address and jail (its primary key), hence INSERT OR REPLACE.
            inline for (.{ "INSERT INTO bans(jail, ip, timeofban, bantime, bancount, data) VALUES(?1, ?2, ?3, ?4, 1, NULL)", "INSERT OR REPLACE INTO bips(jail, ip, timeofban, bantime, bancount, data) VALUES(?1, ?2, ?3, ?4, 1, NULL)" }) |sql| {
                var stmt = try conn.prepare(sql);
                defer stmt.finalize();
                try stmt.bindText(1, delta.jailName());
                try stmt.bindText(2, ip);
                try stmt.bindInt64(3, timeofban);
                try stmt.bindInt64(4, bantime);
                _ = try stmt.step();
            }
        },
    }
}

fn scopeText(buffer: []u8, scope: ban_scope.Scope) ![]const u8 {
    var address_buffer: [48]u8 = undefined;
    const address = if (scope.ipv4())
        try std.fmt.bufPrint(&address_buffer, "{d}.{d}.{d}.{d}", .{ scope.addr[0], scope.addr[1], scope.addr[2], scope.addr[3] })
    else blk: {
        var stream: std.Io.Writer = .fixed(&address_buffer);
        const bytes = scope.addr;
        if (std.mem.eql(u8, bytes[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff })) {
            try stream.print("::ffff:{d}.{d}.{d}.{d}", .{ bytes[12], bytes[13], bytes[14], bytes[15] });
            break :blk stream.buffered();
        }
        var parts: [8]u16 = undefined;
        for (&parts, 0..) |*part, i| part.* = std.mem.readInt(u16, bytes[i * 2 ..][0..2], .big);
        // Why: The longest run of two or more zero groups is written as "::" (RFC 5952 section 4.2), with no NAT64 dotted form.
        var longest_start: usize = parts.len;
        var longest_len: usize = 0;
        var run_start: usize = 0;
        var run_len: usize = 0;
        for (parts, 0..) |part, i| {
            if (part != 0) {
                run_len = 0;
                continue;
            }
            if (run_len == 0) run_start = i;
            run_len += 1;
            if (run_len > longest_len) {
                longest_start = run_start;
                longest_len = run_len;
            }
        }
        if (longest_len < 2) longest_start = parts.len;
        var i: usize = 0;
        while (i < parts.len) : (i += 1) {
            if (i == longest_start) {
                try stream.writeAll(if (i == 0) "::" else ":");
                i += longest_len - 1;
                continue;
            }
            try stream.print("{x}", .{parts[i]});
            if (i != parts.len - 1) try stream.writeAll(":");
        }
        break :blk stream.buffered();
    };
    if (!scope.range()) return std.fmt.bufPrint(buffer, "{s}", .{address});
    return std.fmt.bufPrint(buffer, "{s}/{d}", .{ address, scope.prefix });
}
