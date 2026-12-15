// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Carries owners, tracking and history into schema 30 before startup admits sources or reconciles active bans.
// Holds: Every page and its cursor commit together, and the recorded cut instant survives restart unchanged.

const std = @import("std");
const shared = @import("shared");
const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const store = @import("store.zig");
const Store = store.Store;
const Error = store.Error;
const backup = @import("upgrade30_backup.zig");
const count = @import("upgrade30_count.zig");
const owners = @import("upgrade30_owners.zig");
const history = @import("upgrade30_history.zig");
const records = @import("ban_records.zig").Methods(Store);
const limits = @import("../ban/limits.zig");
const retry = @import("../detect/retry.zig");
const escalation = @import("../effect/escalation.zig");
const current_schema = @import("current_schema.zig");
const schema = @import("schema.zig").Methods(Store);

pub const Class = count.Class;
pub const classify = count.classify;

// Why: The ceiling projects 1,150 measured callbacks to four times the retained rows, plus 25 percent headroom.
pub const drop_callbacks: u32 = 5_750;

const Phase = enum(i64) { done = 0, owners = 1, tracking = 2, history = 3, admin_receipts = 4, drop = 5, standing = 6 };
const Progress = struct { phase: Phase, cursor: i64, instant_us: i64 };

const DropPage = struct {
    next: Phase,
    callbacks: u32,
    summary: Summary,
};

const Summary = struct {
    active: i64,
    standing: i64,
    cut: i64,
    historical: i64,
    eligible: i64,
    carried: i64,

    fn log(self: Summary, instant_us: i64) void {
        std.log.info("state upgraded: {d} active, {d} standing, {d} cut to 7 days from {d}, {d} history records carried, {d} tracked addresses carried, {d} not carried", .{
            self.active, self.standing, self.cut, instant_us, self.historical, self.carried, self.eligible - self.carried,
        });
    }
};

pub fn prepare(self: *Store, options: store.SchemaReadyOptions) Error!bool {
    if (self.schema_version == count.source_schema) {
        try create(self, options);
    }
    var progress = try readProgress(self) orelse return false;
    if (progress.phase == .done) return false;
    if (progress.phase != .owners) try restoreTracking(self, progress.instant_us);
    if (progress.phase == .standing) return false;
    const total = try remainingRows(self, progress);
    var last_report = timerSample();
    var pages: u64 = 0;
    var completed: u64 = 0;
    while (progress.phase != .drop) {
        const started = timerSample();
        const phase = progress.phase;
        var phase_pages: u64 = 0;
        while (progress.phase == phase) {
            const rows = try step(self, &progress);
            phase_pages += 1;
            pages += 1;
            completed += rows;
            if (options.progress) |hook| hook.report(pages, 0);
            if (timerSample()) |now| {
                if (now.since(last_report orelse now) >= 5 * std.time.ns_per_s) {
                    std.log.info("upgrading state to schema 30: {d} of {d}", .{ completed, total });
                    last_report = now;
                } else if (last_report == null) last_report = now;
            }
            if (comptime build_options.diag) diag.stopPoint(.upgrade_page);
        }
        telemetry(@tagName(phase), started, phase_pages, 0);
    }
    return true;
}

// Why: A previous writer could commit covered counts before the saved cursor and leave them competing for the next slot.
fn restoreTracking(self: *Store, instant_us: i64) Error!void {
    self.ban_counts.tracked = try self.integer("SELECT count(*) FROM detection_evidence;");
    var ids = try records.coveredRows(self, .{ .live = instant_us });
    defer ids.deinit(self.allocator);
    if (ids.items.len == 0) return;
    try self.beginWrite();
    errdefer self.rollback();
    try records.clearCoveredRows(self, ids.items);
    var summary = try self.statement("UPDATE upgrade_tracking SET eligible=eligible-?1,carried=carried-?1 WHERE id=1 AND eligible>=?1;");
    defer summary.deinit();
    try summary.int(1, @intCast(ids.items.len));
    try summary.done();
    if (self.api.changes(self.db) != 1) return error.InvalidRecord;
    try self.commitTransaction();
}

pub fn finishStore(self: *Store) Error!void {
    const progress = (try readProgress(self)) orelse return error.InvalidRecord;
    if (progress.phase != .drop) return error.InvalidRecord;
    const started = timerSample();
    const dropped = try dropOldTables(self, progress);
    telemetry("drop", started, 1, dropped.callbacks);
    if (dropped.next == .done) dropped.summary.log(progress.instant_us);
    if (comptime build_options.diag) diag.stopPoint(.upgrade_page);
}

pub fn readLegacyRetryPolicy(self: *Store, jail: []const u8) Error!?retry.Admission {
    var row = try self.statement(
        \\SELECT p.generation,p.policy,e.generation,e.policy FROM retry_policies p
        \\LEFT JOIN retry_escalation_policies e USING(jail) WHERE p.jail=?1;
    );
    defer row.deinit();
    try row.text(1, jail);
    if (!try row.row()) return null;
    // Why: SQLITE_BLOB (4) distinguishes an encoded policy or generation from text with the same bytes (sqlite3.h).
    for (0..4) |column| if (self.api.column_type(row.ptr, @intCast(column)) != 4) return error.InvalidRetryState;
    const generation = try row.boundedBytes(0, 32);
    const old_generation = try row.boundedBytes(2, 32);
    if (generation.len != 32 or !std.mem.eql(u8, generation, old_generation)) return error.InvalidRetryState;
    const raw = try row.boundedBytes(1, retry.policy_bytes);
    if (raw.len != retry.policy_bytes or raw[4] != 2) return error.InvalidRetryPolicy;
    var policy = try retry.Policy.decodeWithSubjectLimit(raw, limits.upgrade_source_cap);
    policy.escalation = try retry.Escalation.decode(try row.boundedBytes(3, escalation.encoded_bytes));
    if (policy.escalation.enabled and policy.duration == .permanent) return error.InvalidRetryPolicy;
    return .{ .generation = generation[0..32].*, .policy = policy };
}

fn remainingRows(self: *Store, progress: Progress) Error!u64 {
    const remaining = [_]struct { Phase, [:0]const u8, i64 }{
        .{ .owners, "SELECT count(*) FROM effect_owners WHERE rowid>?1;", limits.upgrade_source_cap * 2 },
        .{ .tracking, "SELECT count(*) FROM retry_states WHERE rowid>?1;", limits.upgrade_source_cap * 2 },
        .{ .history, "SELECT count(*) FROM confirmed_history_sequence WHERE sequence>?1;", limits.upgrade_source_cap * 4 },
    };
    var total: u64 = 0;
    for (remaining) |part| {
        const phase, const sql, const maximum = part;
        if (@backingInt(phase) < @backingInt(progress.phase)) continue;
        var row = try self.statement(sql);
        defer row.deinit();
        try row.int(1, if (phase == progress.phase) progress.cursor else 0);
        if (!try row.row()) return error.InvalidRecord;
        const count_remaining = try row.signed(0);
        if (count_remaining < 0 or count_remaining > maximum) return error.StorageLimit;
        total += @intCast(count_remaining);
    }
    if (@backingInt(progress.phase) <= @backingInt(Phase.admin_receipts)) {
        const receipts = try self.integer("SELECT count(*) FROM admin_requests_before_upgrade;");
        if (receipts < 0 or receipts > Store.admin_request_retention) return error.StorageLimit;
        const carried = if (progress.phase == .admin_receipts) progress.cursor else 0;
        if (carried > receipts) return error.InvalidRecord;
        total += @intCast(receipts - carried);
    }
    return total;
}

fn create(self: *Store, options: store.SchemaReadyOptions) Error!void {
    var path: [std.fs.max_path_bytes]u8 = undefined;
    var partial: [std.fs.max_path_bytes]u8 = undefined;
    const backup_started = timerSample();
    const saved = try backup.prepare(self, options.migration.state_path, &path, &partial);
    errdefer saved.discardPartial();
    telemetry("backup", backup_started, 0, 0);
    const schema_started = timerSample();
    try self.beginWrite();
    errdefer self.rollback();
    if (try self.integer("PRAGMA user_version;") != count.source_schema) return error.UnsupportedSource;
    try self.exec(current_schema.ban_records_ddl);
    try self.exec("ALTER TABLE retention_policy RENAME TO retention_policy_before_upgrade;");
    try self.exec(current_schema.retention_ddl);
    try self.exec(
        \\INSERT INTO retention_policy(id,max_matches) SELECT id,max_matches FROM retention_policy_before_upgrade;
        \\DROP TABLE retention_policy_before_upgrade;
        \\CREATE TABLE upgrade_legacy_range(scope BLOB NOT NULL, effect_id BLOB NOT NULL, PRIMARY KEY(scope,effect_id)) STRICT,WITHOUT ROWID;
        \\CREATE TABLE upgrade_tracking(id INTEGER PRIMARY KEY CHECK(id=1),eligible INTEGER NOT NULL,carried INTEGER,active INTEGER,standing INTEGER,cut INTEGER,historical INTEGER) STRICT;
        \\INSERT INTO upgrade_tracking(id,eligible) VALUES(1,0);
        \\DROP INDEX admin_requests_by_revision;
        \\DROP TRIGGER admin_request_revision_insert;
        \\DROP TRIGGER admin_request_revision_update;
        \\ALTER TABLE admin_requests RENAME TO admin_requests_before_upgrade;
    );
    try self.exec(current_schema.admin_receipts_ddl);
    try schema.seedStandingEvidence(self);
    {
        var row = try self.statement("INSERT INTO upgrade_state VALUES(1,?1,0,?2);");
        defer row.deinit();
        try row.int(1, @backingInt(Phase.owners));
        try row.int(2, options.migration.now_us);
        try row.done();
    }
    try self.exec(std.fmt.comptimePrint("PRAGMA user_version={d};", .{store.latest_schema}));
    try self.fault(.before_migration_schema_commit);
    // Why: The verified schema-29 snapshot must be durable before schema 30 can commit.
    try saved.publish();
    try self.commitTransaction();
    self.schema_version = store.latest_schema;
    std.log.info("native storage: verified schema-29 backup {s}, SHA-256 {x}", .{ saved.path, &saved.sha256 });
    telemetry("schema", schema_started, 1, 0);
}

fn readProgress(self: *Store) Error!?Progress {
    var row = try self.statement("SELECT phase,cursor,instant_us FROM upgrade_state WHERE id=1;");
    defer row.deinit();
    if (!try row.row()) return null;
    const phase = std.enums.fromInt(Phase, try row.signed(0)) orelse return error.InvalidRecord;
    const cursor = try row.signed(1);
    const instant_us = try row.signed(2);
    if (cursor < 0 or instant_us < 0) return error.InvalidRecord;
    return .{ .phase = phase, .cursor = cursor, .instant_us = instant_us };
}

fn step(self: *Store, progress: *Progress) Error!usize {
    try self.beginWrite();
    errdefer self.rollback();
    const page = switch (progress.phase) {
        .owners => try owners.page(self, progress.cursor, progress.instant_us),
        .tracking => try history.trackingPage(self, progress.cursor, progress.instant_us),
        .history => try history.historyPage(self, progress.cursor),
        .admin_receipts => try adminReceiptPage(self, progress.cursor),
        else => return error.InvalidRecord,
    };
    const next = if (page.rows < limits.upgrade_page_rows and !page.more) switch (progress.phase) {
        .owners => Phase.tracking,
        .tracking => Phase.history,
        .history => Phase.admin_receipts,
        .admin_receipts => Phase.drop,
        else => return error.InvalidRecord,
    } else progress.phase;
    const cursor = if (next == progress.phase) page.cursor else 0;
    try advance(self, progress.*, next, cursor);
    try self.commitTransaction();
    progress.phase = next;
    progress.cursor = cursor;
    return page.rows;
}

pub const Page = struct {
    cursor: i64,
    rows: usize = 0,
    more: bool = false,

    // Why: Retained text makes an owner's or a history row's work depend on its address. Commit the cursor before the VM budget runs out.
    pub fn resumeAfterWork(self: *Page, remaining: u32) bool {
        self.more = remaining < store.Limits.work_callbacks / 2;
        return self.more;
    }
};

fn adminReceiptPage(self: *Store, cursor: i64) Error!Page {
    var rows = try self.statement(
        \\INSERT INTO admin_requests(request_id,kind,subject,outcome,generation,mutation_revision,committed_us,detail,admission_revision)
        \\SELECT request_id,kind,subject,outcome,generation,mutation_revision,committed_us,detail,admission_revision
        \\FROM admin_requests_before_upgrade WHERE request_id>coalesce((SELECT max(request_id) FROM admin_requests),x'')
        \\ORDER BY request_id LIMIT ?1;
    );
    defer rows.deinit();
    try rows.int(1, limits.upgrade_page_rows);
    try rows.done();
    const count_rows = self.api.changes(self.db);
    return .{ .cursor = cursor + count_rows, .rows = @intCast(count_rows) };
}

fn advance(self: *Store, expected: Progress, next: Phase, cursor: i64) Error!void {
    var row = try self.statement("UPDATE upgrade_state SET phase=?1,cursor=?2 WHERE id=1 AND phase=?3 AND cursor=?4;");
    defer row.deinit();
    try row.int(1, @backingInt(next));
    try row.int(2, cursor);
    try row.int(3, @backingInt(expected.phase));
    try row.int(4, expected.cursor);
    try row.done();
    if (self.api.changes(self.db) != 1) return error.InvalidRecord;
}

fn dropOldTables(self: *Store, progress: Progress) Error!DropPage {
    try self.beginWrite();
    errdefer self.rollback();
    self.work_remaining = drop_callbacks;
    defer self.work_remaining = store.Limits.work_callbacks;
    const summary = try summarize(self);
    const next: Phase = if (summary.standing != 0 or try self.integer("SELECT EXISTS(SELECT 1 FROM upgrade_legacy_range);") != 0) .standing else .done;
    _ = try self.retireJailManifestTx("@history");
    try self.exec(
        \\DELETE FROM consumer_checkpoints WHERE kind=5;
        \\DROP TABLE confirmed_event_details;
        \\DROP TABLE confirmed_history_sequence;
        \\DROP TABLE confirmed_history_stream;
        \\DROP TABLE confirmed_effect_events;
        \\DROP TABLE confirmation_markers;
        \\DROP TABLE effect_observations;
        \\DROP TABLE effect_intents;
        \\DROP TABLE effect_owner_revisions;
        \\DROP TABLE effect_owners;
        \\DROP TABLE action_targets;
        \\DROP TABLE native_effects;
        \\DROP TABLE effect_owed_work;
        \\DROP TABLE effect_owner_live;
        \\DROP TABLE admin_requests_before_upgrade;
        \\DROP TABLE history_reset_watermarks;
        \\DROP TABLE retry_decision_details;
        \\DROP TABLE retry_decision_escalations;
        \\DROP TABLE retry_decisions;
        \\DROP TABLE retry_escalation_policies;
        \\DROP TABLE confirmed_policy_summaries;
        \\DROP TABLE retry_retired;
        \\DROP TABLE retry_retired_totals;
        \\DROP TABLE retry_states;
        \\DROP TABLE policy_summary_clock;
        \\DROP TABLE action_intents;
        \\DROP TABLE record_detections;
        \\DROP TABLE shared_checkpoints;
        \\DROP TABLE retained_subject_summaries;
    );
    try advance(self, progress, next, 0);
    if (next == .done) try removeScratch(self);
    try self.commitTransaction();
    return .{ .next = next, .callbacks = drop_callbacks - self.work_remaining, .summary = summary };
}

fn summarize(self: *Store) Error!Summary {
    try self.exec("UPDATE upgrade_tracking SET " ++
        "carried=(SELECT count(*) FROM detection_evidence)," ++
        "active=(SELECT count(*) FROM placement WHERE state=1)," ++
        "standing=(SELECT count(*) FROM placement WHERE state=2)," ++
        "cut=(SELECT count(*) FROM placement WHERE (flags & 16)<>0)," ++
        "historical=(SELECT count(*) FROM record) WHERE id=1;");
    return readSummary(self);
}

fn readSummary(self: *Store) Error!Summary {
    var row = try self.statement("SELECT active,standing,cut,historical,eligible,carried FROM upgrade_tracking WHERE id=1;");
    defer row.deinit();
    if (!try row.row()) return error.InvalidRecord;
    const eligible = try row.signed(4);
    const carried = try row.signed(5);
    if (carried < 0 or eligible < carried) return error.InvalidRecord;
    return .{ .active = try row.signed(0), .standing = try row.signed(1), .cut = try row.signed(2), .historical = try row.signed(3), .eligible = eligible, .carried = carried };
}

pub fn finish(self: *Store, cursor: i64) Error!void {
    try self.beginWrite();
    errdefer self.rollback();
    const progress = (try readProgress(self)) orelse return error.InvalidRecord;
    if (progress.phase != .standing or progress.cursor != cursor) return error.InvalidRecord;
    if (try self.integer("SELECT EXISTS(SELECT 1 FROM upgrade_legacy_range);") != 0) return error.InvalidEffect;
    const summary = try readSummary(self);
    try advance(self, progress, .done, 0);
    try removeScratch(self);
    try self.commitTransaction();
    summary.log(progress.instant_us);
}

fn removeScratch(self: *Store) Error!void {
    try self.exec("DROP TABLE upgrade_tracking; DROP TABLE upgrade_legacy_range;");
}

fn timerSample() ?shared.clock.Instant {
    return shared.clock.Instant.now() catch null;
}

fn telemetry(name: []const u8, started: ?shared.clock.Instant, pages: u64, callbacks: u32) void {
    if (comptime build_options.diag) {
        diag.count(.upgrade_store_pages, pages);
        const from = started orelse return;
        const now = timerSample() orelse return;
        std.log.info("schema 30 upgrade {s}: {d} pages in {d} ms, {d} progress callbacks", .{ name, pages, now.since(from) / std.time.ns_per_ms, callbacks });
    }
}
