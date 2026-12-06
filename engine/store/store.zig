// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Owns the native SQLite state file's connection, transactions, statement cache and the storage types its methods share.
// Holds: A failed ROLLBACK or an uncertain COMMIT sets reopen_required, after which every exec, statement and step fails ReopenRequired.

const std = @import("std");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const native_time = @import("../time/time.zig");
const time_policy = @import("../source/source_time_policy.zig");
const native_record = @import("../time/time_record.zig");
const detection = @import("../detect/detection_record.zig");
const retry = @import("../detect/retry.zig");
const action_context = @import("../effect/action_context.zig");
const consumers = @import("../detect/consumer.zig");
const effects = @import("../effect/effect.zig");
const effect_history = @import("../effect/effect_history.zig");
const application_history = @import("../effect/application_history.zig");
const action_outcome = @import("../effect/action_outcome.zig");
const budget = @import("budget.zig");
const retry_details = @import("retry_details.zig");
pub const latest_schema: i64 = 29;
pub const load_repair_schema: i64 = 24;
pub const load_repair = @import("load_repair_migration.zig");
pub const SchemaReadyOptions = struct {
    maximum_pending: usize,
    migration: load_repair.Options,
    progress: ?@import("../platform/sd_notify.zig").Hook = null,
};
pub const max_native_detections = 16;
pub const Db = opaque {};
const Statement = opaque {};
const Destructor = ?*const fn (?*anyopaque) callconv(.c) void;
const Api = struct {
    open: *const fn ([*:0]const u8, *?*Db, c_int, ?[*:0]const u8) callconv(.c) c_int,
    close: *const fn (*Db) callconv(.c) c_int,
    exec: *const fn (*Db, [*:0]const u8, ?*anyopaque, ?*anyopaque, ?*?[*:0]u8) callconv(.c) c_int,
    prepare: *const fn (*Db, [*:0]const u8, c_int, *?*Statement, ?*?[*:0]const u8) callconv(.c) c_int,
    finalize: *const fn (*Statement) callconv(.c) c_int,
    step: *const fn (*Statement) callconv(.c) c_int,
    bind_blob: *const fn (*Statement, c_int, ?*const anyopaque, c_int, Destructor) callconv(.c) c_int,
    bind_text: *const fn (*Statement, c_int, [*]const u8, c_int, Destructor) callconv(.c) c_int,
    bind_null: *const fn (*Statement, c_int) callconv(.c) c_int,
    bind_int64: *const fn (*Statement, c_int, i64) callconv(.c) c_int,
    column_type: *const fn (*Statement, c_int) callconv(.c) c_int,
    column_blob: *const fn (*Statement, c_int) callconv(.c) ?*const anyopaque,
    column_bytes: *const fn (*Statement, c_int) callconv(.c) c_int,
    column_int64: *const fn (*Statement, c_int) callconv(.c) i64,
    changes: *const fn (*Db) callconv(.c) c_int,
    busy_timeout: *const fn (*Db, c_int) callconv(.c) c_int,
    extended_errcode: *const fn (*Db) callconv(.c) c_int,
    get_autocommit: *const fn (*Db) callconv(.c) c_int,
    limit: *const fn (*Db, c_int, c_int) callconv(.c) c_int,
};
pub const embedded_api: Api = blk: {
    var api: Api = undefined;
    for (@typeInfo(Api).@"struct".field_names, @typeInfo(Api).@"struct".field_types) |name, field_type| {
        const symbol = if (std.mem.eql(u8, name, "open")) "sqlite3_open_v2" else if (std.mem.eql(u8, name, "close")) "sqlite3_close_v2" else if (std.mem.eql(
            u8,
            name,
            "prepare",
        )) "sqlite3_prepare_v2" else "sqlite3_" ++ name;
        @field(api, name) = @extern(field_type, .{ .name = symbol });
    }
    break :blk api;
};
pub const Error = application_history.Error || action_outcome.Error || retry.Error || consumers.Error || effects.Error || effect_history.Error || action_context.Error || error{
    MaintenancePinned,
    StaleMaintenance,
    InvalidMaintenanceState,
    MaintenanceStorageRequired,
    ConsumerManifestRequired,
    ConsumerManifestMismatch,
    ConsumerManifestMissing,
    ConsumerManifestExists,
    ConsumerMigrationRequired,
    MissingRequiredConsumer,
    AmbiguousNativeDetection,
    AmbiguousRetryDecision,
    ConsumerStorageRequired,
    StaleConsumerCheckpoint,
    OpenFailed,
    UnsafePermissions,
    ForeignDatabase,
    UnsupportedSchema,
    DatabaseFailure,
    Busy,
    StorageFull,
    ReadOnly,
    StorageIo,
    CorruptDatabase,
    StorageLimit,
    Interrupted,
    AccessDenied,
    ReopenRequired,
    InvalidRecord,
    OccurrenceConflict,
    StaleCheckpoint,
    StaleSharedCheckpoint,
    InjectedFailure,
    OutOfMemory,
    ReceiptStorageRequired,
    InferenceStorageRequired,
    DetectionStorageRequired,
    ReceiptConflict,
    ReceiptRequired,
    ReceiptAlreadyCommitted,
    ReceiptLimit,
    RetryStorageRequired,
    RetryAdmissionRequired,
    RetryGenerationMismatch,
    RetryMigrationRequired,
    RetryCapacity,
    RetryEligibilityPending,
    ReceiptClockReversed,
    HistoryResetStorageRequired,
    InvalidHistoryReset,
    StaleHistoryReset,
    AdminStorageRequired,
    MigrationStorageRequired,
    StaleAdminRevision,
    InvalidAdminRequest,
    AdminRequestCapacity,
    RetryPolicyInFlight,
    StalePolicyTransition,
    ConfigGenerationExists,
    ConfigGenerationMissing,
    MigrationRunExists,
    MigrationRunMissing,
    MigrationStepMissing,
    MigrationStepOpen,
    MigrationStepOrder,
    InvalidMigrationRow,
    InvalidMigrationState,
    MigrationJailUnknown,
    LoadRepairMigrationIncomplete,
    LoadRepairWritersPending,
    LoadRepairBackupExists,
    LoadRepairBackupInvalid,
    LoadRepairDiskSpace,
    LoadRepairVerificationFailed,
    LoadRepairInvalidState,
    SchemaBackupExists,
    IgnoreCapacity,
    InvalidIgnoreEntry,
    ReserveBackpressure,
    RetryInFreshTransaction,
    MaintenanceWorkExhausted,
    LiveOwnerCounterInvalid,
    CustomLegacyProofRequired,
    CustomLegacyIdentityMismatch,
    StorageCapacity,
};

pub fn recordRefusal(cause: Error, has_prefix: bool) Error {
    // Why: Retrying the first record with the same allowance would repeat its refusal.
    if (cause == error.RetryInFreshTransaction and !has_prefix) return error.ReserveBackpressure;
    return cause;
}

pub const OpenStage = enum {
    path_validation,
    parent_open,
    parent_stat,
    parent_permissions,
    file_stat,
    file_create,
    created_file_stat,
    file_type,
    file_permissions,
    path_copy,
    sqlite_open,
    connection_setup,
    file_identity_recheck,
    file_identity_changed,
    sqlite_file_identity,
    sqlite_limits,
    schema_inspection,
    schema_validation,
    runtime_setup,
    schema_setup,
    installation_read,
};

pub const OpenPosixCause = enum {
    access_denied,
    file_not_found,
    not_directory,
    symbolic_link_loop,
    name_too_long,
    path_already_exists,
    no_space_left,
    process_file_descriptor_limit,
    system_file_descriptor_limit,
    no_device,
    system_resources,
    file_too_big,
    is_directory,
    device_busy,
    invalid_path,
    unexpected,
};

pub const OpenDiagnostic = struct {
    stage: ?OpenStage = null,
    public_error: ?Error = null,
    posix_cause: ?OpenPosixCause = null,
    sqlite_code: ?c_int = null,
};

pub fn sqliteError(rc: c_int) Error {
    // Why: The low byte of an extended result code is its primary code, whose values sqlite3.h fixes.
    return switch (rc & 0xff) {
        3, 23 => error.AccessDenied,
        5, 6 => error.Busy,
        7 => error.OutOfMemory,
        8 => error.ReadOnly,
        9 => error.Interrupted,
        10 => error.StorageIo,
        11, 26 => error.CorruptDatabase,
        13 => error.StorageFull,
        14 => error.OpenFailed,
        18 => error.StorageLimit,
        else => error.DatabaseFailure,
    };
}
pub const CommitStage = enum {
    during_load_repair_events_swap,
    after_retry_detail_prune,
    before_admin_schema_commit,
    before_migration_schema_commit,
    after_admin_request,
    after_migration_step_intent,
    after_migration_step_outcome,
    before_migration_activation_commit,
    before_policy_transition_commit,
    before_config_generation_commit,
    before_config_generation_publish,
    before_action_target_schema_commit,
    after_action_target_intent,
    before_action_target_dispatch_commit,
    before_action_target_settlement_commit,
    before_history_reset_schema_commit,
    after_history_reset,
    before_canonical_effect_schema_commit,
    after_history_detail_delete,
    after_history_event_delete,
    before_history_retention_commit,
    before_escalation_schema_commit,
    before_application_history_schema_commit,
    before_cleanup_schema_commit,
    before_retry_lease_schema_commit,
    after_cleanup_mark,
    before_cleanup_escalation_delete,
    after_cleanup_escalation_delete,
    before_cleanup_retry_delete,
    after_cleanup_retry_delete,
    after_cleanup_delete,
    before_cleanup_commit,
    after_retry_retire,
    before_maintenance_schema_commit,
    after_source_sequence,
    after_record,
    after_checkpoint,
    after_shared_checkpoint,
    before_commit,
    before_receipt_commit,
    after_receipt_commit,
    after_receipt_delete,
    before_receipt_schema_commit,
    before_native_time_schema_commit,
    before_inference_schema_commit,
    before_detection_schema_commit,
    after_detection,
    before_clock_schema_commit,
    before_journal_detection_schema_commit,
    before_retry_schema_commit,
    after_retry_state,
    after_retry_decision,
    before_consumer_schema_commit,
    after_consumer_delta,
    before_effect_schema_commit,
    after_effect_owner,
    after_effect_intent,
    before_effect_dispatch_commit,
    before_effect_receipt_commit,
    before_manifest_schema_commit,
    before_manifest_commit,
    after_manifest_ready,
    before_consumer_input_commit,
};
pub const Limits = struct {
    pub const pending_receipts = 4096;
    pub const checkpoint_bytes = 16 * 1024 * 1024;
    pub const shared_bytes = 4 * 1024 * 1024;
    pub const cursor_bytes = 65536;
    pub const source_bytes = 16384;
    pub const sqlite_row_bytes = checkpoint_bytes + 128 * 1024;
};
pub const ReceiptIdentity = struct {
    jail: []const u8,
    source: []const u8,
    occurrence: []const u8,
    cursor: []const u8,
    raw_hash: [32]u8,
    generation: [32]u8,

    pub fn sameRecord(self: ReceiptIdentity, other: ReceiptIdentity) bool {
        return std.mem.eql(u8, self.jail, other.jail) and std.mem.eql(u8, self.source, other.source) and
            std.mem.eql(u8, self.occurrence, other.occurrence) and std.mem.eql(u8, &self.raw_hash, &other.raw_hash) and
            std.mem.eql(u8, &self.generation, &other.generation);
    }
};
pub const Receipt = struct { time: native_time.Timestamp, generation: [32]u8 };
pub const HistoryResetScope = union(enum) { jail: []const u8, overall };
pub const HistoryResetIntent = struct {
    scope: HistoryResetScope,
    subject: detection.Subject,
    expected_revision: u64,
    intent_id: [32]u8,
};
pub const HistoryResetResult = struct { revision: u64, through_sequence: u64, reset_us: i64 };
pub const SharedState = struct {
    name: []const u8,
    expected_revision: u64,
    payload: ?[]const u8 = null,
};
pub const Record = struct {
    jail: []const u8,
    source: []const u8,
    occurrence: []const u8,
    cursor: []const u8,
    source_path: ?[]const u8 = null,
    raw_hash: [32]u8,
    event_time: ?f64 = null,
    timestamp_us: ?u64 = null,
    receipt: ?Receipt = null,
    native_time_outcome: ?time_policy.Result = null,
    native_detection: ?detection.Outcome = null,
    native_detections: ?[]const detection.Outcome = null,
    consumer_manifest: ?consumers.Manifest = null,
    native_retry: ?retry.Admission = null,
    retry_suspended: bool = false,
    retry_evidence: retry.Evidence = .{},
    expected_revision: u64 = 0,
    disposition: []const u8,
    checkpoint: []const u8,
    action_intent: ?[]const u8 = null,
    shared_state: ?SharedState = null,
    consumers: ?consumers.Batch = null,
    zone_provenance: ?native_record.Provenance = null,
    effects_clock: ?effects.Clock = null,
};
pub const CommitResult = enum { committed, already_committed };
pub const EscalationSelection = struct {
    scope: retry.EscalationScope,
    prior_confirmed: u64,
    latest_confirmed_us: ?i64,
    chosen_duration_us: i64,
    jitter_us: i64,
};
pub const EffectInvalidation = struct {
    context: ?*anyopaque,
    invalidate: *const fn (?*anyopaque) void,
    retirement_pending: ?*const fn (?*anyopaque, effects.Hash, []const effects.Owner, effects.Lease) void = null,
};
pub const max_retention_page: u16 = 256;
pub const ReclaimCursor = struct { phase: u2 = 0, cursor: i64 = 0, found: bool = false, rest: u8 = 0 };
const statement_cache_slots = 512;
const CachedStatement = struct { hash: u64 = 0, stmt: ?*Statement = null, in_use: bool = false };
pub const RowTallies = struct {
    effect_observations: ?i64 = null,
    confirmed_effect_events: ?i64 = null,
    effect_owners: ?i64 = null,
    native_effects: ?i64 = null,
    effect_owner_revisions: ?i64 = null,
    effect_intents: ?i64 = null,
    action_targets: ?i64 = null,
    confirmed_event_details: ?i64 = null,
    retry_states: ?i64 = null,
    retry_decision_details: ?i64 = null,
};
pub const TalliedTable = std.meta.FieldEnum(RowTallies);
pub const Store = struct {
    allocator: std.mem.Allocator,
    api: Api,
    db: *Db,
    last_error_code: ?c_int = null,
    rollback_error_code: ?c_int = null,
    consumer_clock_floor_us: ?i64 = null,
    effect_publication_epoch: u64 = 0,
    effect_invalidation: ?EffectInvalidation = null,
    attributed_changes: *[attribution_ring]AttributedChange,
    noted_keys: [attribution_batch]effects.Hash = undefined,
    noted_count: u8 = 0,
    noted_ambiguous: bool = false,
    row_tallies: RowTallies = .{},
    reopen_required: bool = false,
    startup_admission: bool = false,
    startup_operation: bool = false,
    startup_rebind_effects_changed: bool = false,
    fail_at: ?CommitStage = null,
    rekeyed_owners: bool = false,
    schema_version: i64 = 2,
    receipt_limit: ?usize = null,
    runtime_limits: bool = false,
    admission: budget.Class = .obligation,
    intake_closed: bool = false,
    runtime_path: ?[]const u8 = null,
    work_remaining: u32 = 1000,
    load_repair_backup_verified: bool = false,
    load_repair_migrated: bool = false,
    retention_page: u16 = max_retention_page,
    retention_aux_turn: u2 = 0,
    history_retention_rest: bool = false,
    cleanup_cursor: i64 = 0,
    cleanup_cycle_deleted: bool = false,
    retired_cursor: i64 = 0,
    retired_cycle_deleted: bool = false,
    retired_sweep_done: bool = false,
    source_header_cursor: i64 = 0,
    source_header_sweep_done: bool = false,
    reclaim: ReclaimCursor = .{},
    reclaim_turn: bool = false,
    prune_batch: u8 = attribution_batch,
    prune_after: ?effects.Hash = null,
    retry_detail_walk: retry_details.Walk = .{},
    retry_detail_releases: retry_details.Releases = .{},
    retry_detail_budget: retry_details.Budget = .{},
    retry_detail_outer: ?retry_details.Releases.Mark = null,
    retry_detail_startup: retry_details.Releases.Mark = .{},
    maintenance_operation: ?@import("../platform/storage_health.zig").MaintenanceOperation = null,
    history_overload_notice_us: ?i64 = null,
    escalation_jitter_context: ?*anyopaque = null,
    escalation_jitter: *const fn (?*anyopaque, u64) u64 = systemEscalationJitter,
    retry_evictions: @import("consumer_retry.zig").Evictions = .{},
    memory_evictions: @import("memory_caps.zig").Evictions = .{},
    retry_projection_initialized: bool = false,
    retry_admission_target_hint: ?i64 = null,
    retry_admission_work_left: u16 = 256,
    diag_changes: if (build_options.diag) i64 else void = if (build_options.diag) 0 else {},
    statement_cache: ?*[statement_cache_slots]CachedStatement = null,

    fn systemEscalationJitter(_: ?*anyopaque, maximum_seconds: u64) u64 {
        const source: std.Random.IoSource = .{ .io = @import("shared").runtime.io() };
        return source.interface().uintAtMost(u64, maximum_seconds);
    }

    pub fn configureHeapLimit() void {
        const hard_limit = @extern(*const fn (i64) callconv(.c) i64, .{ .name = "sqlite3_hard_heap_limit64" });
        const prior = hard_limit(-1);
        _ = hard_limit(if (prior > 0) @min(prior, 64 * 1024 * 1024) else 64 * 1024 * 1024);
    }
    pub fn configurePageLimit(self: *Store) Error!void {
        if (try self.integer("PRAGMA page_count;") > budget.limit_pages) return error.StorageLimit;
        var sql: [80]u8 = undefined;
        const maximum = std.fmt.bufPrintSentinel(&sql, "PRAGMA max_page_count={d};", .{budget.limit_pages}, 0) catch return error.StorageLimit;
        if (try self.integer(maximum) != budget.limit_pages) return error.StorageLimit;
    }
    pub fn configureRuntimeLimits(self: *Store) Error!void {
        configureHeapLimit();
        try self.exec(std.fmt.comptimePrint("PRAGMA cache_size=-{d}; PRAGMA wal_autocheckpoint=0;", .{budget.cache_kib}));
        try self.configurePageLimit();
        if (self.statement_cache == null) {
            const cache = try self.allocator.create([statement_cache_slots]CachedStatement);
            @memset(cache, .{});
            self.statement_cache = cache;
        }
        self.runtime_limits = true;
        const progress = @extern(*const fn (*Db, c_int, ?*const fn (?*anyopaque) callconv(.c) c_int, ?*anyopaque) callconv(.c) void, .{ .name = "sqlite3_progress_handler" });
        progress(self.db, 1000, workProgress, self);
    }
    pub fn workProgress(ctx: ?*anyopaque) callconv(.c) c_int {
        const self: *Store = @ptrCast(@alignCast(ctx.?));
        // Why: A nonzero return from the progress handler interrupts the running statement with SQLITE_INTERRUPT (sqlite3.h).
        if (self.work_remaining == 0) return 1;
        self.work_remaining -= 1;
        return 0;
    }
    pub fn maintainWal(self: *Store, database_path: []const u8) Error!void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.wal) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        try self.usable();
        if (self.api.get_autocommit(self.db) == 0) return error.DatabaseFailure;
        if (database_path.len == 0 or std.mem.indexOfScalar(u8, database_path, 0) != null) return error.OpenFailed;
        var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
        const path = std.fmt.bufPrint(&path_buffer, "{s}-wal", .{database_path}) catch return error.StorageLimit;
        const stat = std.Io.Dir.cwd().statFile(@import("shared").runtime.io(), path, .{}) catch |err| switch (err) {
            error.FileNotFound => return,
            error.AccessDenied => return error.AccessDenied,
            error.NameTooLong => return error.StorageLimit,
            else => return error.StorageIo,
        };
        if (comptime build_options.diag) diag_mod.gauge(.wal_bytes, stat.size);
        if (stat.size < 16 * 1024 * 1024) return;
        const checkpoint_span = if (comptime build_options.diag) diag_mod.enter(.checkpoint) else {};
        defer if (comptime build_options.diag) diag_mod.leave(checkpoint_span);
        self.work_remaining = 1000;
        var row = try self.statement("PRAGMA wal_checkpoint(TRUNCATE);");
        defer row.deinit();
        if (!try row.row()) return error.DatabaseFailure;
        // Why: wal_checkpoint returns 1 in its first column when the checkpoint was blocked; 5 is SQLITE_BUSY (sqlite3.h).
        if (try row.signed(0) != 0) {
            self.last_error_code = 5;
            return error.Busy;
        }
    }

    pub fn beginWrite(self: *Store) Error!void {
        return self.beginClassWrite(.obligation);
    }
    pub fn beginIntakeWrite(self: *Store, pages: u64) Error!void {
        try self.beginClassWrite(.intake);
        self.admitIntake(pages) catch |failure| {
            self.rollback();
            return failure;
        };
    }
    pub fn beginClassWrite(self: *Store, class: budget.Class) Error!void {
        try self.usable();
        // Why: A startup admission already holds the write transaction; its operations nest as savepoints through beginAdmissionWrite.
        if (self.startup_admission) return error.DatabaseFailure;
        if (self.runtime_path) |path| try self.maintainWal(path);
        {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.begin) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            // Why: IMMEDIATE takes the write lock at BEGIN, so a busy database fails here rather than at the first write.
            try self.exec("BEGIN IMMEDIATE;");
        }
        self.admission = class;
        self.retry_detail_outer = self.retry_detail_releases.mark();
        self.retry_detail_budget = .{};
        self.retry_admission_work_left = 256;
        if (comptime build_options.diag) self.diagMarkChanges();
        self.row_tallies = .{};
        self.noted_count = 0;
        self.noted_ambiguous = false;
    }

    pub fn beginStartupAdmission(self: *Store) Error!void {
        try self.beginWrite();
        self.startup_admission = true;
        self.startup_rebind_effects_changed = false;
    }
    pub fn finishStartupAdmission(self: *Store) Error!void {
        if (!self.startup_admission or self.startup_operation) return error.DatabaseFailure;
        self.exec("COMMIT;") catch |failure| {
            if (self.startup_rebind_effects_changed) self.reopen_required = true;
            self.startup_rebind_effects_changed = false;
            return failure;
        };
        if (comptime build_options.diag) self.diagCommitted();
        self.startup_admission = false;
        self.retry_detail_outer = null;
        const changed = self.startup_rebind_effects_changed;
        self.startup_rebind_effects_changed = false;
        if (changed) {
            if (self.effect_invalidation) |hook| hook.invalidate(hook.context);
            self.effect_publication_epoch +|= 1;
            const epoch = self.effect_publication_epoch;
            self.attributed_changes[@intCast(epoch % attribution_ring)] = .{ .epoch = epoch, .count = 0 };
        }
    }
    pub fn abortStartupAdmission(self: *Store) void {
        self.startup_rebind_effects_changed = false;
        if (!self.startup_admission) return;
        self.startup_admission = false;
        self.startup_operation = false;
        self.rollback();
    }
    pub fn startupAdmissionActive(self: *const Store) bool {
        return self.startup_admission and !self.startup_operation and !self.reopen_required and self.api.get_autocommit(self.db) == 0;
    }
    fn beginStartupOperation(self: *Store) Error!void {
        try self.usable();
        if (!self.startupAdmissionActive()) return error.DatabaseFailure;
        self.work_remaining = 1000;
        self.retry_admission_work_left = 256;
        self.row_tallies = .{};
        try self.exec("SAVEPOINT native_startup_operation;");
        self.retry_detail_startup = self.retry_detail_releases.mark();
        self.startup_operation = true;
        self.noted_count = 0;
        self.noted_ambiguous = false;
    }
    pub fn beginAdmissionWrite(self: *Store) Error!void {
        if (self.startup_admission) return self.beginStartupOperation();
        try self.beginWrite();
    }
    pub fn beginRead(self: *Store) Error!void {
        if (self.startup_admission) return self.beginStartupOperation();
        try self.exec("BEGIN;");
    }
    pub fn commitTransaction(self: *Store) Error!void {
        const diag_span = if (comptime build_options.diag) diag_mod.enter(.commit) else {};
        defer if (comptime build_options.diag) diag_mod.leave(diag_span);
        self.row_tallies = .{};
        defer self.admission = .obligation;
        if (!self.startup_admission) {
            try self.assertIntake();
            try self.exec("COMMIT;");
            self.retry_detail_outer = null;
            if (comptime build_options.diag) self.diagCommitted();
            return;
        }
        if (!self.startup_operation or self.api.get_autocommit(self.db) != 0) return error.DatabaseFailure;
        try self.exec("RELEASE native_startup_operation;");
        self.startup_operation = false;
    }

    // Holds: A record transaction publishes only the owner changes left after savepoint rollback.
    pub fn commitRecordTransaction(self: *Store) Error!void {
        return self.commitEffectTransaction(self.noted_count != 0);
    }

    // Holds: Effect views are invalidated before COMMIT and never restored here, so a failed COMMIT leaves them invalid.
    pub fn commitEffectTransaction(self: *Store, changed: bool) Error!void {
        if (changed) if (self.effect_invalidation) |hook| hook.invalidate(hook.context);
        try self.commitTransaction();
        if (changed) {
            self.effect_publication_epoch +|= 1;
            const epoch = self.effect_publication_epoch;
            var slot = AttributedChange{ .epoch = epoch, .count = if (self.noted_ambiguous) 0 else self.noted_count };
            slot.keys = self.noted_keys;
            self.attributed_changes[@intCast(epoch % attribution_ring)] = slot;
        }
        self.noted_count = 0;
        self.noted_ambiguous = false;
    }
    // Holds: A table is counted once per transaction; insertedRows and removedRows adjust the tally and deletedRows discards it.
    pub fn tableRows(self: *Store, table: TalliedTable) Error!i64 {
        switch (table) {
            inline else => |known| {
                const tally = &@field(self.row_tallies, @tagName(known));
                if (tally.* == null) {
                    const diag_span = if (comptime build_options.diag) diag_mod.enter(.capacity_count) else {};
                    defer if (comptime build_options.diag) diag_mod.leave(diag_span);
                    tally.* = try self.integer("SELECT count(*) FROM " ++ @tagName(known) ++ ";");
                }
                return tally.*.?;
            },
        }
    }
    pub fn insertedRows(self: *Store, table: TalliedTable, rows: i64) void {
        switch (table) {
            inline else => |known| if (@field(self.row_tallies, @tagName(known))) |*tally| {
                tally.* += rows;
            },
        }
    }
    pub fn removedRows(self: *Store, table: TalliedTable, rows: i64) void {
        switch (table) {
            inline else => |known| if (@field(self.row_tallies, @tagName(known))) |*tally| {
                tally.* -= rows;
            },
        }
    }
    pub fn deletedRows(self: *Store, table: TalliedTable) void {
        switch (table) {
            inline else => |known| @field(self.row_tallies, @tagName(known)) = null,
        }
    }
    pub const attribution_ring = 256;
    pub const attribution_batch = @import("group_commit.zig").max_batch_records;
    pub const AttributedChange = struct {
        epoch: u64 = 0,
        count: u8 = 0,
        keys: [attribution_batch]effects.Hash = undefined,
        pub fn slice(self: *const AttributedChange) []const effects.Hash {
            return self.keys[0..self.count];
        }
    };
    pub fn noteEffectChange(self: *Store, key: effects.Hash) void {
        for (self.noted_keys[0..self.noted_count]) |noted| if (std.mem.eql(u8, &noted, &key)) return;
        if (self.noted_count == attribution_batch) {
            self.noted_ambiguous = true;
            return;
        }
        self.noted_keys[self.noted_count] = key;
        self.noted_count += 1;
    }
    pub fn attributedChange(self: *const Store, epoch: u64) ?*const AttributedChange {
        if (epoch == 0) return null;
        const slot = &self.attributed_changes[@intCast(epoch % attribution_ring)];
        return if (slot.epoch == epoch and slot.count != 0) slot else null;
    }

    const SchemaMethods = @import("schema.zig").Methods(@This());
    pub const prepareCurrentSchema = SchemaMethods.prepareCurrentSchema;
    pub const requireCurrentSchemaReady = SchemaMethods.requireCurrentSchemaReady;
    pub const chainSchema = SchemaMethods.chainSchema;
    pub const enableLoadRepair = SchemaMethods.enableLoadRepair;
    pub const enableReceipts = SchemaMethods.enableReceipts;
    pub const validateReceiptIdentity = SchemaMethods.validateReceiptIdentity;
    pub const enableNativeTime = SchemaMethods.enableNativeTime;
    pub const enableDetection = SchemaMethods.enableDetection;
    pub const enableClockRecovery = SchemaMethods.enableClockRecovery;
    pub const enableJournalDetection = SchemaMethods.enableJournalDetection;
    pub const enableRetry = SchemaMethods.enableRetry;
    pub const enableConsumers = SchemaMethods.enableConsumers;
    pub const enableConsumerManifests = SchemaMethods.enableConsumerManifests;
    pub const enableConfirmedHistory = SchemaMethods.enableConfirmedHistory;
    pub const enableMaintenance = SchemaMethods.enableMaintenance;
    pub const enableCleanup = SchemaMethods.enableCleanup;
    pub const enableRetryLeases = SchemaMethods.enableRetryLeases;
    pub const enableApplicationHistory = SchemaMethods.enableApplicationHistory;
    pub const enableEscalation = SchemaMethods.enableEscalation;
    pub const enableCanonicalEffects = SchemaMethods.enableCanonicalEffects;
    pub const enableHistoryResets = SchemaMethods.enableHistoryResets;
    pub const enableActionTargets = SchemaMethods.enableActionTargets;
    pub const enableAdminState = SchemaMethods.enableAdminState;
    pub const enableMigrationState = SchemaMethods.enableMigrationState;
    pub const enableRuntimeState = SchemaMethods.enableRuntimeState;
    pub const enableParityState = SchemaMethods.enableParityState;

    pub const CursorRebinding = struct { old: [32]u8, new: [32]u8 };
    pub const PolicyTransition = struct { jail: []const u8, generation: [32]u8, next_generation: [32]u8, expected: retry.Policy, next: retry.Policy, cursor_rebinding: ?CursorRebinding = null };
    const AdminMethods = @import("admin.zig").Methods(@This());
    pub const ConfigIgnoreUpdate = AdminMethods.ConfigIgnoreUpdate;
    pub const ConfigConsumerUpdate = AdminMethods.ConfigConsumerUpdate;
    pub const commitReloadGeneration = AdminMethods.commitReloadGeneration;
    pub const ConfigGenerationRecord = AdminMethods.ConfigGenerationRecord;
    pub const ConfigGenerationJail = AdminMethods.ConfigGenerationJail;
    pub const recordConfigGeneration = AdminMethods.recordConfigGeneration;
    pub const ConfigGenerationHead = AdminMethods.ConfigGenerationHead;
    pub const latestConfigGeneration = AdminMethods.latestConfigGeneration;
    pub const AdminKind = AdminMethods.AdminKind;
    pub const AdminOutcome = AdminMethods.AdminOutcome;
    pub const admin_request_retention = AdminMethods.admin_request_retention;
    pub const admin_request_max_age_us = AdminMethods.admin_request_max_age_us;
    pub const AdminRequestRecord = AdminMethods.AdminRequestRecord;
    pub const adminDecisionId = AdminMethods.adminDecisionId;
    pub const AdminReplay = AdminMethods.AdminReplay;
    pub const AdminAdmission = AdminMethods.AdminAdmission;
    pub const JailAdminState = AdminMethods.JailAdminState;
    pub const admitAdminRequest = AdminMethods.admitAdminRequest;
    pub const finishAdminRequest = AdminMethods.finishAdminRequest;
    pub const updateJailDisableOutcome = AdminMethods.updateJailDisableOutcome;
    pub const jailAdminState = AdminMethods.jailAdminState;
    pub const currentOwner = AdminMethods.currentOwner;
    pub const historyResetRevision = AdminMethods.historyResetRevision;

    const MigrationMethods = @import("migration.zig").Methods(@This());
    pub const MigrationState = MigrationMethods.MigrationState;
    pub const MigrationStep = MigrationMethods.MigrationStep;
    pub const MigrationOutcome = MigrationMethods.MigrationOutcome;
    pub const MigrationRun = MigrationMethods.MigrationRun;
    pub const MigrationStepRow = MigrationMethods.MigrationStepRow;
    pub const createMigrationRun = MigrationMethods.createMigrationRun;
    pub const migrationRun = MigrationMethods.migrationRun;
    pub const beginMigrationStep = MigrationMethods.beginMigrationStep;
    pub const finishMigrationStep = MigrationMethods.finishMigrationStep;
    pub const migrationSteps = MigrationMethods.migrationSteps;
    pub const StagedOwnerRow = MigrationMethods.StagedOwnerRow;
    pub const StagedHistoryRow = MigrationMethods.StagedHistoryRow;
    pub const canonical_scope_bytes = MigrationMethods.canonical_scope_bytes;
    pub const stageMigrationRows = MigrationMethods.stageMigrationRows;
    pub const StagedCounts = MigrationMethods.StagedCounts;
    pub const stagedMigrationCounts = MigrationMethods.stagedMigrationCounts;
    pub const JailGeneration = MigrationMethods.JailGeneration;
    pub const activateStagedOwners = MigrationMethods.activateStagedOwners;
    pub const MigrationDeltaKind = MigrationMethods.MigrationDeltaKind;
    pub const MigrationCarryBack = MigrationMethods.MigrationCarryBack;
    pub const MigrationDelta = MigrationMethods.MigrationDelta;
    pub const planMigrationDeltas = MigrationMethods.planMigrationDeltas;
    pub const recordMigrationDeltas = MigrationMethods.recordMigrationDeltas;
    pub const releaseMigrationOwners = MigrationMethods.releaseMigrationOwners;
    pub const migrationOwnersRemaining = MigrationMethods.migrationOwnersRemaining;
    pub const PendingStep = MigrationMethods.PendingStep;
    pub const pendingMigrationStep = MigrationMethods.pendingMigrationStep;
    pub const migrationStagedKeys = MigrationMethods.migrationStagedKeys;
    pub const markMigrationDeltasApplied = MigrationMethods.markMigrationDeltasApplied;
    pub const migrationStepSucceeded = MigrationMethods.migrationStepSucceeded;
    pub const migrationActivatedKeys = MigrationMethods.migrationActivatedKeys;
    pub const migrationStepDetail = MigrationMethods.migrationStepDetail;

    const LoadRepairMigrationMethods = @import("load_repair_migration.zig").Methods(@This());
    pub const loadRepairStatus = LoadRepairMigrationMethods.loadRepairStatus;
    pub const loadRepairProgress = LoadRepairMigrationMethods.loadRepairProgress;
    pub const stepLoadRepairMigration = LoadRepairMigrationMethods.stepLoadRepairMigration;
    pub const takeSchemaBackup = LoadRepairMigrationMethods.takeSchemaBackup;
    pub const prepareSchemaBackup = LoadRepairMigrationMethods.prepareSchemaBackup;
    pub const takeEffectEvidenceBackup = LoadRepairMigrationMethods.takeEffectEvidenceBackup;
    pub const ensureLoadRepairPrerequisites = LoadRepairMigrationMethods.ensureLoadRepairPrerequisites;

    const IgnoreEntriesMethods = @import("ignore_entries.zig").Methods(@This());
    pub const IgnoreJailCount = IgnoreEntriesMethods.IgnoreJailCount;
    pub const addIgnoreEntry = IgnoreEntriesMethods.addIgnoreEntry;
    pub const removeIgnoreEntry = IgnoreEntriesMethods.removeIgnoreEntry;
    pub const ignoreEntries = IgnoreEntriesMethods.ignoreEntries;
    pub const ignoreEntriesTx = IgnoreEntriesMethods.ignoreEntriesTx;
    pub const expireIgnoreEntries = IgnoreEntriesMethods.expireIgnoreEntries;
    pub const ignoreEntryJails = IgnoreEntriesMethods.ignoreEntryJails;
    pub const ignoreEntryJailsTx = IgnoreEntriesMethods.ignoreEntryJailsTx;

    const ContinuityMethods = @import("continuity.zig").Methods(@This());
    pub const CheckpointReset = ContinuityMethods.CheckpointReset;
    pub const recordContinuityLoss = ContinuityMethods.recordContinuityLoss;
    pub const retireSourceCheckpoint = ContinuityMethods.retireSourceCheckpoint;
    pub const continuityEvents = ContinuityMethods.continuityEvents;
    pub const continuitySummary = ContinuityMethods.continuitySummary;
    pub const lossForIncarnation = ContinuityMethods.lossForIncarnation;

    const FootprintMethods = @import("footprint.zig").Methods(@This());
    pub const usedPages = FootprintMethods.usedPages;
    pub const stateFileFootprint = FootprintMethods.stateFileFootprint;
    pub const footprint = FootprintMethods.footprint;

    const BudgetMethods = budget.Methods(@This());
    pub const owedPages = BudgetMethods.owedPages;
    pub const admitIntake = BudgetMethods.admitIntake;
    pub const assertIntake = BudgetMethods.assertIntake;

    const BanOriginsMethods = @import("ban_origins.zig").Methods(@This());
    pub const applyBanList = BanOriginsMethods.applyBanList;
    pub const originForScope = BanOriginsMethods.originForScope;

    const RetryReleaseMethods = @import("retry_release.zig").Methods(@This());
    pub const closeRetryDecisionsTx = RetryReleaseMethods.closeRetryDecisionsTx;
    pub const releaseRetryDecision = RetryReleaseMethods.releaseRetryDecision;

    const GroupCommitMethods = @import("group_commit.zig").Methods(@This());
    pub const beginBatch = GroupCommitMethods.beginBatch;
    pub const openBatchRecord = GroupCommitMethods.openBatchRecord;
    pub const closeBatchRecord = GroupCommitMethods.closeBatchRecord;
    pub const dropBatchRecord = GroupCommitMethods.dropBatchRecord;
    pub const commitBatch = GroupCommitMethods.commitBatch;

    const SourceRepairMethods = @import("source_repair.zig").Methods(@This());
    pub const repairSourceOnline = SourceRepairMethods.repairSourceOnline;

    const EffectRepairMethods = @import("effect_repair.zig").Methods(@This());
    pub const EffectEvidencePage = EffectRepairMethods.EffectEvidencePage;
    pub const effectEvidencePage = EffectRepairMethods.effectEvidencePage;

    const JailLifecycleMethods = @import("jail_lifecycle.zig").Methods(@This());
    pub const JailRetirementIntent = JailLifecycleMethods.JailRetirementIntent;
    pub const JailRetirementPhase = JailLifecycleMethods.JailRetirementPhase;
    pub const JailRetirementCursor = JailLifecycleMethods.JailRetirementCursor;
    pub const JailRetirementFinishProof = JailLifecycleMethods.JailRetirementFinishProof;
    pub const JailRetirementReconciliation = JailLifecycleMethods.JailRetirementReconciliation;
    pub const JailRetirementPage = JailLifecycleMethods.JailRetirementPage;
    pub const jailRetirement = JailLifecycleMethods.jailRetirement;
    pub const jailRetirements = JailLifecycleMethods.jailRetirements;
    pub const jailRetirementOwnerKeys = JailLifecycleMethods.jailRetirementOwnerKeys;
    pub const jailRetirementOwnerBefore = JailLifecycleMethods.jailRetirementOwnerBefore;
    pub const beginJailRetirementTx = JailLifecycleMethods.beginJailRetirementTx;
    pub const beginJailRetirement = JailLifecycleMethods.beginJailRetirement;
    pub const retireJailPage = JailLifecycleMethods.retireJailPage;
    pub const finishJailRetirement = JailLifecycleMethods.finishJailRetirement;
    pub const unconfiguredJails = JailLifecycleMethods.unconfiguredJails;

    const ConfigDeadlinesMethods = @import("config_deadlines.zig").Methods(@This());
    pub const applyConfigDeadlines = ConfigDeadlinesMethods.applyConfigDeadlines;
    pub const configEntryDeadlines = ConfigDeadlinesMethods.configEntryDeadlines;
    pub const previewConfigDeadlines = ConfigDeadlinesMethods.previewConfigDeadlines;

    const DiagChecksMethods = @import("diag_checks.zig").Methods(@This());
    pub const diagMarkChanges = DiagChecksMethods.diagMarkChanges;
    pub const diagCommitted = DiagChecksMethods.diagCommitted;
    pub const diagSweep = DiagChecksMethods.diagSweep;

    const MaintenanceMethods = @import("maintenance.zig").Methods(@This());
    pub const adminRevision = MaintenanceMethods.adminRevision;
    pub const maintenanceRevision = MaintenanceMethods.maintenanceRevision;
    pub const maintenanceConsumerRevision = MaintenanceMethods.maintenanceConsumerRevision;
    pub const maintenanceEffectRevision = MaintenanceMethods.maintenanceEffectRevision;
    pub const cleanupClock = MaintenanceMethods.cleanupClock;
    pub const finishCleanupClock = MaintenanceMethods.finishCleanupClock;
    pub const HistoryRetention = MaintenanceMethods.HistoryRetention;
    pub const MaintenanceRequest = MaintenanceMethods.MaintenanceRequest;
    pub const ShedCounts = MaintenanceMethods.ShedCounts;
    pub const maintenanceStep = MaintenanceMethods.maintenanceStep;
    pub const shedStep = MaintenanceMethods.shedStep;

    const RecordCleanupMethods = @import("record_cleanup.zig").Methods(@This());
    pub const InternalSource = RecordCleanupMethods.InternalSource;
    pub const RecordCleanup = RecordCleanupMethods.RecordCleanup;
    pub const max_cleanup_groups = RecordCleanupMethods.max_cleanup_groups;
    pub const releasePreviousRecords = RecordCleanupMethods.releasePreviousRecords;
    pub const releaseHistoryRecords = RecordCleanupMethods.releaseHistoryRecords;
    pub const retireMaintenanceHeadersTx = RecordCleanupMethods.retireMaintenanceHeadersTx;
    pub const cleanupRecords = RecordCleanupMethods.cleanupRecords;
    pub const RetiredRecordProgress = RecordCleanupMethods.RetiredRecordProgress;
    pub const retireRecordGroupsTx = RecordCleanupMethods.retireRecordGroupsTx;
    pub const MaintenanceValidation = RecordCleanupMethods.MaintenanceValidation;
    pub const validateMaintenanceTurn = RecordCleanupMethods.validateMaintenanceTurn;
    pub const finishMaintenanceValidation = RecordCleanupMethods.finishMaintenanceValidation;

    const RetryRetirementMethods = @import("retry_retirement.zig").Methods(@This());
    pub const CleanupFence = RetryRetirementMethods.CleanupFence;
    pub const RetryRetirementCandidate = RetryRetirementMethods.RetryRetirementCandidate;
    pub const retryRetirementCandidate = RetryRetirementMethods.retryRetirementCandidate;
    pub const retiredTotal = RetryRetirementMethods.retiredTotal;
    pub const changeRetiredTotal = RetryRetirementMethods.changeRetiredTotal;
    pub const readRetired = RetryRetirementMethods.readRetired;
    pub const retireRetrySubject = RetryRetirementMethods.retireRetrySubject;
    pub const max_retirement_batch = RetryRetirementMethods.max_retirement_batch;
    pub const RetirementBatch = RetryRetirementMethods.RetirementBatch;
    pub const retireRetrySubjects = RetryRetirementMethods.retireRetrySubjects;

    const HistoryMethods = @import("history.zig").Methods(@This());
    pub const confirmedEffectPageTx = HistoryMethods.confirmedEffectPageTx;
    pub const confirmedHistoryStartTx = HistoryMethods.confirmedHistoryStartTx;
    pub const confirmedHistoryStart = HistoryMethods.confirmedHistoryStart;
    pub const confirmedEffectPage = HistoryMethods.confirmedEffectPage;
    pub const retainedMatchesForEventsTx = HistoryMethods.retainedMatchesForEventsTx;
    pub const retainedMatchesForOwnersTx = HistoryMethods.retainedMatchesForOwnersTx;
    pub const resetHistory = HistoryMethods.resetHistory;
    pub const validateConfirmedEffectPage = HistoryMethods.validateConfirmedEffectPage;
    pub const canonicalHistoryManifest = HistoryMethods.canonicalHistoryManifest;
    pub const bootstrapConfirmedHistory = HistoryMethods.bootstrapConfirmedHistory;
    pub const max_history_commit_pages = HistoryMethods.max_history_commit_pages;
    pub const HistoryCommit = HistoryMethods.HistoryCommit;
    pub const HistoryProgress = HistoryMethods.HistoryProgress;
    pub const commitConfirmedHistory = HistoryMethods.commitConfirmedHistory;
    pub const commitConfirmedHistoryGroup = HistoryMethods.commitConfirmedHistoryGroup;

    const HistoryRetentionMethods = @import("history_retention.zig").Methods(@This());
    const RetryDetailMethods = retry_details.Methods(@This());
    pub const noteRetryDetailRelease = RetryDetailMethods.noteRetryDetailRelease;
    pub const reserveRetryDetailTx = RetryDetailMethods.reserveRetryDetailTx;
    pub const reclaimRetryDetails = RetryDetailMethods.reclaimRetryDetails;
    pub const JailRetentionLimit = HistoryRetentionMethods.JailRetentionLimit;
    pub const RetentionUpdate = HistoryRetentionMethods.RetentionUpdate;
    pub const RetentionPolicy = HistoryRetentionMethods.RetentionPolicy;
    pub const RetentionOutcome = HistoryRetentionMethods.RetentionOutcome;
    pub const history_overload_events = HistoryRetentionMethods.history_overload_events;
    pub const readRetentionPolicy = HistoryRetentionMethods.readRetentionPolicy;
    pub const effectiveHistoryLimitTx = HistoryRetentionMethods.effectiveHistoryLimitTx;
    pub const historyLimitForJailTx = HistoryRetentionMethods.historyLimitForJailTx;
    pub const applyRetentionPolicyTx = HistoryRetentionMethods.applyRetentionPolicyTx;
    pub const setRetentionPolicies = HistoryRetentionMethods.setRetentionPolicies;
    pub const setRetentionPolicy = HistoryRetentionMethods.setRetentionPolicy;
    pub const retainDetailDeferredTx = HistoryRetentionMethods.retainDetailDeferredTx;
    pub const refreshRetainedSubjectTx = HistoryRetentionMethods.refreshRetainedSubjectTx;
    pub const clearConfirmedRetryEvidenceTx = HistoryRetentionMethods.clearConfirmedRetryEvidenceTx;
    pub const historyRetentionStep = HistoryRetentionMethods.historyRetentionStep;
    pub const shedHistoryPage = HistoryRetentionMethods.shedHistoryPage;

    const ActionTargetsMethods = @import("action_targets.zig").Methods(@This());
    pub const prepareActionTargetsTx = ActionTargetsMethods.prepareActionTargetsTx;
    pub const actionTargets = ActionTargetsMethods.actionTargets;
    pub const markActionTargetDispatched = ActionTargetsMethods.markActionTargetDispatched;
    pub const settleActionTargetsTx = ActionTargetsMethods.settleActionTargetsTx;
    pub const settleActionTarget = ActionTargetsMethods.settleActionTarget;
    pub const unsettledActionScope = ActionTargetsMethods.unsettledActionScope;

    const PruneMethods = @import("prune.zig").Methods(@This());
    pub const ReclaimOutcome = PruneMethods.ReclaimOutcome;
    pub const reclaimObsoleteOne = PruneMethods.reclaimObsoleteOne;
    pub const reclaimCustomCompatibilityPage = PruneMethods.reclaimCustomCompatibilityPage;
    pub const PruneResult = PruneMethods.PruneResult;
    pub const max_prune_batch = PruneMethods.max_prune_batch;
    pub const pruneSpentEffects = PruneMethods.pruneSpentEffects;

    const EffectsMethods = @import("effects.zig").Methods(@This());
    pub const evictMemoryRows = EffectsMethods.evictMemoryRows;
    pub const enableEffects = EffectsMethods.enableEffects;
    pub const effectSchema = EffectsMethods.effectSchema;
    pub const enableTimeProvenance = EffectsMethods.enableTimeProvenance;
    pub const effectBlob = EffectsMethods.effectBlob;
    pub const decodeStoredScope = EffectsMethods.decodeStoredScope;
    pub const effectLease = EffectsMethods.effectLease;
    pub const originSql = EffectsMethods.originSql;
    pub const storedOrigin = EffectsMethods.storedOrigin;
    pub const bindEffectLease = EffectsMethods.bindEffectLease;
    pub const readInstallation = EffectsMethods.readInstallation;
    pub const admitInstallation = EffectsMethods.admitInstallation;
    pub const effectClock = EffectsMethods.effectClock;
    pub const commitEffectClock = EffectsMethods.commitEffectClock;
    pub const advanceEffectSnapshot = EffectsMethods.advanceEffectSnapshot;
    pub const ReserveCost = EffectsMethods.ReserveCost;
    pub const observations_per_intent = EffectsMethods.observations_per_intent;
    pub const reserveEffectRows = EffectsMethods.reserveEffectRows;
    pub const LiveOwnerRecount = EffectsMethods.LiveOwnerRecount;
    pub const reconcileLiveOwners = EffectsMethods.reconcileLiveOwners;
    pub const decodeEffect = EffectsMethods.decodeEffect;
    pub const readEffect = EffectsMethods.readEffect;
    pub const EffectWithOwners = EffectsMethods.EffectWithOwners;
    pub const readEffectWithOwners = EffectsMethods.readEffectWithOwners;
    pub const effectPage = EffectsMethods.effectPage;
    pub const effectPageWithOwners = EffectsMethods.effectPageWithOwners;
    pub const readOwners = EffectsMethods.readOwners;
    pub const effectOwners = EffectsMethods.effectOwners;
    pub const OperatorOwner = EffectsMethods.OperatorOwner;
    pub const owner_page_rows = EffectsMethods.owner_page_rows;
    pub const operatorOwnerPage = EffectsMethods.operatorOwnerPage;
    pub const operatorOwnersForScope = EffectsMethods.operatorOwnersForScope;

    const EffectOwnersMethods = @import("effect_owners.zig").Methods(@This());
    pub const retireOwnerDecisionTx = EffectOwnersMethods.retireOwnerDecisionTx;
    pub const replaceEffectIntent = EffectOwnersMethods.replaceEffectIntent;
    pub const setOwnerTx = EffectOwnersMethods.setOwnerTx;
    pub const setOwnerReservedTx = EffectOwnersMethods.setOwnerReservedTx;
    pub const setOwner = EffectOwnersMethods.setOwner;
    pub const setOwnerFromCanonical = EffectOwnersMethods.setOwnerFromCanonical;
    pub const transitionOwnerTx = EffectOwnersMethods.transitionOwnerTx;
    pub const transitionOwnerReservedTx = EffectOwnersMethods.transitionOwnerReservedTx;
    pub const transitionOwner = EffectOwnersMethods.transitionOwner;
    pub const jail_disable_page_rows = EffectOwnersMethods.jail_disable_page_rows;
    pub const JailDisablePage = EffectOwnersMethods.JailDisablePage;
    pub const releaseDisabledJailPage = EffectOwnersMethods.releaseDisabledJailPage;

    const EffectSettlementMethods = @import("effect_settlement.zig").Methods(@This());
    pub const effectObservationId = EffectSettlementMethods.effectObservationId;
    pub const validateJailRetirementReconciliation = EffectSettlementMethods.validateJailRetirementReconciliation;
    pub const settleJailRetirementReconciliation = EffectSettlementMethods.settleJailRetirementReconciliation;
    pub const settleOutcome = EffectSettlementMethods.settleOutcome;
    pub const settleExpired = EffectSettlementMethods.settleExpired;
    pub const max_install_batch = EffectSettlementMethods.max_install_batch;
    pub const InstallItem = EffectSettlementMethods.InstallItem;
    pub const settleInstalled = EffectSettlementMethods.settleInstalled;
    pub const ExpiryItem = EffectSettlementMethods.ExpiryItem;
    pub const max_expiry_batch = EffectSettlementMethods.max_expiry_batch;
    pub const prepareExpiry = EffectSettlementMethods.prepareExpiry;
    pub const prepareExpiries = EffectSettlementMethods.prepareExpiries;
    pub const confirmedEffectEvents = EffectSettlementMethods.confirmedEffectEvents;

    const ConsumerRetryMethods = @import("consumer_retry.zig").Methods(@This());
    pub const EvictionReport = ConsumerRetryMethods.EvictionReport;
    pub const PoolOccupancy = ConsumerRetryMethods.PoolOccupancy;
    pub const admitRetry = ConsumerRetryMethods.admitRetry;
    pub const RuntimeAdmission = ConsumerRetryMethods.RuntimeAdmission;
    pub const validateRuntimeAdmissions = ConsumerRetryMethods.validateRuntimeAdmissions;
    pub const readRetryPolicy = ConsumerRetryMethods.readRetryPolicy;
    pub const retryPoliciesEqual = ConsumerRetryMethods.retryPoliciesEqual;
    pub const bindSubjectAt = ConsumerRetryMethods.bindSubjectAt;
    pub const bindSubject = ConsumerRetryMethods.bindSubject;
    pub const readRetryState = ConsumerRetryMethods.readRetryState;
    pub const retryState = ConsumerRetryMethods.retryState;
    pub const validateRuntimeOwnerNames = ConsumerRetryMethods.validateRuntimeOwnerNames;
    pub const validateCustomSourceManifests = ConsumerRetryMethods.validateCustomSourceManifests;
    pub const validateConsumerOwnership = ConsumerRetryMethods.validateConsumerOwnership;
    pub const ActiveDecision = ConsumerRetryMethods.ActiveDecision;
    pub const retryStateRevision = ConsumerRetryMethods.retryStateRevision;
    pub const validateRetry = ConsumerRetryMethods.validateRetry;
    pub const decodeRetrySubject = ConsumerRetryMethods.decodeRetrySubject;
    pub const retryDecisions = ConsumerRetryMethods.retryDecisions;
    pub const evictIdleSubject = ConsumerRetryMethods.evictIdleSubject;
    pub const evictionCount = ConsumerRetryMethods.evictionCount;
    pub const commitRetry = ConsumerRetryMethods.commitRetry;

    const ConsumerManifestsMethods = @import("consumer_manifests.zig").Methods(@This());
    pub const ManifestStatus = ConsumerManifestsMethods.ManifestStatus;
    pub const ManifestSnapshot = ConsumerManifestsMethods.ManifestSnapshot;
    pub const ManifestKey = ConsumerManifestsMethods.ManifestKey;
    pub const ManifestPage = ConsumerManifestsMethods.ManifestPage;
    pub const consumerHash = ConsumerManifestsMethods.consumerHash;
    pub const consumerRevision = ConsumerManifestsMethods.consumerRevision;
    pub const bumpConsumerRevision = ConsumerManifestsMethods.bumpConsumerRevision;
    pub const consumerManifestKeysPage = ConsumerManifestsMethods.consumerManifestKeysPage;
    pub const requireManifestSchema = ConsumerManifestsMethods.requireManifestSchema;
    pub const manifestExists = ConsumerManifestsMethods.manifestExists;
    pub const checkManifest = ConsumerManifestsMethods.checkManifest;
    pub const checkRequiredState = ConsumerManifestsMethods.checkRequiredState;
    pub const retireJailManifestTx = ConsumerManifestsMethods.retireJailManifestTx;
    pub const retireManifestGroupTx = ConsumerManifestsMethods.retireManifestGroupTx;
    pub const admitManifestTx = ConsumerManifestsMethods.admitManifestTx;
    pub const consumerManifestSnapshot = ConsumerManifestsMethods.consumerManifestSnapshot;
    pub const validateConsumerManifestSnapshot = ConsumerManifestsMethods.validateConsumerManifestSnapshot;
    pub const checkManifestBatch = ConsumerManifestsMethods.checkManifestBatch;
    pub const readyManifest = ConsumerManifestsMethods.readyManifest;
    pub const commitConsumerInput = ConsumerManifestsMethods.commitConsumerInput;
    pub const bootstrapConsumerManifest = ConsumerManifestsMethods.bootstrapConsumerManifest;
    pub const applyConsumerInputTx = ConsumerManifestsMethods.applyConsumerInputTx;
    pub const ConsumerSnapshot = ConsumerManifestsMethods.ConsumerSnapshot;
    pub const bindConsumerKey = ConsumerManifestsMethods.bindConsumerKey;
    pub const consumerSnapshot = ConsumerManifestsMethods.consumerSnapshot;
    pub const checkConsumerBatch = ConsumerManifestsMethods.checkConsumerBatch;
    pub const checkConsumerTime = ConsumerManifestsMethods.checkConsumerTime;
    pub const commitConsumerClock = ConsumerManifestsMethods.commitConsumerClock;
    pub const writeConsumerBatch = ConsumerManifestsMethods.writeConsumerBatch;
    pub const RekeyReport = ConsumerManifestsMethods.RekeyReport;
    pub const CursorRekey = ConsumerManifestsMethods.CursorRekey;
    pub const OwnerHeld = ConsumerManifestsMethods.OwnerHeld;
    pub const rekeySavedGenerations = ConsumerManifestsMethods.rekeySavedGenerations;
    pub const rekeyGenerationTablesTx = ConsumerManifestsMethods.rekeyGenerationTablesTx;
    pub const GenerationRepair = ConsumerManifestsMethods.GenerationRepair;
    pub const completeGenerationRekey = ConsumerManifestsMethods.completeGenerationRekey;
    pub const rekeyOwnersTx = ConsumerManifestsMethods.rekeyOwnersTx;
    pub const readRekeyOwnerRowTx = ConsumerManifestsMethods.readRekeyOwnerRowTx;
    pub const rekeyOwnerHeldTx = ConsumerManifestsMethods.rekeyOwnerHeldTx;

    const SharedDnsMethods = @import("shared_dns.zig").Methods(@This());
    pub const DnsRetirement = SharedDnsMethods.DnsRetirement;
    pub const DnsRetirementCommit = SharedDnsMethods.DnsRetirementCommit;
    pub const DnsRetired = SharedDnsMethods.DnsRetired;
    pub const DnsRetirementOutcome = SharedDnsMethods.DnsRetirementOutcome;
    pub const retireDnsResult = SharedDnsMethods.retireDnsResult;
    pub const UnusedSharedDnsPage = SharedDnsMethods.UnusedSharedDnsPage;
    pub const retireUnusedSharedDnsPage = SharedDnsMethods.retireUnusedSharedDnsPage;

    const RetryProjectionMethods = @import("retry_projection.zig").Methods(@This());
    pub const RetryAdmissionProgress = RetryProjectionMethods.RetryAdmissionProgress;
    pub const RetryPoolSample = RetryProjectionMethods.RetryPoolSample;
    pub const RetryJailSummary = RetryProjectionMethods.RetryJailSummary;
    pub const RetryAdmissionVictim = RetryProjectionMethods.RetryAdmissionVictim;
    pub const prepareRetryAdmissionView = RetryProjectionMethods.prepareRetryAdmissionView;
    pub const requireRetryProjectionMutationTx = RetryProjectionMethods.requireRetryProjectionMutationTx;
    pub const admitRetryProjectionJailTx = RetryProjectionMethods.admitRetryProjectionJailTx;
    pub const changeRetryJailSummaryTx = RetryProjectionMethods.changeRetryJailSummaryTx;
    pub const retryJailSummary = RetryProjectionMethods.retryJailSummary;
    pub const syncRetryProjectionRowTx = RetryProjectionMethods.syncRetryProjectionRowTx;
    pub const removeRetryProjectionRowTx = RetryProjectionMethods.removeRetryProjectionRowTx;
    pub const retireRetryProjectionJailTx = RetryProjectionMethods.retireRetryProjectionJailTx;
    pub const retryAdmissionStep = RetryProjectionMethods.retryAdmissionStep;
    pub const requireRetryAdmissionTimeTx = RetryProjectionMethods.requireRetryAdmissionTimeTx;
    pub const retryAdmissionCountsTx = RetryProjectionMethods.retryAdmissionCountsTx;
    pub const retryPoolOccupancy = RetryProjectionMethods.retryPoolOccupancy;
    pub const retryLiveDecisions = RetryProjectionMethods.retryLiveDecisions;
    pub const retryAdmissionVictimsTx = RetryProjectionMethods.retryAdmissionVictimsTx;

    const CustomRebindMethods = @import("custom_rebind.zig").Methods(@This());
    pub const rekeyConsumerManifestsTx = CustomRebindMethods.rekeyConsumerManifestsTx;
    pub const CustomEvidenceCursor = CustomRebindMethods.CustomEvidenceCursor;
    pub const CustomEvidence = CustomRebindMethods.CustomEvidence;
    pub const CustomRebindTarget = CustomRebindMethods.CustomRebindTarget;
    pub const CustomCheckpointRebind = CustomRebindMethods.CustomCheckpointRebind;
    pub const CustomSourceRebind = CustomRebindMethods.CustomSourceRebind;
    pub const CustomIdentityPhase = CustomRebindMethods.CustomIdentityPhase;
    pub const CustomIdentityCursor = CustomRebindMethods.CustomIdentityCursor;
    pub const CustomIdentityProgress = CustomRebindMethods.CustomIdentityProgress;
    pub const CustomIgnoreState = CustomRebindMethods.CustomIgnoreState;
    pub const customIgnoreState = CustomRebindMethods.customIgnoreState;
    pub const customEvidenceNext = CustomRebindMethods.customEvidenceNext;
    pub const rebindUnopenedCustom = CustomRebindMethods.rebindUnopenedCustom;
    pub const stageCustomIgnoreRebind = CustomRebindMethods.stageCustomIgnoreRebind;
    pub const rebindCustomSource = CustomRebindMethods.rebindCustomSource;
    pub const customIdentityStep = CustomRebindMethods.customIdentityStep;
    pub const finishCustomRebind = CustomRebindMethods.finishCustomRebind;

    const OpenMethods = @import("open.zig").Methods(@This());
    pub const open = OpenMethods.open;
    pub const openExisting = OpenMethods.openExisting;
    pub const openRuntime = OpenMethods.openRuntime;
    pub const openRuntimeDetailed = OpenMethods.openRuntimeDetailed;
    pub const openReadOnly = OpenMethods.openReadOnly;
    pub const openReadOnlyDetailed = OpenMethods.openReadOnlyDetailed;
    pub const InstallationSnapshot = OpenMethods.InstallationSnapshot;
    pub const installationSnapshotDetailed = OpenMethods.installationSnapshotDetailed;

    const ReceiptsMethods = @import("receipts.zig").Methods(@This());
    pub const receiptClock = ReceiptsMethods.receiptClock;
    pub const readRetryClock = ReceiptsMethods.readRetryClock;
    pub const admissionClock = ReceiptsMethods.admissionClock;
    pub const readAdmissionClock = ReceiptsMethods.readAdmissionClock;
    pub const readReceiptClock = ReceiptsMethods.readReceiptClock;
    pub const readTimeProvenance = ReceiptsMethods.readTimeProvenance;
    pub const pendingReceipt = ReceiptsMethods.pendingReceipt;
    pub const pendingReceiptCount = ReceiptsMethods.pendingReceiptCount;
    pub const committedReceipt = ReceiptsMethods.committedReceipt;
    pub const validateReceiptGeneration = ReceiptsMethods.validateReceiptGeneration;
    pub const visitPendingReceipts = ReceiptsMethods.visitPendingReceipts;
    pub const ReceiptStep = ReceiptsMethods.ReceiptStep;
    pub const beginReceipt = ReceiptsMethods.beginReceipt;
    pub const reserveReceiptStep = ReceiptsMethods.reserveReceiptStep;

    const RecordCommitMethods = @import("record_commit.zig").Methods(@This());
    pub const commitRecord = RecordCommitMethods.commitRecord;
    pub const validateRecord = RecordCommitMethods.validateRecord;
    pub const commitRecordStep = RecordCommitMethods.commitRecordStep;

    const SourcePositionsMethods = @import("source_positions.zig").Methods(@This());
    pub const SourceMaintenance = SourcePositionsMethods.SourceMaintenance;
    pub const RecordSequence = SourcePositionsMethods.RecordSequence;
    pub const SourceRange = SourcePositionsMethods.SourceRange;
    pub const maintenanceKey = SourcePositionsMethods.maintenanceKey;
    pub const sourceMaintenance = SourcePositionsMethods.sourceMaintenance;
    pub const recordSequence = SourcePositionsMethods.recordSequence;
    pub const recordGeneration = SourcePositionsMethods.recordGeneration;
    pub const previousRange = SourcePositionsMethods.previousRange;
    pub const advanceSourceSequence = SourcePositionsMethods.advanceSourceSequence;
    pub const sourceCursor = SourcePositionsMethods.sourceCursor;
    pub const revision = SourcePositionsMethods.revision;
    pub const Snapshot = SourcePositionsMethods.Snapshot;
    pub const snapshot = SourcePositionsMethods.snapshot;
    pub const sharedSnapshot = SourcePositionsMethods.sharedSnapshot;
    pub const checkpoint = SourcePositionsMethods.checkpoint;
    pub const visitSources = SourcePositionsMethods.visitSources;
    pub const SourcePosition = SourcePositionsMethods.SourcePosition;
    pub const readSourcePosition = SourcePositionsMethods.readSourcePosition;
    pub const PendingSource = SourcePositionsMethods.PendingSource;
    pub const readPendingSource = SourcePositionsMethods.readPendingSource;
    pub const readPendingPosition = SourcePositionsMethods.readPendingPosition;
    pub const hasRecord = SourcePositionsMethods.hasRecord;

    pub fn close(self: *Store) void {
        self.releaseStatementCache();
        _ = self.api.close(self.db);
        self.allocator.destroy(self.attributed_changes);
        self.* = undefined;
    }
    pub fn releaseStatementCache(self: *Store) void {
        const cache = self.statement_cache orelse return;
        for (cache) |slot| if (slot.stmt) |cached| {
            _ = self.api.finalize(cached);
        };
        self.allocator.destroy(cache);
        self.statement_cache = null;
    }
    pub fn check(self: *Store, rc: c_int) Error!void {
        if (rc == 0) return;
        self.last_error_code = self.failureCode(rc);
        return sqliteError(rc);
    }
    fn failureCode(self: *Store, rc: c_int) c_int {
        const extended = self.api.extended_errcode(self.db);
        return if (extended & 0xff == rc & 0xff) extended else rc;
    }
    pub fn usable(self: *Store) Error!void {
        if (self.reopen_required) return error.ReopenRequired;
    }
    pub fn canRetryInterrupted(self: *const Store, failure: anyerror) bool {
        // Why: A failed rollback or an uncertain COMMIT requires reopening the handle before any retry.
        return failure == error.Interrupted and !self.reopen_required and self.api.get_autocommit(self.db) != 0;
    }
    pub fn rollback(self: *Store) void {
        if (self.startup_admission and self.startup_operation) {
            self.retry_detail_releases.restore(self.retry_detail_startup);
        } else if (self.retry_detail_outer) |saved| {
            self.retry_detail_releases.restore(saved);
            self.retry_detail_outer = null;
        }
        self.work_remaining = 1000;
        self.row_tallies = .{};
        self.admission = .obligation;
        if (self.api.get_autocommit(self.db) != 0) {
            if (self.startup_admission) self.reopen_required = true;
            self.startup_operation = false;
            return;
        }
        if (self.startup_admission) {
            if (!self.startup_operation) {
                self.reopen_required = true;
                return;
            }
            const rc = self.api.exec(self.db, "ROLLBACK TO native_startup_operation; RELEASE native_startup_operation;", null, null, null);
            self.startup_operation = false;
            if (rc != 0) {
                self.rollback_error_code = self.failureCode(rc);
                self.reopen_required = true;
            }
            return;
        }
        const rc = self.api.exec(self.db, "ROLLBACK;", null, null, null);
        if (rc != 0) self.rollback_error_code = self.failureCode(rc);
        if (rc != 0 or self.api.get_autocommit(self.db) == 0) self.reopen_required = true;
    }
    pub fn exec(self: *Store, sql: [:0]const u8) Error!void {
        try self.usable();
        if (self.runtime_limits and self.api.get_autocommit(self.db) != 0) self.work_remaining = 1000;
        const rc = self.api.exec(self.db, sql, null, null, null);
        if (rc != 0 and std.mem.eql(u8, sql, "COMMIT;") and
            (self.api.get_autocommit(self.db) != 0 or rc & 0xff == 10 or rc & 0xff == 11)) self.reopen_required = true;
        try self.check(rc);
    }
    pub fn statement(self: *Store, sql: [:0]const u8) Error!Stmt {
        try self.usable();
        if (self.runtime_limits and self.api.get_autocommit(self.db) != 0) self.work_remaining = 1000;
        if (!self.runtime_limits) return self.prepare(sql);
        const cache = self.statement_cache orelse return self.prepare(sql);
        const hash = std.hash.Wyhash.hash(0, sql);
        var index: usize = @intCast(hash % statement_cache_slots);
        const free = for (0..statement_cache_slots) |_| {
            const slot = &cache[index];
            const cached = slot.stmt orelse break index;
            // Why: Slots are keyed by a 64-bit hash, so the prepared text is compared to stop a collision returning the wrong statement.
            if (slot.hash == hash and preparedTextEql(cached, sql)) {
                if (slot.in_use) {
                    if (comptime build_options.diag) diag_mod.count(.statement_cache_bypasses, 1);
                    return self.prepare(sql);
                }
                slot.in_use = true;
                return .{ .store = self, .ptr = cached, .slot = slot };
            }
            index = (index + 1) % statement_cache_slots;
        } else {
            if (comptime build_options.diag) diag_mod.count(.statement_cache_bypasses, 1);
            return self.prepare(sql);
        };
        var stmt = try self.prepare(sql);
        if (!preparedTextEql(stmt.ptr, sql)) {
            if (comptime build_options.diag) diag_mod.count(.statement_cache_bypasses, 1);
            return stmt;
        }
        cache[free] = .{ .hash = hash, .stmt = stmt.ptr, .in_use = true };
        stmt.slot = &cache[free];
        return stmt;
    }
    fn prepare(self: *Store, sql: [:0]const u8) Error!Stmt {
        var ptr: ?*Statement = null;
        if (comptime build_options.diag) diag_mod.count(.statement_prepares, 1);
        try self.check(self.api.prepare(self.db, sql, -1, &ptr, null));
        return .{ .store = self, .ptr = ptr orelse return error.DatabaseFailure };
    }
    fn preparedTextEql(prepared: *Statement, sql: []const u8) bool {
        const sql_of = @extern(*const fn (*Statement) callconv(.c) ?[*:0]const u8, .{ .name = "sqlite3_sql" });
        const text = sql_of(prepared) orelse return false;
        return std.mem.eql(u8, std.mem.span(text), sql);
    }
    pub fn dataVersion(self: *Store) Error!i64 {
        return self.integer("PRAGMA data_version;");
    }
    pub fn integer(self: *Store, sql: [:0]const u8) Error!i64 {
        var stmt = try self.statement(sql);
        defer stmt.deinit();
        if (!try stmt.row()) return error.DatabaseFailure;
        return self.api.column_int64(stmt.ptr, 0);
    }
    pub fn fault(self: *Store, stage: CommitStage) Error!void {
        if (self.fail_at == stage) return error.InjectedFailure;
    }
};
pub fn hashColumn(row: *Stmt, column: c_int) Error!?[32]u8 {
    const value = try row.boundedBytes(column, 32);
    return if (value.len == 32) value[0..32].* else null;
}
pub const Stmt = struct {
    store: *Store,
    ptr: *Statement,
    slot: ?*CachedStatement = null,
    pub fn deinit(self: *Stmt) void {
        const slot = self.slot orelse {
            _ = self.store.api.finalize(self.ptr);
            return;
        };
        const resetStatement = @extern(*const fn (*Statement) callconv(.c) c_int, .{ .name = "sqlite3_reset" });
        _ = resetStatement(self.ptr);
        _ = self.clearBindings();
        slot.in_use = false;
    }
    // Why: A null destructor is SQLITE_STATIC (sqlite3.h): SQLite keeps the pointer, so bound bytes must outlive every step.
    pub fn text(self: *Stmt, index: c_int, value: []const u8) Error!void {
        if (value.len > std.math.maxInt(c_int)) return error.InvalidRecord;
        try self.store.check(self.store.api.bind_text(self.ptr, index, value.ptr, @intCast(value.len), null));
    }
    pub fn blob(self: *Stmt, index: c_int, value: []const u8) Error!void {
        if (value.len > std.math.maxInt(c_int)) return error.InvalidRecord;
        try self.store.check(self.store.api.bind_blob(self.ptr, index, value.ptr, @intCast(value.len), null));
    }
    pub fn int(self: *Stmt, index: c_int, value: i64) Error!void {
        try self.store.check(self.store.api.bind_int64(self.ptr, index, value));
    }
    // Why: Column type codes are SQLITE_INTEGER 1, SQLITE_TEXT 3, SQLITE_BLOB 4 and SQLITE_NULL 5 (sqlite3.h).
    pub fn signed(self: *Stmt, column: c_int) Error!i64 {
        if (self.store.api.column_type(self.ptr, column) != 1) return error.DatabaseFailure;
        return self.store.api.column_int64(self.ptr, column);
    }
    pub fn optionalSigned(self: *Stmt, column: c_int) Error!?i64 {
        if (self.store.api.column_type(self.ptr, column) == 5) return null;
        return try self.signed(column);
    }
    pub fn row(self: *Stmt) Error!bool {
        try self.store.usable();
        const rc = self.store.api.step(self.ptr);
        // Why: 100 is SQLITE_ROW, 101 SQLITE_DONE and 9 SQLITE_INTERRUPT, which the work-budget progress handler raises (sqlite3.h).
        return switch (rc) {
            100 => true,
            101 => false,
            else => blk: {
                if (rc == 9) {
                    const sql_of = @extern(*const fn (*Statement) callconv(.c) ?[*:0]const u8, .{ .name = "sqlite3_sql" });
                    if (sql_of(self.ptr)) |sql_text| {
                        const sql = std.mem.span(sql_text);
                        std.log.warn("storage: work budget exhausted by: {s}", .{sql[0..@min(sql.len, 200)]});
                    }
                }
                try self.store.check(rc);
                break :blk error.DatabaseFailure;
            },
        };
    }
    pub fn done(self: *Stmt) Error!void {
        if (try self.row()) return error.DatabaseFailure;
    }
    pub fn reset(self: *Stmt) Error!void {
        const resetStatement = @extern(*const fn (*Statement) callconv(.c) c_int, .{ .name = "sqlite3_reset" });
        try self.store.check(resetStatement(self.ptr));
        try self.store.check(self.clearBindings());
    }
    fn clearBindings(self: *Stmt) c_int {
        const parameterCount = @extern(*const fn (*Statement) callconv(.c) c_int, .{ .name = "sqlite3_bind_parameter_count" });
        const clearAll = @extern(*const fn (*Statement) callconv(.c) c_int, .{ .name = "sqlite3_clear_bindings" });
        // Why: sqlite3_clear_bindings expires every value-sensitive plan, but a NULL bind replans only when that value matters (sqlite3.c).
        var index = parameterCount(self.ptr);
        while (index > 0) : (index -= 1) {
            if (self.store.api.bind_null(self.ptr, index) != 0) return clearAll(self.ptr);
        }
        return 0;
    }
    pub fn boundedBytes(self: *Stmt, column: c_int, maximum: usize) Error![]const u8 {
        const value = try self.bytes(column);
        if (value.len > maximum) return error.StorageLimit;
        return value;
    }
    pub fn bytes(self: *Stmt, column: c_int) Error![]const u8 {
        const data = self.store.api.column_blob(self.ptr, column);
        if (data == null) {
            // Why: A null pointer is an empty or NULL value or an allocation failure; only the error code tells them apart (sqlite3.h).
            if (self.store.api.extended_errcode(self.store.db) == 7) try self.store.check(7);
            return "";
        }
        const length = self.store.api.column_bytes(self.ptr, column);
        if (length <= 0) return "";
        const ptr: [*]const u8 = @ptrCast(data.?);
        return ptr[0..@intCast(length)];
    }
};
