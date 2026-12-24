// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Admits configuration, state and firewall at startup, then runs ingestion, enforcement and recovery on one worker thread.
// Holds: Only the worker writes the store, jails and firewall; IPC and HTTP handlers stage requests and read state under the mutex.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const config = @import("../config/config.zig");
const projection = @import("../config/file_detection.zig");
const retry_config = @import("../config/retry_policy.zig");
const retry = @import("../detect/retry.zig");
const detection = @import("../detect/detection_record.zig");
const timezone = @import("../time/timezone.zig");
const effect = @import("../effect/effect.zig");
const ban_limits = @import("../ban/limits.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
pub const firewall_observation = effect_runtime.observation;
const consumer_runtime = @import("../runtime/consumer_runtime.zig");
const consumer_plan = @import("../config/consumer_plan.zig");
const resource = @import("../runtime/resource_budget.zig");
const firewall_backend = @import("../firewall/backend.zig");
const inspection = @import("../firewall/inspection.zig");
const path_guard = @import("../config/paths.zig");
const durable = @import("../store/store.zig");
const upgrade_count = @import("../store/upgrade30_count.zig");
const native_banip = @import("../config/banip.zig");
const sessions = @import("../source/file_session.zig");
const journal_projection = @import("../config/journal_detection.zig");
const journal_profile = @import("../config/journal_profile.zig");
const files = @import("../source/durable_file_source.zig");
const ignore_set = @import("../detect/ignore_set.zig");

// Why: The match list is hashed into the journal source generation, so editing either list fails admission of existing state.
const legacy_ssh_matches: []const []const u8 = &.{ "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "+", "_COMM=sshd", "_COMM=sshd-session" };
const auth_ssh_matches: []const []const u8 = &.{
    "SYSLOG_IDENTIFIER=sshd",
    "SYSLOG_IDENTIFIER=sshd-session",
    "SYSLOG_IDENTIFIER=sshd-auth",
    "+",
    "_COMM=sshd",
    "_COMM=sshd-session",
    "_COMM=sshd-auth",
};
const journal_sessions = @import("../source/journal_session.zig");
const health = @import("../platform/storage_health.zig");
const recovery = @import("../source/recovery.zig");
const loop_mod = @import("../platform/event_loop.zig");
const ipc = @import("../net/ipc.zig");
const http = @import("../net/http.zig");
const build_options = @import("build_options");
pub const version = build_options.version;
const diag_mod = @import("../diag/diag.zig");
const clock_mod = @import("../time/clock.zig");
const reload_mod = @import("../runtime/reload.zig");
const custom_rebind = @import("../runtime/custom_rebind.zig");
const query_v1 = @import("../net/query_v1.zig");
const sd_notify = @import("../platform/sd_notify.zig");
const log_target = @import("../platform/log_target.zig");
const metrics_mod = @import("../diag/metrics.zig");
const source_repair = @import("../store/source_repair.zig");
pub const max_jails = config.max_enabled_jails;
// Why: Live owners outside the configured jails are imports or bans of jails a prior configuration held, at most max_jails names.
pub const max_sources_per_jail = 8;
pub const max_source_status_per_jail = 2 * max_sources_per_jail + 1;
pub const recovery_validation_budget_ns = 100 * std.time.ns_per_ms;
// Why: The wait is the longest an idle worker leaves a written line unread, traded against ten wakes a second when nothing arrives.
pub const tick_wait_ns = 100 * std.time.ns_per_ms;

const Plan = union(enum) {
    file: projection.Plan,
    journal: *journal_projection.Plan,
    pub fn deinit(self: *Plan, a: std.mem.Allocator) void {
        switch (self.*) {
            .file => |*plan| plan.deinit(a),
            .journal => |plan| plan.destroy(),
        }
    }
};
pub const Source = union(enum) {
    file: *sessions.Session,
    journal: *journal_sessions.Session,
    pub fn destroy(self: Source) void {
        switch (self) {
            .file => |source| source.destroy(),
            .journal => |source| source.destroy(),
        }
    }
    pub fn generation(self: Source) [32]u8 {
        return switch (self) {
            .file => |source| source.processor.generation,
            .journal => |source| source.processor.generation,
        };
    }
    const ingest_burst = 4;
    pub fn poll(self: Source) !void {
        var turns: usize = 0;
        while (turns < ingest_burst) : (turns += 1) {
            const delivered = switch (self) {
                .file => |source| file_turn: {
                    const diag_span = if (comptime build_options.diag) diag_mod.enter(.file) else {};
                    defer if (comptime build_options.diag) diag_mod.leave(diag_span);
                    break :file_turn try source.pollTurn(1);
                },
                .journal => |source| journal_turn: {
                    const diag_span = if (comptime build_options.diag) diag_mod.enter(.journal) else {};
                    defer if (comptime build_options.diag) diag_mod.leave(diag_span);
                    break :journal_turn try source.pollTurn(1);
                },
            };
            if (delivered == 0) break;
            if (comptime build_options.diag) if (self == .journal) diag_mod.count(.journal_records, delivered);
        }
        if (comptime build_options.diag) if (turns == ingest_burst) diag_mod.count(.ingest_full_bursts, 1);
    }
    pub fn verify(self: Source) !bool {
        return switch (self) {
            .file => |source| try source.verifyRecoverySourcesTurn(),
            .journal => |source| try source.verifyRecoverySourcesTurn(),
        };
    }
    pub fn healthy(self: Source) bool {
        return switch (self) {
            .file => |source| source.admission_phase == .ready and (source.sources.sources.items.len > 0 or source.awaiting_discovery) and source.repairSnapshot().phase == .healthy and source.blocked_cause == null,
            .journal => |source| source.admission_phase == .ready and source.source_health == .healthy and source.repairSnapshot().phase == .healthy,
        };
    }
    pub fn exportRecovery(self: Source) !SourceSnapshot {
        return switch (self) {
            .file => |value| .{ .file = try value.exportRecovery() },
            .journal => |value| .{ .journal = try value.exportRecovery() },
        };
    }
    pub fn importRecovery(self: Source, snapshot: SourceSnapshot) !void {
        switch (self) {
            .file => |value| if (snapshot == .file) try value.importRecovery(snapshot.file) else return error.SourceGenerationMismatch,
            .journal => |value| if (snapshot == .journal) try value.importRecovery(snapshot.journal) else return error.SourceGenerationMismatch,
        }
    }
    pub fn resumeConsumer(self: Source, identity: []const u8) !void {
        switch (self) {
            .file => |value| _ = try value.resumeConsumerSource(identity),
            .journal => |value| _ = try value.resumeConsumerSource(identity),
        }
    }
};
const SourceSnapshot = union(enum) {
    file: *sessions.RecoverySnapshot,
    journal: *journal_sessions.RecoverySnapshot,
    pub fn destroy(self: SourceSnapshot) void {
        switch (self) {
            .file => |value| value.destroy(),
            .journal => |value| value.destroy(),
        }
    }
};
pub const MaintenanceMark = struct { committed: u64, epoch: u64 };
const RetirementPass = struct {
    after: ?detection.Subject = null,
    next_us: ?i64 = null,
    effect_revision: ?u64 = null,
    generation: ?[32]u8 = null,
    dirty: bool = false,
    parked: bool = false,
    max: usize = durable.Store.max_retirement_batch,
};
pub const DisableProgress = struct {
    request_id: effect.Hash,
    // Does:  The last placement id the retirement of the disabled jail's active placements has read; 0 before the first page.
    after: i64 = 0,
    phase: enum { releasing, verifying, complete } = .releasing,
    cause: ?anyerror = null,
};
pub const Jail = struct {
    name: []const u8,
    plan: Plan,
    policy: retry.Policy,
    session: ?Source = null,
    source_snapshot: ?SourceSnapshot = null,
    custom_plan: ?*consumer_plan.Prepared = null,
    consumer: ?*consumer_runtime.JailRuntime = null,
    summary: struct { decisions: u64 = 0, failures: u64 = 0 } = .{},
    owner_range: OwnerRange = .{},
    revision: u64 = 0,
    healthy: bool = false,
    source_error: ?anyerror = null,
    source_missing: bool = false,
    source_diagnostic: ?journal_sessions.FailureDiagnostic = null,
    // Does:  Records that the jail's latest journalctl run exited 0 but wrote to stderr; written only under the mutex.
    source_stderr: bool = false,
    // Does:  The source whose held record waits on unanswered DNS lookups; written only under the mutex, with the path copied in.
    dns_hold: ?struct { cause: []const u8, since_ms: u64, path_len: ?usize, path: [std.fs.max_path_bytes]u8 } = null,
    last_journal_notice: ?journal_sessions.FailureDiagnostic = null,
    zone: ?*timezone.Zone = null,
    retirement: RetirementPass = .{},
    rekeyed: bool = false,
    admin_paused: bool = false,
    admin_enabled: bool = true,
    disable_progress: ?DisableProgress = null,
    disable_cleanup_pending: bool = false,
    on_truncation: config.TruncationPolicy = .refuse,
    ignore_runtime_only: u16 = 0,
    source_status: []SourceStatus = &.{},
    source_status_arena: ?std.heap.ArenaAllocator = null,
    source_signature: SourceSignature = .{},
    banlist_pending: bool = true,
    banlist_waiting: u32 = 0,
    banlist_retry_ms: u64 = 0,
    retiring: bool = false,
    removal_cursor: durable.Store.JailRetirementCursor = .{},
    removal_max_rows: u8 = 64,
    removal_bans_lifted: u32 = 0,
    totals: @import("../source/record_pipeline.zig").JailTotals = .{},
    manual_bans: u64 = 0,
    config_bans: u64 = 0,
    budget: resource.Plan,
};

pub const OwnerRange = struct { start: usize = 0, len: usize = 0 };
// Does:  One active claim as its jail's owner of a kernel entry, published for the ban queries.
pub const OperatorOwner = struct {
    key: [32]u8,
    jail: detection.Name,
    scope: effect.Scope,
    lease: effect.Lease,
    decision_id: effect.Hash,
    ordinal: u64,
    origin: effect.Origin,
    placement_id: i64,
    strike: u8,
    held: ?enum { ceiling, unavailable },

    pub fn position(self: *const OperatorOwner) query_v1.Cursor.Live {
        return .{ .scope = self.scope.canonical, .id = self.placement_id };
    }
    pub fn comparePosition(key: query_v1.Cursor.Live, owner: OperatorOwner) std.math.Order {
        const order = effect_runtime.scopeOrder(key.scope, owner.scope.canonical);
        return if (order == .eq) std.math.order(key.id, owner.placement_id) else order;
    }
    pub fn jailRange(owners: []const OperatorOwner, name: []const u8) OwnerRange {
        const first = std.sort.partitionPoint(OperatorOwner, owners, name, beforeJail);
        return .{ .start = first, .len = std.sort.partitionPoint(OperatorOwner, owners[first..], name, throughJail) };
    }
    pub fn beforeJail(name: []const u8, owner: OperatorOwner) bool {
        return std.mem.order(u8, owner.jail.slice(), name) == .lt;
    }
    pub fn throughJail(name: []const u8, owner: OperatorOwner) bool {
        return std.mem.order(u8, owner.jail.slice(), name) != .gt;
    }
};
// Does:  How far back the ban records reach; each field is null when no record, or no shedding, exists.
pub const RecordHistory = struct { since_us: ?i64, shed_through_us: ?i64 };
// Holds: A null history was not read, which is never the same as an empty one; the rest of the sample stands without it.
pub const PublishedRetryPool = struct {
    sample: ?durable.Store.RetryPoolSample = null,
    pending: bool = true,
    standing_entries: ?i64 = null,
    history: ?RecordHistory = null,
};

pub const SourceStatus = struct {
    jail: []const u8,
    kind: enum { file, journal },
    path: ?[]const u8,
    on_truncation: ?config.TruncationPolicy,
    state: enum { paused, reading, missing, waiting, broken, limited },
    cause: ?[]const u8,
    loss_reason: ?files.Discontinuity = null,
    inode: ?u64,
    committed_offset: ?u64,
    observed_size: ?u64,
    repair: ?[]const u8,
    loss_events: u16,
    last_loss: ?files.LossEvent,
    oversized_rejections: ?u64 = null,
    file_slot: ?usize = null,
    // Does:  Counts the files a limited pattern matches that no source slot is left to read.
    unread_files: ?u64 = null,
};

pub const SourceSignature = struct {
    const File = struct { incarnation: [16]u8, has_rejections: bool };

    sources: usize = 0,
    configured: usize = 0,
    presence_revision: u64 = 0,
    presence_known: bool = true,
    causes: [max_sources_per_jail + 1]?anyerror = @as([(max_sources_per_jail + 1)]?anyerror, @splat(null)),
    files: [max_sources_per_jail]?File = @splat(null),
    journal_has_rejections: bool = false,
    loss_sequence: u64 = 0,
    stuck: ?anyerror = null,
    built: bool = false,
};

pub const WritablePath = enum { state, socket };
pub fn logSandboxHint(err: anyerror, path: []const u8, kind: WritablePath) void {
    if (err != error.ReadOnlyFileSystem and err != error.AccessDenied) return;
    const dir = std.fs.path.dirname(path) orelse "/";
    std.log.err(
        "native: the service cannot write the {s} directory '{f}'; the shipped systemd unit allows writes only to directories it grants (ProtectSystem=strict); add the unit override from the installation guide, \"Custom state directory under systemd\" (the installer prints it for your configuration)",
        .{ @tagName(kind), shared.types.fmtEscapesSingleQuote(dir[0..@min(dir.len, 256)]) },
    );
}
pub fn destroyZone(a: std.mem.Allocator, zone: ?*timezone.Zone) void {
    if (zone) |value| {
        value.deinit();
        a.destroy(value);
    }
}
fn loadZone(a: std.mem.Allocator, root: []const u8, id: []const u8, ambiguity: timezone.Ambiguity) !*timezone.Zone {
    const zone = try a.create(timezone.Zone);
    errdefer a.destroy(zone);
    zone.* = try timezone.Zone.load(a, root, id, ambiguity);
    return zone;
}

const BackendAdmission = union(enum) {
    not_needed,
    selected: struct { installation: effect.Installation, persisted: bool, standing: bool, standing_found: bool },
    unavailable: anyerror,
};

fn requestedBackend(selection: config.FirewallSelection) ?firewall_backend.BackendTag {
    return switch (selection) {
        .auto => null,
        .nftables => .nftables,
        .ipset => .ipset,
        .iptables => .iptables,
    };
}

fn effectBackend(tag: firewall_backend.BackendTag) effect.Backend {
    return switch (tag) {
        .nftables => .nftables,
        .ipset => .ipset,
        .iptables => .iptables,
    };
}

fn transportBackend(tag: effect.Backend) firewall_backend.BackendTag {
    return switch (tag) {
        .nftables => .nftables,
        .ipset => .ipset,
        .iptables => .iptables,
    };
}

fn logInstallationConflict(cfg: *const config.Config, saved: effect.Installation) void {
    const fail_closed = cfg.global.on_no_backend == .@"fail-closed";
    const disposition = if (fail_closed)
        "refusing to run unprotected"
    else
        "running DEGRADED as log-only per on_no_backend";
    if (!std.mem.eql(u8, saved.selector(), cfg.global.firewall_namespace)) {
        const message = "firewall: saved namespace selector '{f}' conflicts with requested selector '{f}' (InstallationMismatch); restore the previous firewall_namespace with the existing state database; {s}";
        const args = .{ shared.types.fmtEscapesSingleQuote(saved.selector()), shared.types.fmtEscapesSingleQuote(cfg.global.firewall_namespace), disposition };
        if (fail_closed) std.log.err(message, args) else std.log.warn(message, args);
    } else {
        const message = "firewall: saved backend '{s}' conflicts with requested backend '{s}' (InstallationMismatch); restore firewall = \"{s}\" or \"auto\" with the existing state database; {s}";
        const args = .{ @tagName(saved.backend), @tagName(cfg.global.firewall), @tagName(saved.backend), disposition };
        if (fail_closed) std.log.err(message, args) else std.log.warn(message, args);
    }
}

// Does:  Names a thread for ps(1) and debuggers; an unnamed thread works the same.
pub fn nameThread(thread: std.Thread, name: []const u8) void {
    thread.setName(shared.runtime.io(), name) catch |failure| std.log.debug("native: thread {s} not named: {s}", .{ name, @errorName(failure) });
}

fn logPublishedPortsConflict(cfg: *const config.Config, backend: firewall_backend.BackendTag, recorded: bool) void {
    const message = "firewall: protect_published_ports works only with nftables, but this {s} uses {s}; {s}";
    const args = .{
        if (recorded) "installation" else "host",
        @tagName(backend),
        if (recorded) "an installation cannot change its backend, so remove the setting" else "make nftables available with firewall = \"auto\" or \"nftables\", or remove the setting",
    };
    if (cfg.global.on_no_backend == .@"fail-closed") std.log.err(message, args) else std.log.warn(message, args);
}

pub fn logStateOpenFailure(operation: []const u8, path: []const u8, failure: anyerror, detail: durable.OpenDiagnostic) void {
    const prefix = path[0..@min(path.len, 256)];
    std.log.warn("native: state {s} failed: {s}; stage={s}; posix_cause={s}; sqlite_code={?d}; path='{f}'{s}", .{
        operation,                                                @errorName(failure),
        if (detail.stage) |stage| @tagName(stage) else "unknown", if (detail.posix_cause) |cause| @tagName(cause) else "none",
        detail.sqlite_code,                                       shared.types.fmtEscapesSingleQuote(prefix),
        if (prefix.len != path.len) " [path truncated]" else "",
    });
}

pub fn lockFirewallNamespace(cfg: *const config.Config) !std.Io.File {
    const file = try std.Io.Dir.openFileAbsolute(shared.runtime.io(), cfg.global.firewall_namespace, .{});
    errdefer file.close(shared.runtime.io());
    const current = try std.Io.Dir.openFileAbsolute(shared.runtime.io(), "/proc/self/ns/net", .{});
    defer current.close(shared.runtime.io());
    const selected = try sys.fstat(file.handle);
    const active = try sys.fstat(current.handle);
    if (selected.dev != active.dev or selected.ino != active.ino) return error.FirewallNamespaceMismatch;
    // Why: The exclusive lock on the namespace file refuses a second daemon enforcing in the same network namespace.
    if (!try file.tryLock(shared.runtime.io(), .exclusive)) return error.NativeNamespaceAlreadyRunning;
    return file;
}
// Holds: A saved installation keeps its backend and namespace even when auto selection is configured.
pub fn preflightBackend(a: std.mem.Allocator, cfg: *const config.Config, operation: ?firewall_backend.Operation, persisted: ?effect.Installation, limits: inspection.Limits) BackendAdmission {
    const action = operation orelse {
        std.log.info("firewall: every enabled jail is log-only; backend detection skipped", .{});
        return .not_needed;
    };
    if (persisted) |saved| {
        if (!std.mem.eql(u8, saved.selector(), cfg.global.firewall_namespace)) return .{ .unavailable = error.InstallationMismatch };
        if (requestedBackend(cfg.global.firewall)) |requested| if (requested != transportBackend(saved.backend)) return .{ .unavailable = error.InstallationMismatch };
    }
    const requested = if (persisted) |saved| transportBackend(saved.backend) else requestedBackend(cfg.global.firewall);
    const selected = firewall_backend.detect(requested, action) catch |cause| return .{ .unavailable = cause };
    // Why: Removing the bans of an installation that no jail uses any more adds no claim about published ports, so it goes on.
    if (cfg.global.protect_published_ports and action == .enforce and selected.backend != .nftables) {
        logPublishedPortsConflict(cfg, selected.backend, persisted != null);
        return .{ .unavailable = error.PublishedPortsNeedNftables };
    }
    var id: [16]u8 = undefined;
    shared.runtime.io().random(&id);
    const candidate = persisted orelse effect.Installation.init(id, effectBackend(selected.backend), cfg.global.firewall_namespace) catch |cause| return .{ .unavailable = cause };
    var probe = inspection.Inspector.open(a, effect_runtime.transportInstallation(candidate), limits) catch |cause| {
        std.log.warn("firewall {s}: admission probe open failed ({s}); no mutation attempted", .{ @tagName(candidate.backend), @errorName(cause) });
        return .{ .unavailable = cause };
    };
    defer probe.close();
    // Why: Standing is decided once per start, so installing ipset while the daemon runs takes effect at the next start.
    probe.standing_available = selected.standing;
    if (!probe.standing_available) std.log.warn("standing unavailable: ipset is not installed; fourth strikes are held as 7-day bans and permanent bans are refused", .{});
    var observed = probe.inspect() catch |cause| {
        std.log.warn("firewall {s}: admission readback failed ({s}); no mutation attempted", .{ @tagName(candidate.backend), @errorName(cause) });
        return .{ .unavailable = cause };
    };
    const standing_found = observed.standing != .absent;
    observed.deinit();
    if (persisted == null) {
        // Why: DumpInterrupted means the tables changed during the read, not that the backend is unusable, so it gets up to three attempts.
        var attempt: u8 = 1;
        while (true) : (attempt += 1) {
            probe.inspectReservedNamespace() catch |cause| {
                if (cause == error.DumpInterrupted and attempt < 3) continue;
                std.log.warn("firewall {s}: reserved namespace inspection failed ({s}); no mutation attempted", .{ @tagName(candidate.backend), @errorName(cause) });
                return .{ .unavailable = cause };
            };
            break;
        }
    }
    return .{ .selected = .{ .installation = candidate, .persisted = persisted != null, .standing = probe.standing_available, .standing_found = standing_found } };
}

const PublishedView = struct {
    readback_ns: ?u64 = null,
    readback_wall_us: ?i64 = null,
    installed_live: u32 = 0,
    pending: u64 = 0,
    oldest_pending_us: ?i64 = null,
    overdue: u64 = 0,
    oldest_overdue_us: ?i64 = null,
    overdue_blocking: u64 = 0,
    oldest_overdue_blocking_us: ?i64 = null,
    dump_interrupted: u64 = 0,
    verify_interval_ns: u64 = 0,
    wake_interval_ns: u64 = 0,
    transient_uncertain: bool = false,
    events_subscribed: bool = false,
    events_healthy: bool = false,
    // Does:  The table layout the last readback found; null when no readback is held.
    layout: ?inspection.Layout = null,
};
pub const Knowledge = enum { fresh, stale, none };
// Does:  Which connections a ban is confirmed to stop; the tag name is the value in JSON replies.
pub const Coverage = enum { unconfirmed, host, host_published_unconfirmed, host_and_published };
pub const MaintenanceGates = struct {
    slow: u64 = 0,
    due: u64 = 0,
    turns: u64 = 0,
    unhealthy_gate: u64 = 0,
    step_progress: u64 = 0,
    step_returned: u64 = 0,
    step_wait: u64 = 0,
    record_passes: u64 = 0,
    record_deletes: u64 = 0,
    records_parked: u64 = 0,
};
pub const Coordinator = struct {
    allocator: std.mem.Allocator,
    cfg: *const config.Config,
    jails: []Jail,
    store: durable.Store,
    store_open: bool = false,
    last_open_failure: ?durable.OpenDiagnostic = null,
    last_identity_failure: ?anyerror = null,
    authority_lock: ?std.Io.File = null,
    namespace_lock: ?std.Io.File = null,
    retirement_effect_reservation: ?resource.Token = null,
    retirement_manager_only: bool = false,
    retirement_namespace_only: bool = false,
    effects: ?*effect_runtime.Manager = null,
    dns: ?*consumer_runtime.DnsRuntime = null,
    published_effects: ?effect_runtime.Health = null,
    published_view: PublishedView = .{},
    published_standing: ?@import("../runtime/standing_check.zig").View = null,
    published_stats: query_v1.Stats = .{},
    stats_published_ms: ?u64 = null,
    stats_generation: [32]u8 = @as([32]u8, @splat(0)),
    published_backend: []const u8 = "none",
    startup_backend: ?effect.Backend = null,
    startup_installation: ?effect.Installation = null,
    startup_installation_persisted: bool = false,
    // Does:  Whether this start holds standing sets: decided with the backend and kept until the next start.
    startup_standing: bool = false,
    preflight_schema_version: i64 = 0,
    preflight_installation: ?effect.Installation = null,
    backend_failure: ?anyerror = null,
    suppress_enforcement: bool = false,
    // Does:  Active placements first confirmed in the kernel since the effect runtime was created.
    published_confirmations: u64 = 0,
    owner_scratch: []OperatorOwner = &.{},
    owner_active: []OperatorOwner = &.{},
    owner_scratch_confirmed: []bool = &.{},
    owner_confirmed: []bool = &.{},
    owner_count: usize = 0,
    // Does:  How many published owners are fourth strikes held as active bans until standing has room.
    owner_held: usize = 0,
    owner_read_epoch: ?u64 = null,
    // Holds: A missing inventory leaves the placements readable but their confirmation unknown.
    owner_confirmation_revision: ?u64 = null,
    owner_publication_pending: bool = true,
    owner_rebuild: ?struct { epoch: u64, count: usize = 0, after: ?durable.ban_records.ClaimCursor = null } = null,
    clock: clock_mod.Clock,
    gate: health.Gate,
    published_health: health.Snapshot,
    worker_observation: health.WorkerObservation = .{},
    maintenance_validation: durable.Store.MaintenanceValidation = .{},
    maintenance_validated: bool = false,
    ownership_fenced: bool = false,
    fairness: health.Fairness = .{},
    mutex: if (build_options.diag) diag_mod.TimedMutex else std.Io.Mutex = .init,
    stop_mutex: std.Io.Mutex = .init,
    wake: std.Io.Condition = .init,
    stopping: bool = false,
    effect_backlog: bool = false,
    disable_next_jail: usize = 0,
    last_view_report_ms: ?u64 = null,
    retire_jail: usize = 0,
    removal_next_jail: usize = 0,
    startup_retirement_progress: u64 = 0,
    last_slow_tick_ms: ?u64 = null,
    last_committed_records: u64 = 0,
    shed: durable.Store.ShedCounts = .{},
    records_notice_ms: ?u64 = null,
    records_logged: u64 = 0,
    // Does:  When the next retention pass is due; null before the first, which runs on the first healthy turn.
    retention_due_ms: ?u64 = null,
    reclaim_ms: ?u64 = null,
    maintenance_progress: bool = false,
    maintenance_idle: ?MaintenanceMark = null,
    maintenance_idle_since_ms: u64 = 0,
    records_idle: ?MaintenanceMark = null,
    records_idle_since_ms: u64 = 0,
    retire_batches: u64 = 0,
    retired_total: u64 = 0,
    retire_examined: u64 = 0,
    retire_pinned_state: u64 = 0,
    retire_pinned_effect: u64 = 0,
    retire_refused: u64 = 0,
    last_view_counters: effect_runtime.Counters = .{},
    gates: MaintenanceGates = .{},
    last_gate_report_ms: ?u64 = null,
    thread: ?std.Thread = null,
    start_us: i64,
    last_notice: u64 = 0,
    last_effect_notice: ?effect_runtime.EffectDiagnostic = null,
    recovery_generation: ?u64 = null,
    restore_jail: usize = 0,
    verify_jail: usize = 0,
    rebuild_phase: enum { maintenance, capture, drop, resolver, owners, consumers, validation, done } = .maintenance,
    validation_phase: enum { sources, begin, resolver, owners, final, done } = .sources,
    validation_jail: usize = 0,
    consumer_cursor: [durable.Limits.source_bytes]u8 = undefined,
    consumer_cursor_len: usize = 0,
    consumer_scan_revision: ?u64 = null,
    resources: resource.Ledger,
    budget: RuntimeBudget,
    firewall_observation_cache: ?*firewall_observation.Cache = null,
    firewall_observation_unavailable: query_v1.FirewallUnavailableReason = .no_manager,
    config_path: []const u8 = "",
    live_cfg: *const config.Config,
    live_arena: ?ReloadArena = null,
    reload_request: ?*ReloadRequest = null,
    reload_active: ?*ReloadRequest = null,
    admin_request: ?*AdminRequest = null,
    // Does:  Each list's last load or removal as blocklists shows it; changed only under mutex.
    list_table: @import("../runtime/list_table.zig").Table = .{},
    // Does:  The worker's list state: the open load's session and a retire with no standing set.
    list_work: @import("admin_list.zig").Work = .{},
    // Does:  The one load_v1 chunk between the event loop and the worker; changed only under mutex.
    load_chunk: @import("admin_list.zig").ChunkSlot = .{},
    reply_loop: ?*loop_mod.EventLoop = null,
    reply_server: ?*ipc.IpcServer = null,
    admin_reply_timer: loop_mod.TimerHandle = .invalid,
    reload_reply_timer: loop_mod.TimerHandle = .invalid,
    published_revision: u64 = 0,
    withdrawn_warned_ms: ?u64 = null,
    notifier: ?*const sd_notify.Notifier = null,
    notified_ready: bool = false,
    reload_ready_pending: bool = false,
    startup_progress: ?*sd_notify.Progress = null,
    readiness_progress_started_ns: ?i128 = null,
    readiness_progress_done: u64 = 0,
    // Does:  The read-only connection; only the query reader's thread uses it, from its open to its close.
    history_reader: ?durable.Store = null,
    query_reader: @import("query_reader.zig").Reader = .{},
    admin_serving: ?*const std.atomic.Value(bool) = null,
    published_generation: [32]u8 = @as([32]u8, @splat(0)),
    generation_admitted: bool = false,
    jail_storage: []Jail = &.{},
    self_addresses: ?shared.self_addresses.SelfAddresses = null,
    self_address_retry: ?@import("ignore.zig").SelfAddressRetry = null,
    metrics_state: metrics_mod.Metrics = .{},
    published_pool: PublishedRetryPool = .{},
    published_footprint: ?@import("../store/footprint.zig").StateFileFootprint = null,
    published_intake_waiting: bool = false,
    last_pool_ms: ?u64 = null,
    last_ignore_expiry_ms: ?u64 = null,

    pub const ReloadKind = enum { applied, noop, rejected, restart_required, uncertain, partial, pending };
    pub const ReloadOutcome = struct {
        kind: ReloadKind,
        generation: [32]u8 = @as([32]u8, @splat(0)),
        reasons: [reload_mod.max_reasons]reload_mod.Reason = undefined,
        reason_count: u8 = 0,
        pub fn single(kind: ReloadKind, comptime fmt: []const u8, args: anytype) ReloadOutcome {
            var out = ReloadOutcome{ .kind = kind };
            var reason: reload_mod.Reason = .{};
            const written = std.fmt.bufPrint(&reason.bytes, fmt, args) catch reason.bytes[0..0];
            reason.len = @intCast(written.len);
            out.reasons[0] = reason;
            out.reason_count = 1;
            return out;
        }
        pub fn reasonSlice(self: *const ReloadOutcome) []const reload_mod.Reason {
            return self.reasons[0..self.reason_count];
        }
    };
    pub const ReloadArena = struct {
        memory: *std.heap.ArenaAllocator,
        reservation: resource.Token,

        pub fn release(self: ReloadArena, owner: *Coordinator) void {
            self.memory.deinit();
            owner.allocator.destroy(self.memory);
            owner.resources.release(self.reservation) catch |failure| std.log.err("native: configuration release failed: {s}", .{@errorName(failure)});
        }
    };

    pub const ReloadRequest = struct {
        config_digest: [32]u8,
        proposed: *const config.Config,
        arena: ?ReloadArena,
        outcome: ?ReloadOutcome = null,
        done: bool = false,
        deadline_replied: bool = false,
        request_id: [32]u8,
        ticket: ?ipc.Ticket,
        peer_uid: u32,
    };

    pub fn monotonic(ctx: ?*anyopaque) u64 {
        const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
        return self.clock.monotonicMs();
    }

    pub const AdminOutcomeView = struct {
        outcome: durable.Store.AdminOutcome,
        kind: durable.Store.AdminKind,
        generation: [32]u8 = @as([32]u8, @splat(0)),
        mutation_revision: u64 = 0,
        enforced: bool = false,
        reason: reload_mod.Reason = .{},
        destination: ?[]const u8 = null,
        // Does:  The fixed word a rejected or absent reply names its case by; null on other outcomes.
        refusal: ?[]const u8 = null,
        pub fn withOutcome(self: AdminOutcomeView, outcome: durable.Store.AdminOutcome) AdminOutcomeView {
            var out = self;
            out.outcome = outcome;
            return out;
        }
        pub fn withRefusal(self: AdminOutcomeView, outcome: durable.Store.AdminOutcome, word: []const u8) AdminOutcomeView {
            var out = self.withOutcome(outcome);
            out.refusal = word;
            return out;
        }
        pub fn withReason(self: AdminOutcomeView, comptime fmt: []const u8, args: anytype) AdminOutcomeView {
            var out = self;
            const written = std.fmt.bufPrint(&out.reason.bytes, fmt, args) catch out.reason.bytes[0..0];
            out.reason.len = @intCast(written.len);
            return out;
        }
    };
    pub const StandingWait = union(enum) { publish: i64, retire: @import("../ban/scope.zig").Scope };
    pub const AdminRequest = struct {
        request_id: [32]u8,
        kind: durable.Store.AdminKind,
        jail: [64]u8 = undefined,
        jail_len: u8 = 0,
        address: ?shared.IpAddress = null,
        prefix: ?u8 = null,
        duration_s: ?u64 = null,
        expected_generation: [32]u8,
        expected_revision: u64,
        phase: union(enum) { staged, held, done: AdminOutcomeView } = .staged,
        // Holds: Only the worker uses this deadline, after execution has deferred the outcome for settlement.
        deadline_ms: u64 = 0,
        scope_key: [32]u8 = @as([32]u8, @splat(0)),
        expect_absent: bool = false,
        mutation_committed: bool = false,
        disable_revision: u64 = 0,
        deadline_replied: bool = false,
        ticket: ?ipc.Ticket = null,
        peer_uid: u32 = 0,
        reply_wait_ms: u64 = 0,
        address_text: [64]u8 = undefined,
        address_text_len: u8 = 0,
        run_id: ?[32]u8 = null,
        verify_seq: u64 = 0,
        unban: bool = false,
        ignore_entry: ?shared.types.IgnoreEntry = null,
        ignore: ?*IgnoreWork = null,
        warning: reload_mod.Reason = .{},
        repair_path: [durable.Limits.source_bytes]u8 = undefined,
        repair_path_len: usize = 0,
        repair_token: [source_repair.max_token_bytes]u8 = undefined,
        repair_token_len: usize = 0,
        repair_shape: ?source_repair.Shape = null,
        resumed_offset: ?u64 = null,
        strikes_cleared: ?bool = null,
        // Does:  How many live placements still cover an unban's target after it retired its own.
        remaining_total: u64 = 0,
        // Does:  The extra keys of an unban, release, permanent ban or list reply, rendered as JSON keys and owned by the request.
        unban_records: ?[]u8 = null,
        // Does:  What a standing request waits on before it settles: its placement published, or its scope's released singles closed.
        standing: ?StandingWait = null,
        // Does:  Whether a permanent ban changed anything; false when the operator's own standing placement already held the scope.
        changed: ?bool = null,
        // Does:  The standing entries held when a standing request met the ceiling, and the ceiling it met.
        ceiling: ?struct { held: i64, ceiling: u64 } = null,
        // Does:  A list kind's body and the load its audit line ends.
        list: @import("admin_list.zig").ListRequest = .{},
        pub fn jailName(self: *const AdminRequest) []const u8 {
            return self.jail[0..self.jail_len];
        }
    };
    const AdminMethods = @import("admin.zig").Methods(@This());
    pub const max_listed_bans = AdminMethods.max_listed_bans;
    pub const freeAdminRequest = AdminMethods.freeAdminRequest;
    pub const completeAdmin = AdminMethods.completeAdmin;
    pub const adminDetail = AdminMethods.adminDetail;
    pub const executeAdmin = AdminMethods.executeAdmin;
    pub const executeRepairSource = AdminMethods.executeRepairSource;
    pub const withdrawFirewall = AdminMethods.withdrawFirewall;
    pub const advanceDisabledJails = AdminMethods.advanceDisabledJails;
    pub const settleAdmin = AdminMethods.settleAdmin;
    pub const auditCommand = AdminMethods.auditCommand;
    pub const auditAdmin = AdminMethods.auditAdmin;
    pub const adminSubmit = AdminMethods.adminSubmit;
    pub const adminReply = AdminMethods.adminReply;
    pub const ReplyMode = AdminMethods.ReplyMode;
    const ReplyMethods = @import("reply.zig").Methods(@This());
    pub const storeClean = ReplyMethods.storeClean;
    pub const wakeLoop = ReplyMethods.wakeLoop;
    pub const armReplyDeadline = ReplyMethods.armReplyDeadline;
    pub const onLoopWake = ReplyMethods.onLoopWake;
    pub const onAdminDeadline = ReplyMethods.onAdminDeadline;
    pub const onReloadDeadline = ReplyMethods.onReloadDeadline;
    const AdminListMethods = @import("admin_list.zig").Methods(@This());
    pub const executeListAdmin = AdminListMethods.executeListAdmin;
    pub const auditList = AdminListMethods.auditList;
    pub const loadSubmit = AdminListMethods.loadSubmit;
    pub const deliverChunk = AdminListMethods.deliverChunk;
    pub const listTurn = AdminListMethods.listTurn;
    pub const startLists = AdminListMethods.startLists;
    pub const isListKind = @import("admin_list.zig").isListKind;
    pub const listPending = @import("admin_list.zig").listPending;
    pub const parseListAdmin = @import("admin_list.zig").parseListAdmin;
    const AdminIgnoreMethods = @import("admin_ignore.zig").Methods(@This());
    pub const ignoreRefusal = AdminIgnoreMethods.ignoreRefusal;
    pub const ignoreUncertain = AdminIgnoreMethods.ignoreUncertain;
    pub const banRelation = AdminIgnoreMethods.banRelation;
    pub const collectRelatedBans = AdminIgnoreMethods.collectRelatedBans;
    pub const liftIgnoredBans = AdminIgnoreMethods.liftIgnoredBans;
    pub const settleIgnoreLifts = AdminIgnoreMethods.settleIgnoreLifts;
    pub const finishIgnoreAdd = AdminIgnoreMethods.finishIgnoreAdd;
    pub const executeIgnoreAdd = AdminIgnoreMethods.executeIgnoreAdd;
    pub const executeIgnoreRemove = AdminIgnoreMethods.executeIgnoreRemove;
    const AdminMigrationMethods = @import("admin_migration.zig").Methods(@This());
    pub const activateMigration = AdminMigrationMethods.activateMigration;
    pub const rollbackMigration = AdminMigrationMethods.rollbackMigration;
    pub const closeInterruptedMigrationStep = AdminMigrationMethods.closeInterruptedMigrationStep;
    pub const settleMigration = AdminMigrationMethods.settleMigration;
    pub const finishMigrationVerify = AdminMigrationMethods.finishMigrationVerify;
    pub const max_lifted_bans = 256;
    const max_wider_bans = 128;
    pub const IgnoreEntryState = enum { added, present, removed, config_only, absent, not_recorded, not_removed };
    pub const IgnoreRelation = enum { inside_entry, contains_entry };
    const IgnoreLift = enum { kept, pending, confirmed, incomplete, unknown, refused };
    const IgnoreBan = struct {
        canonical: @import("../ban/scope.zig").Scope,
        key: [32]u8,
        deadline_us: ?i64,
        confirmed: ?bool,
        relation: IgnoreRelation,
        lift: IgnoreLift = .kept,
        reason: ?[]const u8 = null,
    };
    pub const IgnoreWork = struct {
        entry_state: IgnoreEntryState = .not_recorded,
        source: ?ignore_set.Source = null,
        configured: [ignore_set.max_entries_per_part]shared.types.IgnoreEntry = undefined,
        configured_count: usize = 0,
        bans: [max_lifted_bans + max_wider_bans]IgnoreBan = undefined,
        ban_count: usize = 0,
        bans_total: usize = 0,
        inside_total: usize = 0,
        lifting: bool = false,
        mutated: bool = false,
        expires_us: ?i64 = null,
        jail_enabled: bool = true,
        jail_paused: bool = false,
    };

    pub fn setJailPaused(jail: *Jail, paused: bool) void {
        if (jail.session) |source| switch (source) {
            .file => |value| value.processor.paused = paused,
            .journal => |value| value.processor.paused = paused,
        };
    }
    pub fn leaveRealizedEffects(self: *Coordinator) void {
        const manager = self.effects orelse return;
        const phase = self.gate.snapshot().phase;
        const residual = manager.residualInstalled();
        if (phase != .healthy or !self.store_open or self.store.reopen_required) {
            if (residual.installed) |count| {
                std.log.warn("native: stop with storage {s} left {d} realized rules in place; restart reconciles them", .{ @tagName(phase), count });
            } else std.log.warn("native: stop with storage {s} left realized rules in place; inventory unreadable: {s}", .{ @tagName(phase), @errorName(residual.cause.?) });
            return;
        }
        if (residual.installed) |count| {
            std.log.info("native: stop left {d} realized rules in place; the next start reconciles them", .{count});
        } else std.log.warn("native: stop left realized rules in place; inventory unreadable: {s}; the next start reconciles them", .{@errorName(residual.cause.?)});
    }
    const withdrawn_warn_interval_ms: u64 = 60 * 60 * 1000;
    fn warnWithdrawn(self: *Coordinator, manager: *effect_runtime.Manager) void {
        const now = monotonic(self);
        if (self.withdrawn_warned_ms) |last| if (now -| last < withdrawn_warn_interval_ms) return;
        self.withdrawn_warned_ms = now;
        std.log.warn("native: enforcement withdrawn by firewall withdraw; {d} realized rules in the kernel; restart fail2zig to reinstall live bans", .{manager.installed_live});
    }
    pub fn stopRequested(ctx: ?*anyopaque) bool {
        const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
        self.stop_mutex.lockUncancelable(shared.runtime.io());
        defer self.stop_mutex.unlock(shared.runtime.io());
        return self.stopping;
    }
    pub fn effectSlice(self: *Coordinator, manager: *effect_runtime.Manager) !bool {
        const slice = manager.runSlice(.{}, .{ .context = self, .requested = stopRequested });
        self.effect_backlog = slice.outcome == .progress;
        if (manager.withdrawn) self.warnWithdrawn(manager);
        return switch (slice.outcome) {
            .idle => true,
            .fatal => |failure| failure,
            .progress, .wait, .stop => false,
        };
    }
    pub fn wallClockEffect(ctx: ?*anyopaque) i64 {
        const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
        return self.clock.wallUs();
    }
    pub fn wallClock(ctx: ?*anyopaque) !i64 {
        const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
        return self.clock.wallUs();
    }
    pub fn observationMs() ?u64 {
        const sample = sys.clock_gettime(.MONOTONIC) catch return null;
        if (sample.sec < 0 or sample.nsec < 0 or sample.nsec >= std.time.ns_per_s) return null;
        return std.math.cast(u64, @as(i128, sample.sec) * 1000 + @divTrunc(sample.nsec, std.time.ns_per_ms));
    }
    pub fn observationWall(self: *Coordinator) ?i64 {
        return self.clock.wallUs();
    }
    pub fn observedWorker(self: *Coordinator) health.WorkerStatus {
        return self.worker_observation.read(observationMs(), self.observationWall());
    }
    pub fn observationSound(observation: health.WorkerStatus) bool {
        return !observation.stalled and !observation.clock_uncertain;
    }
    pub fn overBlocking(self: *const Coordinator) bool {
        return self.published_view.overdue_blocking != 0;
    }
    pub fn bindEffectInvalidation(self: *Coordinator) void {
        self.store.effect_invalidation = .{ .context = self, .invalidate = invalidateEffectPublication };
    }
    fn invalidateEffectPublication(ctx: ?*anyopaque) void {
        const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        // Why: The store calls this before an effect COMMIT; authority is withdrawn and the prior expiry kept until a current publication.
        self.worker_observation.publication(observationMs(), self.observationWall(), null, false);
    }
    fn resolverGeneration(server: ?std.Io.net.IpAddress) ![32]u8 {
        const selected = server orelse return @as([32]u8, @splat(0));
        var bytes: [128]u8 = undefined;
        const canonical = switch (selected) {
            .ip4 => try std.fmt.bufPrint(&bytes, "{f}", .{selected}),
            // Why: This text is hashed into the stored resolver generation, so IPv6 keeps the exact rendering earlier releases hashed.
            .ip6 => |ip6| text: {
                var w: std.Io.Writer = .fixed(&bytes);
                const addr = ip6.bytes;
                if (std.mem.eql(u8, addr[0..12], &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff })) {
                    try w.print("[::ffff:{d}.{d}.{d}.{d}]:{d}", .{ addr[12], addr[13], addr[14], addr[15], ip6.port });
                    break :text w.buffered();
                }
                var parts: [8]u16 = undefined;
                for (&parts, 0..) |*part, i| part.* = std.mem.readInt(u16, addr[i * 2 ..][0..2], .big);
                var longest_start: usize = 8;
                var longest_len: usize = 0;
                var current_start: usize = 0;
                var current_len: usize = 0;
                for (parts, 0..) |part, i| {
                    if (part == 0) {
                        if (current_len == 0) current_start = i;
                        current_len += 1;
                        if (current_len > longest_len) {
                            longest_start = current_start;
                            longest_len = current_len;
                        }
                    } else current_len = 0;
                }
                if (longest_len < 2) {
                    longest_start = 8;
                    longest_len = 0;
                }
                try w.writeAll("[");
                var i: usize = 0;
                while (i < parts.len) : (i += 1) {
                    if (i == longest_start) {
                        try w.writeAll(if (i == 0) "::" else ":");
                        i += longest_len - 1;
                        continue;
                    }
                    try w.print("{x}", .{parts[i]});
                    if (i != parts.len - 1) try w.writeAll(":");
                }
                try w.print("]:{d}", .{ip6.port});
                break :text w.buffered();
            },
        };
        return effect.hashParts("fail2zig-native-resolver-udp-v1", &.{canonical});
    }
    pub fn internalGeneration(jail: []const u8, policy: retry.Policy, form: retry.HashForm) ![32]u8 {
        const base = try policy.hashBytes(form);
        const escalation = try policy.escalationBytes();
        return effect.hashParts("fail2zig-native-recidive-source-v1", &.{ jail, &base, &escalation });
    }
    fn fixedBudget(cfg: *const config.Config, enforcing: bool, environment: resource.Environment) !resource.Plan {
        var plan: resource.Plan = .{};
        try plan.include(resource.storeWorkspace());
        try plan.include(try resource.controlCost(cfg.global.metrics_enabled, 2 * shared.protocol.max_payload_size));
        try plan.include(.{ .live = try @import("query.zig").queryCaptureCost().plus(.{ .bytes = max_jails * @sizeOf(JailListRow) }) });
        try plan.include(.{ .live = .{ .bytes = try std.math.add(usize, cfg.retained_capacity, resource.worker_stack_bytes + resource.reader_stack_bytes), .allocations = 3, .fds = 2 } });
        // Why: The coordinator owns the embedded ledger, all jail slots and capacity for one outstanding reload.
        try plan.include(.{ .live = resource.publicationCost(@sizeOf(Coordinator) + max_jails * @sizeOf(Jail) + @sizeOf(ReloadRequest)) });
        if (enforcing) {
            try plan.include(.{ .live = .{
                .bytes = try std.math.mul(usize, ban_limits.active_cap, 2 * (@sizeOf(OperatorOwner) + @sizeOf(bool))),
                .allocations = 4,
            } });
            try plan.include(try resource.effectCost(environment));
        }
        return plan;
    }

    pub const JailAdmission = struct {
        config: *const config.JailConfig,
        source: config.LogSource,
        budget: resource.Plan,
    };

    pub fn selectJail(cfg: *const config.Config, jail: *const config.JailConfig, environment: resource.Environment) !JailAdmission {
        const source = resolvedSource(cfg, jail);
        var plan: resource.Plan = .{};
        const capacity: usize = if (source == .journald) 1 else max_sources_per_jail;
        switch (source) {
            .file => try plan.include(try resource.fileCost(.{ .source_capacity = capacity, .spec_count = jail.logpath.len, .max_record_bytes = 2048, .max_decoded_bytes = 2048 })),
            .journald => {
                try plan.include(try resource.journalCost(.{ .max_record_bytes = 2048, .max_decoded_bytes = 2048, .batch_records = 1, .environment = environment }));
                try plan.include(.{
                    .live = .{ .bytes = 8 * (std.fs.max_path_bytes + @sizeOf([]const u8)), .allocations = 9 },
                    .workspace = .{ .bytes = 98304, .allocations = 16, .fds = 4 },
                    .workspace_kind = .configuration,
                });
            },
            .auto, .internal => return error.NativeInternalEventsRequired,
        }
        const projection_bytes = 128 * @sizeOf(@import("../detect/cidr.zig").Cidr) + if (source == .file)
            jail.logpath.len * @sizeOf(sessions.Spec)
        else
            @as(usize, @sizeOf(journal_projection.Plan));
        var input_bytes = jail.name.len;
        if (source == .file) for (jail.logpath) |path| {
            input_bytes += path.len;
        };
        try plan.include(.{
            .live = .{ .bytes = projection_bytes + input_bytes, .allocations = 5 + if (source == .file) jail.logpath.len else @as(usize, 0) },
            .workspace = .{ .bytes = 65536, .allocations = 16, .fds = 2 },
            .workspace_kind = .configuration,
        });
        if (jail.timezone != null) try plan.include(try resource.timezoneCost(1));
        if (jail.rule_files.len != 0) {
            const prepared = try consumer_plan.reservationBytes(jail.rule_files.len);
            try plan.include(.{ .live = .{ .bytes = prepared, .allocations = 32 }, .workspace = .{ .bytes = prepared, .allocations = 32, .fds = 1 }, .workspace_kind = .configuration });
            try plan.include(try resource.consumerCost(try consumer_runtime.JailRuntime.capacityPlan(jail.rule_files.len, capacity), 64 + capacity * (8 + jail.rule_files.len * 2)));
        }
        return .{ .config = jail, .source = source, .budget = plan };
    }

    const RuntimeBudget = struct {
        fixed: resource.Plan,
        dns_server: ?std.Io.net.IpAddress,
        dns_generation: [32]u8,
        limit_bytes: usize,

        pub fn dnsOptions(self: *const RuntimeBudget, custom: usize, owner: ?*Coordinator) ?consumer_runtime.DnsOptions {
            if (custom == 0) return null;
            return .{
                .generation = self.dns_generation,
                .server = self.dns_server,
                .capacity = 1024,
                .max_sources = custom * max_sources_per_jail,
                .max_owned_bytes = self.limit_bytes,
                .clock = .{ .context = owner, .read_us = wallClock, .read_ms = monotonic },
            };
        }

        // Holds: A jail contributes through retirement, even after its name leaves the configuration.
        pub fn cost(self: *const RuntimeBudget, jails: []const Jail, additions: []const JailAdmission) !resource.Cost {
            var plan = self.fixed;
            for (jails) |*jail| try plan.merge(&jail.budget);
            var custom = customJailCount(jails);
            for (additions) |*entry| {
                try plan.merge(&entry.budget);
                if (entry.config.rule_files.len != 0) custom += 1;
            }
            if (self.dnsOptions(custom, null)) |options| try plan.include(try resource.dnsCost(options));
            return plan.total();
        }
    };

    pub fn customJailCount(jails: []const Jail) usize {
        var count: usize = 0;
        for (jails) |*jail| count += @intFromBool(jail.custom_plan != null);
        return count;
    }
    const ReloadMethods = @import("reload.zig").Methods(@This());
    pub const stageReload = ReloadMethods.stageReload;
    pub const applyReload = ReloadMethods.applyReload;
    pub const notifyReloadReady = ReloadMethods.notifyReloadReady;
    pub const applyReloadInner = ReloadMethods.applyReloadInner;
    pub const hasAllowlistFiles = ReloadMethods.hasAllowlistFiles;
    pub const inspectPublicationLocked = ReloadMethods.inspectPublicationLocked;
    pub const ignoreFilePath = ReloadMethods.ignoreFilePath;
    pub const auditReload = ReloadMethods.auditReload;
    pub const reloadSubmit = ReloadMethods.reloadSubmit;
    pub const reloadReply = ReloadMethods.reloadReply;
    pub const newRequestId = ReloadMethods.newRequestId;
    pub const reload_wait_ms = ReloadMethods.reload_wait_ms;
    fn freeOwnerBuffers(self: *Coordinator) void {
        self.allocator.free(self.owner_scratch);
        self.allocator.free(self.owner_active);
        self.allocator.free(self.owner_scratch_confirmed);
        self.allocator.free(self.owner_confirmed);
    }

    // Holds: Locks and the read-only backend probe precede the store open; startup admission commits only once recovery reaches ownership.
    pub fn create(a: std.mem.Allocator, cfg: *const config.Config, config_path: []const u8, progress: ?*sd_notify.Progress) !*Coordinator {
        try config.validate(cfg);
        path_guard.validate(a, cfg) catch |err| {
            std.log.err("native: path admission state='{s}' socket='{s}': {s}", .{ cfg.global.state_file, cfg.global.socket_path, @errorName(err) });
            return err;
        };
        for (cfg.jails) |jail| {
            if (jail.enabled and jail.ignore_file != null and jail.rule_files.len == 0) return error.NativeConsumerRuntimeNotAdmitted;
        }
        if (cfg.global.compatibility_pending) return error.CompatibilityNotAdmitted;
        const count = cfg.enabledJailCount() catch return error.NativeJailLimit;
        const requested_enforcing = for (cfg.jails) |jail| {
            if (jail.enabled and jail.effectiveBanaction(cfg.defaults) != .@"log-only") break true;
        } else false;
        var namespace_lock: ?std.Io.File = null;
        errdefer if (namespace_lock) |file| file.close(shared.runtime.io());
        if (requested_enforcing) namespace_lock = try lockFirewallNamespace(cfg);
        var authority_lock = path_guard.lockStateIfPresent(cfg.global.state_file) catch |err| {
            std.log.err(
                "native: state authority admission failed: {s}; path='{f}'{s}",
                .{ @errorName(err), shared.types.fmtEscapesSingleQuote(cfg.global.state_file[0..@min(cfg.global.state_file.len, 256)]), if (cfg.global.state_file.len > 256) " [path truncated]" else "" },
            );
            logSandboxHint(err, cfg.global.state_file, .state);
            return err;
        };
        errdefer if (authority_lock) |file| file.close(shared.runtime.io());
        var open_diag: durable.OpenDiagnostic = .{};
        var preflight: ?durable.Store = if (authority_lock) |file|
            durable.Store.openBeforeStart(a, cfg.global.state_file, file, .preflight, &open_diag) catch |err| {
                logStateOpenFailure("installation snapshot", cfg.global.state_file, err, open_diag);
                return err;
            }
        else
            null;
        errdefer if (preflight) |*state| state.close();
        const snapshot: durable.Store.InstallationSnapshot = if (preflight) |*state|
            state.installationSnapshotDetailed(&open_diag) catch |err| {
                logStateOpenFailure("installation snapshot", cfg.global.state_file, err, open_diag);
                return err;
            }
        else
            .{ .schema_version = 0, .installation = null };
        if (snapshot.schema_version != 0 and snapshot.schema_version < upgrade_count.source_schema) {
            std.log.err("refusing to start: this state is older than 0.4.14 (schema {d}); upgrade to 0.4.14 first, then to 0.5.5 before installing this release", .{snapshot.schema_version});
            return error.UnsupportedSchema;
        }
        const temporary = snapshot.counts.temporary();
        if (temporary > ban_limits.active_cap) {
            std.log.err("refusing to start: this 0.4.14 state holds {d} temporary bans and 0.5.5 holds at most {d}; start 0.4.14 again, unban {d} of them or let them expire, then start 0.5.5 before installing this release", .{ temporary, ban_limits.active_cap, temporary - ban_limits.active_cap });
            return error.EffectCapacity;
        }
        const inspection_limits = if (snapshot.schema_version == upgrade_count.source_schema or snapshot.upgrade_pending) inspection.upgrade_limits else inspection.Limits{};
        const backend_admission = preflightBackend(a, cfg, if (requested_enforcing) .enforce else null, snapshot.installation, inspection_limits);
        if (backend_admission == .unavailable) {
            const failure = backend_admission.unavailable;
            const forced = cfg.global.firewall != .auto;
            const reason = firewall_backend.causeName(failure);
            if (failure == error.InstallationMismatch and snapshot.installation != null) {
                logInstallationConflict(cfg, snapshot.installation.?);
            } else if (cfg.global.on_no_backend == .@"fail-closed") {
                if (forced)
                    std.log.err("firewall: no usable backend (forced by config) ({s}); refusing to run unprotected", .{reason})
                else
                    std.log.err("firewall: no usable backend ({s}); refusing to run unprotected", .{reason});
            } else if (forced) {
                std.log.warn("firewall: no usable backend (forced by config) ({s}); running DEGRADED as log-only per on_no_backend", .{reason});
            } else {
                std.log.warn("firewall: no usable backend ({s}); running DEGRADED as log-only per on_no_backend", .{reason});
            }
        }
        const runtime_enforcing = switch (backend_admission) {
            .selected => true,
            .not_needed => false,
            .unavailable => |failure| switch (cfg.global.on_no_backend) {
                .@"fail-closed" => return failure,
                .@"log-only" => false,
            },
        };
        if (backend_admission != .selected or !backend_admission.selected.standing) {
            const stored: u64 = if (snapshot.schema_version == durable.latest_schema) blk: {
                const held = try preflight.?.integer("SELECT coalesce(sum(entries),0) FROM placement WHERE state IN(2,3);");
                break :blk std.math.cast(u64, held) orelse return error.InvalidEffect;
            } else snapshot.counts.standing;
            const permanent = stored + native_banip.permanentCount(cfg);
            if (permanent != 0) {
                switch (backend_admission) {
                    .not_needed => std.log.err("refusing to start: {d} permanent bans need an enforcing jail; every enabled jail is log-only", .{permanent}),
                    .unavailable => |cause| std.log.err("refusing to start: {d} permanent bans need an enforcing backend ({s})", .{ permanent, firewall_backend.causeName(cause) }),
                    .selected => std.log.err("refusing to start: {d} permanent bans need ipset on the iptables backend; install ipset and start again", .{permanent}),
                }
                return error.StandingUnavailable;
            }
            if (backend_admission == .selected and backend_admission.selected.standing_found) {
                std.log.err("refusing to start: the kernel holds this installation's standing chain, which needs ipset on the iptables backend; install ipset and start again", .{});
                return error.StandingUnavailable;
            }
        }
        if (preflight) |*state| {
            state.close();
            preflight = null;
            try durable.Store.releaseBeforeStart(authority_lock.?);
        }
        if (!runtime_enforcing and namespace_lock != null) {
            namespace_lock.?.close(shared.runtime.io());
            namespace_lock = null;
        }
        const environment = try resource.currentEnvironment();
        try resource.FdContext.raiseSoftLimit(cfg.global.native_fd_ceiling);
        const descriptors = try resource.FdContext.observe(cfg.global.native_fd_ceiling, 32);
        const dns_server = if (cfg.global.dns_server) |server|
            shared.IpAddress.parseSocketAddress(server, cfg.global.dns_port) orelse return error.InvalidIPAddressFormat
        else
            null;
        const budget = RuntimeBudget{
            .fixed = try fixedBudget(cfg, requested_enforcing, environment),
            .dns_server = dns_server,
            .dns_generation = try resolverGeneration(dns_server),
            .limit_bytes = @as(usize, cfg.global.native_memory_ceiling_mb) * resource.mib,
        };
        var admissions: [max_jails]JailAdmission = undefined;
        var index: usize = 0;
        for (cfg.jails) |*jail| if (jail.enabled) {
            admissions[index] = try selectJail(cfg, jail, environment);
            index += 1;
        };
        const cost = try budget.cost(&.{}, admissions[0..count]);
        var ledger = resource.Ledger{ .limit_bytes = budget.limit_bytes, .limit_fds = descriptors };
        _ = try ledger.setRuntime(cost);
        const self = try a.create(Coordinator);
        errdefer a.destroy(self);
        var coordinator_clock = try clock_mod.Clock.init();
        if (comptime build_options.diag) if (runtime_enforcing and coordinator_clock.rate() == 0) {
            std.log.err("diag clock: step mode (F2Z_DIAG_CLOCK_RATE=0) needs log-only jails; a kernel enforcement backend is selected", .{});
            return error.DiagStepModeEnforcing;
        };
        const start_us = coordinator_clock.wallUs();
        self.* = .{ .allocator = a, .cfg = cfg, .live_cfg = cfg, .config_path = config_path, .jails = &.{}, .store = undefined, .clock = coordinator_clock, .gate = undefined, .published_health = undefined, .startup_backend = switch (backend_admission) {
            .selected => |selected| selected.installation.backend,
            .not_needed, .unavailable => null,
        }, .startup_installation = switch (backend_admission) {
            .selected => |selected| selected.installation,
            .not_needed, .unavailable => null,
        }, .startup_installation_persisted = switch (backend_admission) {
            .selected => |selected| selected.persisted,
            .not_needed, .unavailable => false,
        }, .startup_standing = switch (backend_admission) {
            .selected => |selected| selected.standing,
            .not_needed, .unavailable => false,
        }, .backend_failure = switch (backend_admission) {
            .unavailable => |failure| failure,
            .not_needed, .selected => null,
        }, .preflight_schema_version = snapshot.schema_version, .preflight_installation = snapshot.installation, .suppress_enforcement = requested_enforcing and !runtime_enforcing, .authority_lock = authority_lock, .namespace_lock = namespace_lock, .start_us = start_us, .budget = budget, .resources = ledger };
        self.startup_progress = progress;
        authority_lock = null;
        namespace_lock = null;
        errdefer if (self.namespace_lock) |file| file.close(shared.runtime.io());
        errdefer if (self.authority_lock) |file| file.close(shared.runtime.io());
        self.worker_observation = health.WorkerObservation.init(observationMs(), self.observationWall());
        errdefer if (self.firewall_observation_cache) |cache| a.destroy(cache);
        if (runtime_enforcing) {
            const optional = try resource.firewallObservationCost(firewall_observation.Cache, firewall_observation.Page);
            const both = try cost.plus(optional);
            self.initializeObservationCache(try both.chargedBytes() <= budget.limit_bytes, self.startup_installation.?);
            if (self.firewall_observation_cache != null) {
                try self.budget.fixed.include(.{ .live = optional });
                _ = try self.resources.setRuntime(both);
            }
        }
        errdefer self.freeOwnerBuffers();
        if (runtime_enforcing) {
            self.owner_scratch = try a.alloc(OperatorOwner, ban_limits.active_cap);
            self.owner_active = try a.alloc(OperatorOwner, ban_limits.active_cap);
            self.owner_scratch_confirmed = try a.alloc(bool, ban_limits.active_cap);
            self.owner_confirmed = try a.alloc(bool, ban_limits.active_cap);
        }
        self.jail_storage = try a.alloc(Jail, max_jails);
        errdefer a.free(self.jail_storage);
        self.gate = health.Gate.init(.{ .context = self, .read = monotonic });
        self.published_health = self.gate.snapshot();
        errdefer for (self.jails) |*jail| self.releaseJail(jail);
        for (admissions[0..count], 0..) |*entry, i| {
            self.jail_storage[i] = try self.createJail(cfg, entry);
            self.jails = self.jail_storage[0 .. i + 1];
        }
        if (self.authority_lock == null) self.authority_lock = path_guard.lockAbsentState(cfg.global.state_file) catch |err| {
            std.log.err(
                "native: state authority admission failed: {s}; path='{f}'{s}",
                .{ @errorName(err), shared.types.fmtEscapesSingleQuote(cfg.global.state_file[0..@min(cfg.global.state_file.len, 256)]), if (cfg.global.state_file.len > 256) " [path truncated]" else "" },
            );
            logSandboxHint(err, cfg.global.state_file, .state);
            return err;
        };
        try self.verifyStateIdentity();
        if (comptime build_options.diag) diag_mod.startupPhase(.startup_schema);
        self.reportStartup(.schema, "schema", 0, 0);
        self.store = durable.Store.openRuntimeDetailed(a, cfg.global.state_file, &open_diag) catch |err| {
            logStateOpenFailure("runtime open", cfg.global.state_file, err, open_diag);
            return err;
        };
        self.store_open = true;
        self.bindEffectInvalidation();
        errdefer self.store.close();
        if (comptime build_options.diag) {
            if (self.clock.origin == .floor and self.store.schema_version >= 7) if (try self.store.admissionClock()) |floor| {
                self.start_us = self.clock.raiseOriginTo(floor.us);
            };
            std.log.info("diag clock: mode={s} rate={d} origin={d}", .{ @tagName(self.clock.mode()), self.clock.rate(), self.start_us });
        }
        // Why: Checked again after the open, so a state file swapped in while it opened is refused.
        try self.verifyStateIdentity();
        try self.validatePreflightInstallation();
        self.self_addresses = self.readSelfAddresses();
        errdefer if (self.self_addresses) |*list| list.deinit(a);
        errdefer self.destroyEffects();
        try self.prepareStore();
        if (comptime build_options.diag) diag_mod.startupPhase(.startup_maintenance);
        var validation_turns = self.startup_retirement_progress;
        self.reportStartup(.maintenance, "maintenance validation", validation_turns, 0);
        while (!try self.store.validateMaintenanceTurn(&self.maintenance_validation)) {
            validation_turns += 1;
            self.reportStartup(.maintenance, "maintenance validation", validation_turns, 0);
        }
        try self.store.finishMaintenanceValidation(&self.maintenance_validation);
        self.maintenance_validated = true;
        errdefer self.destroyRuntime();
        if (comptime build_options.diag) diag_mod.startupPhase(.startup_recovery);
        try self.store.beginStartupAdmission();
        errdefer self.store.abortStartupAdmission();
        for (self.jails) |*jail| if (jail.custom_plan != null) {
            if (try custom_rebind.migrate(a, &self.store, jail, if (self.budget.dns_server != null) self.budget.dns_generation else null, try self.plannedGeneration(jail, .planned), .{ .context = self, .report = customRebindProgress, .monotonic_ms = monotonic })) {
                self.maintenance_validation = .{};
                self.maintenance_validated = false;
            }
        };
        try self.validateAdmission();
        const admitted_generation = try self.admitConfigGeneration();
        try self.readAdminState();
        var recovery_driver = self.driver();
        const recovery_polls = max_jails * (max_sources_per_jail + 7) + 160;
        self.reportStartup(.recovery, "recovery", 0, recovery_polls);
        _ = try recovery_driver.poll();
        for (0..recovery_polls) |poll| {
            const startup_state = self.gate.snapshot();
            if (startup_state.phase != .recovering or startup_state.recovery_step != .state) break;
            self.reportStartup(.recovery, "recovery", poll + 1, recovery_polls);
            _ = try recovery_driver.poll();
        }
        const admitted_state = self.gate.snapshot();
        if (admitted_state.phase != .recovering or admitted_state.recovery_step != .ownership or self.rebuild_phase != .done) {
            if (admitted_state.receipt_clock_floor_us != null) return error.ReceiptClockReversed;
            return error.NativeRecoveryLimit;
        }
        var policies: [max_jails]?PreparedCustomPolicy = @as([max_jails]?PreparedCustomPolicy, @splat(null));
        defer for (&policies) |*value| if (value.*) |*policy| policy.deinit(self);
        for (self.jails, 0..) |*jail, i| {
            policies[i] = try self.prepareCustomPolicy(jail, self.live_cfg, self.clock.wallUs(), true);
            if (policies[i]) |*policy| if (policy.policy.update()) |update| try self.store.commitConsumerInput(update.manifest, update.batch);
        }
        try self.store.finishStartupAdmission();
        for (&policies) |*value| if (value.*) |*policy| policy.policy.publish();
        self.published_generation = admitted_generation;
        self.generation_admitted = true;
        self.publishHealth();
        if (comptime build_options.diag) diag_mod.startupPhase(null);
        return self;
    }

    pub fn createJail(self: *Coordinator, cfg: *const config.Config, entry: *const JailAdmission) !Jail {
        const jail_cfg = entry.config;
        const source = entry.source;
        const a = self.allocator;
        const policy = try retry_config.fromJail(jail_cfg, cfg.defaults, retry.max_pool_subjects);
        var selected = jail_cfg.*;
        selected.name = try a.dupe(u8, jail_cfg.name);
        errdefer a.free(selected.name);
        selected.source = source;
        var selected_cfg = cfg.*;
        selected_cfg.jails = @constCast((&selected)[0..1]);
        const assets = if (selected.rule_files.len != 0) try consumer_plan.Prepared.create(a, &selected_cfg, 0, self.budget.dns_generation) else null;
        errdefer if (assets) |value| value.destroy();
        const parent_generation = if (assets) |value| value.parent_generation else @as([32]u8, @splat(0));
        if (selected.timezone != null and (selected.source != .file or selected.timestamp != .syslog or selected.timezone_offset_minutes != null)) return error.InvalidNativeTimezone;
        if (selected.timezone_ambiguity != null and selected.timezone == null) return error.UnusedTimezoneAmbiguity;
        const zone = if (selected.timezone) |id| try loadZone(a, cfg.global.timezone_root, id, selected.timezone_ambiguity orelse .reject) else null;
        errdefer destroyZone(a, zone);
        var plan: Plan = switch (selected.source) {
            .file => blk: {
                if (selected.journal_executables.len != 0) return error.UnusedJournalProfile;
                const timestamp = selected.timestamp orelse return error.NativeTimestampRequired;
                if (timestamp != .syslog and selected.timezone_offset_minutes != null) return error.UnusedTimezoneOffset;
                var settings = projection.Settings{
                    .timestamp = undefined,
                    .body = if (assets == null and (timestamp == .iso8601 or timestamp == .syslog)) .syslog else .whole,
                    .start = if (timestamp == .undated) .tail else .head,
                    .max_sources = max_sources_per_jail,
                    .ignore_capacity = 128,
                    .custom = assets != null,
                };
                settings.timestamp = switch (timestamp) {
                    .undated => .undated,
                    .iso8601 => .{ .field = .{ .format = .iso8601, .boundary = .{ .delimiter = ' ' } } },
                    .syslog => .{ .field = .{
                        .format = .syslog,
                        .boundary = .{ .length = 15 },
                        .infer_year = true,
                        .zone = zone,
                        .context = .{ .offset_seconds = if (zone != null) null else @as(i32, selected.timezone_offset_minutes orelse return error.NativeTimezoneRequired) * 60 },
                    } },
                    .epoch_seconds => .{ .field = .{ .format = .epoch_seconds, .boundary = .{ .delimiter = ' ' } } },
                    .common_log => .{ .field = .{ .format = .common_log, .start = 1, .boundary = .{ .length = 26 } } },
                };
                break :blk .{ .file = try projection.Plan.init(a, &selected_cfg, 0, parent_generation, settings) };
            },
            .journald => blk: {
                if (selected.timestamp != null or selected.timezone_offset_minutes != null) return error.UnusedFileTimestamp;
                var discovered: ?journal_profile.Resolved = null;
                defer if (discovered) |*value| value.deinit();
                if (selected.journal_executables.len == 0) {
                    if (selected.journal_executables_explicit or assets != null or !std.mem.eql(u8, selected.filter, "sshd")) {
                        std.log.err("native: jail '{s}': journal_executables requires a nonempty explicit profile for this configuration", .{selected.name});
                        return error.InvalidJournalExecutables;
                    }
                    discovered = journal_profile.discover(a) catch |err| {
                        std.log.err(
                            "native: jail '{s}': cannot resolve trusted SSH journal executables: {s}; configure journal_executables explicitly for a nonstandard installation",
                            .{ selected.name, @errorName(err) },
                        );
                        return err;
                    };
                } else {
                    if (selected.journal_executables.len > 8) return error.InvalidJournalExecutables;
                    for (selected.journal_executables) |executable| {
                        journal_profile.qualifyExplicit(executable) catch |err| {
                            std.log.err("native: jail '{s}': journal executable '{s}': {s}", .{ selected.name, executable, @errorName(err) });
                            return err;
                        };
                    }
                }
                const executables = if (discovered) |*value| value.executables() else selected.journal_executables;
                const matches: []const []const u8 = if (discovered != null and discovered.?.has_auth_helper) auth_ssh_matches else legacy_ssh_matches;
                const machine = try std.Io.Dir.cwd().readFileAlloc(shared.runtime.io(), "/etc/machine-id", a, .limited(33 + 1));
                defer a.free(machine);
                break :blk .{ .journal = try journal_projection.Plan.create(
                    a,
                    &selected_cfg,
                    0,
                    parent_generation,
                    .{
                        .machine_id = std.mem.trim(u8, machine, "\n"),
                        .executables = executables,
                        .ignore_capacity = 128,
                        .custom = assets != null,
                        .journal = .{ .batch_records = 1, .matches = matches },
                    },
                ) };
            },
            .auto => unreachable,
            .internal => return error.NativeInternalEventsRequired,
        };
        errdefer plan.deinit(a);
        const resolved = config.resolveJailFromConfig(jail_cfg, cfg.defaults);
        _ = self.metrics_state.registerJail(selected.name);
        return .{ .name = selected.name, .plan = plan, .policy = policy, .zone = zone, .custom_plan = assets, .on_truncation = resolved.on_truncation, .budget = entry.budget };
    }
    pub fn resolvedSource(cfg: *const config.Config, jail: *const config.JailConfig) config.LogSource {
        const source = if (jail.source == .auto) cfg.defaults.source else jail.source;
        if (source != .auto) return source;
        return if (config.anyLogpathExists(jail.logpath)) .file else if (config.filterSupportsJournald(jail.filter) and config.journalctlPresent()) .journald else .file;
    }

    pub const readiness_progress_ceiling_ns: i128 = 300 * std.time.ns_per_s;
    pub const PreparedCustomPolicy = struct {
        policy: consumer_runtime.JailRuntime.PreparedPolicy,
        reservation: resource.Token,

        pub fn deinit(self: *PreparedCustomPolicy, owner: *Coordinator) void {
            self.policy.deinit();
            owner.resources.release(self.reservation) catch |failure| std.log.err("native: custom policy reservation release failed: {s}", .{@errorName(failure)});
        }
    };
    pub const DeadlineMode = enum { apply, read, preview };
    pub const PreparedIgnoreDeadlines = struct {
        entries: []shared.types.TimedEntry,
        stored: []?i64,
        literals: []?i64,

        pub fn deinit(self: PreparedIgnoreDeadlines, allocator: std.mem.Allocator) void {
            allocator.free(self.entries);
            allocator.free(self.stored);
            allocator.free(self.literals);
        }
        pub fn update(self: PreparedIgnoreDeadlines, name: []const u8) durable.Store.ConfigIgnoreUpdate {
            return .{ .jail = name, .entries = self.entries, .deadlines = self.stored };
        }
    };
    fn customRebindProgress(context: ?*anyopaque, completed: u64) void {
        const self: *Coordinator = @ptrCast(@alignCast(context.?));
        self.reportStartup(.recovery, "custom state rebind", completed, 0);
    }
    pub fn retentionUpdate(cfg: *const config.Config, rows: *[config.max_configured_jails]durable.Store.JailRetentionLimit) !durable.Store.RetentionUpdate {
        if (cfg.jails.len > rows.len) return error.TooManyJails;
        for (cfg.jails, rows[0..cfg.jails.len]) |jail, *row| row.* = .{ .jail = jail.name, .max_matches = jail.history_max_matches };
        return .{ .global_max_matches = cfg.global.history_max_matches, .jails = rows[0..cfg.jails.len] };
    }
    pub fn configDigest(self: *Coordinator) ![32]u8 {
        if (self.config_path.len == 0) return error.ConfigPathRequired;
        const bytes = try std.Io.Dir.cwd().readFileAlloc(shared.runtime.io(), self.config_path, self.allocator, .limited(16 * 1024 * 1024 + 1));
        defer self.allocator.free(bytes);
        return reload_mod.digestBytes(bytes);
    }

    pub fn freeRequest(self: *Coordinator, request: *ReloadRequest) void {
        if (request.arena) |arena| arena.release(self);
        self.allocator.destroy(request);
    }
    pub fn jailEnforces(self: *const Coordinator, jail: *const Jail) bool {
        return jail.policy.enforce and !self.suppress_enforcement;
    }
    pub fn findJail(self: *Coordinator, name: []const u8) ?*Jail {
        for (self.jails) |*jail| if (std.mem.eql(u8, jail.name, name)) return jail;
        return null;
    }
    pub const GenerationMode = enum { planned, legacy };
    pub fn capacityWaiting(jail: *const Jail) bool {
        const cause = jail.source_error orelse return false;
        return cause == error.StorageCapacity;
    }
    pub const OptionalNumber = struct {
        value: ?u64,
        pub fn format(self: OptionalNumber, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            if (self.value) |number| try writer.print("{d}", .{number}) else try writer.writeAll("unknown");
        }
    };
    pub const shell_safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:/@%+=,-";
    pub fn jailPaused(jail: *const Jail) bool {
        for (jail.source_status) |entry| if (entry.state == .paused) return true;
        return false;
    }
    const QueryMethods = @import("query.zig").Methods(@This());
    pub const redacted_text = QueryMethods.redacted_text;
    pub const captureBan = QueryMethods.captureBan;
    pub const readExpired = QueryMethods.readExpired;
    pub const beginConfigRead = QueryMethods.beginConfigRead;
    pub const unchanged = QueryMethods.unchanged;
    pub const queryResponse = QueryMethods.queryResponse;
    pub const queryAnswer = QueryMethods.queryAnswer;
    const QueryReaderMethods = @import("query_reader.zig").Methods(@This());
    pub const startReader = QueryReaderMethods.startReader;
    pub const stopReader = QueryReaderMethods.stopReader;
    pub const querySubmit = QueryReaderMethods.querySubmit;
    pub const deliverQuery = QueryReaderMethods.deliverQuery;
    const QueryStatusMethods = @import("query_status.zig").Methods(@This());
    pub const knowledgeAgeMs = QueryStatusMethods.knowledgeAgeMs;
    pub const metrics = QueryStatusMethods.metrics;
    pub const statusRender = QueryStatusMethods.statusRender;
    pub const statusPayload = QueryStatusMethods.statusPayload;
    const QueryIgnoreMethods = @import("query_ignore.zig").Methods(@This());
    pub const ignoreRender = QueryIgnoreMethods.ignoreRender;
    const QueryHistoryMethods = @import("query_history.zig").Methods(@This());
    pub const continuityRender = QueryHistoryMethods.continuityRender;
    pub const recordsRender = QueryHistoryMethods.recordsRender;
    const QueryListsMethods = @import("query_lists.zig").Methods(@This());
    pub const listsRender = QueryListsMethods.listsRender;
    pub const quiet_interval_ms: u64 = 1000;
    pub const maintenance_idle_ms: u64 = 30 * quiet_interval_ms;
    pub const verify_interval_ns: u64 = 5 * std.time.ns_per_s;
    pub const audit_interval_ns: u64 = 60 * std.time.ns_per_s;
    pub const records_notice_interval_ms: u64 = 3_600 * quiet_interval_ms;
    pub const retention_interval_ms: u64 = 60 * quiet_interval_ms;
    // Does:  Logs and frees the requests that the stopped worker left unfinished.
    fn dropRequests(self: *Coordinator) void {
        // Why: reload_request is only ever a request that reload_active also holds, so freeing the active one frees both.
        if (self.reload_active) |request| {
            std.log.warn("native reload: request={s} stopped before completion", .{&std.fmt.bytesToHex(request.request_id, .lower)});
            self.freeRequest(request);
        }
        if (self.admin_request) |request| {
            std.log.warn("native admin: request={s} stopped before completion", .{&std.fmt.bytesToHex(request.request_id, .lower)});
            self.freeAdminRequest(request);
        }
    }
    // Does:  Ends the process while the query reader is inside SQLite, whose lock wait cannot be interrupted.
    // Holds: The worker has stopped and the socket is gone; only what the reader never touches is freed, and child processes are ended.
    fn exitBesideReader(self: *Coordinator) noreturn {
        self.dropRequests();
        for (self.jails) |*jail| if (jail.session) |session| {
            session.destroy();
            jail.session = null;
        };
        std.log.info("native: stop ended a storage query that had not finished", .{});
        // Why: process.exit skips the last drain in the caller, so a file log target would lose the final lines.
        if (log_sink) |sink| sink.drain();
        std.process.exit(0);
    }
    pub fn destroy(self: *Coordinator) void {
        self.stop();
        self.dropRequests();
        self.destroyEffects();
        if (self.firewall_observation_cache) |cache| self.allocator.destroy(cache);
        self.destroyRuntime();
        for (self.jails) |*jail| self.releaseJail(jail);
        if (self.live_arena) |arena| arena.release(self);
        if (self.self_addresses) |*list| list.deinit(self.allocator);
        self.freeOwnerBuffers();
        if (self.store_open) self.store.close();
        if (self.authority_lock) |file| file.close(shared.runtime.io());
        if (self.namespace_lock) |file| file.close(shared.runtime.io());
        self.allocator.free(self.jail_storage);
        self.allocator.destroy(self);
    }
    pub const JailListRow = struct {
        name: detection.Name,
        healthy: bool,
        enabled: bool,
        paused: bool,
        disable_cleanup_pending: bool,
        active_bans: ?u32,
        maxretry: u32,
        findtime: i64,
        bantime: ?i64,
        action: []const u8,
        enforce_configured: bool,
        enforcing: bool,
        source: std.meta.Tag(Plan),
        source_healthy: bool,
        source_paused: bool,
        source_missing: bool,
        revision: u64,
        decisions: u64,
        failures: u64,
        cause: ?anyerror,
        diagnostic: ?journal_sessions.FailureDiagnostic,
        stderr: bool,
    };
    const StartupMethods = @import("startup.zig").Methods(@This());
    pub const reportStartup = StartupMethods.reportStartup;
    pub const reportReadinessProgress = StartupMethods.reportReadinessProgress;
    pub const prepareStore = StartupMethods.prepareStore;
    pub const rekeySavedGenerations = StartupMethods.rekeySavedGenerations;
    pub const completeGenerationRekeys = StartupMethods.completeGenerationRekeys;
    pub const admitStore = StartupMethods.admitStore;
    pub const readAdminState = StartupMethods.readAdminState;
    pub const validatePreflightInstallation = StartupMethods.validatePreflightInstallation;
    pub const admitConfigGeneration = StartupMethods.admitConfigGeneration;
    pub const validateAdmission = StartupMethods.validateAdmission;
    pub const plannedGeneration = StartupMethods.plannedGeneration;
    pub const standingBanListRefusal = StartupMethods.standingBanListRefusal;
    const RetirementMethods = @import("retirement.zig").Methods(@This());
    pub const retireUnconfiguredJails = RetirementMethods.retireUnconfiguredJails;
    pub const retireUnusedSharedDns = RetirementMethods.retireUnusedSharedDns;
    pub const retireRemovedJail = RetirementMethods.retireRemovedJail;
    pub const retirementStep = RetirementMethods.retirementStep;
    pub const releaseJail = RetirementMethods.releaseJail;
    const IgnoreMethods = @import("ignore.zig").Methods(@This());
    pub const ignoreCell = IgnoreMethods.ignoreCell;
    pub const prepareCustomPolicy = IgnoreMethods.prepareCustomPolicy;
    pub const configuredIgnoreDeadlines = IgnoreMethods.configuredIgnoreDeadlines;
    pub const selfAddressList = IgnoreMethods.selfAddressList;
    pub const readSelfAddresses = IgnoreMethods.readSelfAddresses;
    pub const effectiveIgnore = IgnoreMethods.effectiveIgnore;
    pub const effectiveIgnoreWithDeadlines = IgnoreMethods.effectiveIgnoreWithDeadlines;
    pub const previewIgnoreDeadlines = IgnoreMethods.previewIgnoreDeadlines;
    pub const replaceIgnoreList = IgnoreMethods.replaceIgnoreList;
    pub const applyIgnoreDeadlines = IgnoreMethods.applyIgnoreDeadlines;
    pub const rebuildIgnoreLists = IgnoreMethods.rebuildIgnoreLists;
    pub const ignoreSourceText = IgnoreMethods.ignoreSourceText;
    pub const publishGlobalIgnore = IgnoreMethods.publishGlobalIgnore;
    pub const publishGlobalIgnoreTo = IgnoreMethods.publishGlobalIgnoreTo;
    pub const globalIgnored = IgnoreMethods.globalIgnored;
    pub fn standingView(self: *Coordinator) ?@import("../runtime/standing_check.zig").View {
        self.mutex.lockUncancelable(shared.runtime.io());
        defer self.mutex.unlock(shared.runtime.io());
        return self.published_standing;
    }
    pub const expireIgnoreEntries = IgnoreMethods.expireIgnoreEntries;
    pub const retrySelfAddresses = IgnoreMethods.retrySelfAddresses;
    const RecoveryMethods = @import("recovery.zig").Methods(@This());
    pub const driver = RecoveryMethods.driver;
    pub const verifyStateIdentity = RecoveryMethods.verifyStateIdentity;
    pub const carryUpgrade = RecoveryMethods.carryUpgrade;
    pub const destroyEffects = RecoveryMethods.destroyEffects;
    pub const ensureRetirementEffects = RecoveryMethods.ensureRetirementEffects;
    pub const dropRuntimeJail = RecoveryMethods.dropRuntimeJail;
    pub const destroyRuntime = RecoveryMethods.destroyRuntime;
    pub const clearRetryPublication = RecoveryMethods.clearRetryPublication;
    const PublishMethods = @import("publish.zig").Methods(@This());
    pub const publishPool = PublishMethods.publishPool;
    pub const publishJail = PublishMethods.publishJail;
    pub const publishOwners = PublishMethods.publishOwners;
    pub const publishSource = PublishMethods.publishSource;
    pub const publishBlocked = PublishMethods.publishBlocked;
    pub const startupSourceRefusal = PublishMethods.startupSourceRefusal;
    pub const refreshSourceStatus = PublishMethods.refreshSourceStatus;
    pub const journalFailureDetail = PublishMethods.journalFailureDetail;
    pub const logJournalFailure = PublishMethods.logJournalFailure;
    pub const publishHealth = PublishMethods.publishHealth;
    const WorkerMethods = @import("worker.zig").Methods(@This());
    pub const start = WorkerMethods.start;
    pub const stop = WorkerMethods.stop;
    const CommandMethods = @import("command.zig").Methods(@This());
    pub const status = CommandMethods.status;
    pub const knowledge = CommandMethods.knowledge;
    pub const coverage = CommandMethods.coverage;
    pub const confirmationKnown = CommandMethods.confirmationKnown;
    pub const confirmedCount = CommandMethods.confirmedCount;
    pub const formatListSubject = CommandMethods.formatListSubject;
    pub const readinessLocked = CommandMethods.readinessLocked;
    pub const readinessReport = CommandMethods.readinessReport;
    pub const healthReport = CommandMethods.healthReport;
    pub const initializeObservationCache = CommandMethods.initializeObservationCache;
    pub const findConfigJail = CommandMethods.findConfigJail;
    pub const command = CommandMethods.command;
};

const Shutdown = struct { loop: *loop_mod.EventLoop, coordinator: *Coordinator };
fn terminate(_: *const std.os.linux.signalfd_siginfo, ctx: ?*anyopaque) void {
    const shutdown: *Shutdown = @ptrCast(@alignCast(ctx.?));
    if (shutdown.coordinator.notifier) |notifier| _ = notifier.stopping() catch {};
    shutdown.loop.stop();
}
pub var log_sink: ?*log_target.Sink = null;
fn reopenLogs(_: *const std.os.linux.signalfd_siginfo, _: ?*anyopaque) void {
    const sink = log_sink orelse return;
    sink.reopen() catch |err| std.log.warn("log target reopen failed: {s}; previous descriptor retained", .{@errorName(err)});
}
fn drainLogs(_: u64, _: ?*anyopaque) void {
    if (log_sink) |sink| sink.drain();
}
fn reloadSignal(info: *const std.os.linux.signalfd_siginfo, ctx: ?*anyopaque) void {
    const coordinator: *Coordinator = @ptrCast(@alignCast(ctx.?));
    const request_id = Coordinator.newRequestId();
    switch (coordinator.stageReload(.{ .request_id = request_id, .ticket = null, .peer_uid = info.uid })) {
        .staged => std.log.info("native reload (SIGHUP): request={s} staged", .{&std.fmt.bytesToHex(request_id, .lower)}),
        .finished => |outcome| {
            for (outcome.reasonSlice()) |reason| std.log.warn("native reload (SIGHUP): {s}", .{reason.slice()});
            std.log.info("native reload (SIGHUP): outcome={s} request={s}", .{ @tagName(outcome.kind), &std.fmt.bytesToHex(request_id, .lower) });
            Coordinator.auditReload(@tagName(outcome.kind), info.uid, request_id);
        },
    }
}
pub fn run(a: std.mem.Allocator, cfg: *const config.Config, config_path: []const u8) !void {
    if (comptime build_options.diag) {
        diag_mod.attach();
        diag_mod.startupPhase(.startup_admission);
    }
    errdefer if (comptime build_options.diag) diag_mod.detach();
    var notifier: ?sd_notify.Notifier = sd_notify.Notifier.fromEnvironment() catch |err| blk: {
        std.log.warn("sd_notify disabled: {s}", .{@errorName(err)});
        break :blk null;
    };
    defer if (notifier) |*value| value.deinit();
    var startup_progress = sd_notify.Progress{ .notifier = if (notifier) |*value| value else null };
    startup_progress.report(.admission, "admission", 0, 0);
    const coordinator = try Coordinator.create(a, cfg, config_path, &startup_progress);
    defer coordinator.destroy();
    var loop = try loop_mod.EventLoop.init(a);
    defer loop.deinit();
    // Why: Declared before the listeners, so it runs after the socket is removed and before the loop and the coordinator are freed.
    defer if (!coordinator.stopReader()) coordinator.exitBesideReader();
    coordinator.notifier = if (notifier) |*value| value else null;
    var shutdown = Shutdown{ .loop = &loop, .coordinator = coordinator };
    try loop.addSignalHandler(std.os.linux.SIG.TERM, terminate, &shutdown);
    try loop.addSignalHandler(std.os.linux.SIG.INT, terminate, &shutdown);
    try loop.addSignalHandler(std.os.linux.SIG.HUP, reloadSignal, coordinator);
    try loop.addSignalHandler(std.os.linux.SIG.USR1, reopenLogs, null);
    _ = try loop.addTimer(250, drainLogs, null, false);
    try path_guard.validate(a, cfg);
    try coordinator.verifyStateIdentity();
    var server = try ipc.IpcServer.init(a, &loop, cfg.global.socket_path, .{ .ctx = coordinator, .dispatch = Coordinator.command });
    defer server.deinit();
    coordinator.admin_serving = &server.serving;
    coordinator.reply_loop = &loop;
    coordinator.reply_server = &server;
    loop.setWakeHandler(Coordinator.onLoopWake, coordinator);
    try server.start();
    var web: ?http.HttpServer = null;
    defer if (web) |*value| value.deinit();
    if (cfg.global.metrics_enabled) {
        web = http.HttpServer.init(a, &loop, cfg.global.metrics_port, cfg.global.metrics_bind, .{
            .ctx = coordinator,
            .metrics = Coordinator.metrics,
            .status = Coordinator.status,
            .health = Coordinator.healthReport,
        }) catch |err| {
            std.log.err("native: HTTP listener {s}:{d}: {s}", .{ cfg.global.metrics_bind, cfg.global.metrics_port, @errorName(err) });
            return err;
        };
        try web.?.start();
    } else {
        std.log.info("http: disabled by config", .{});
    }
    if (comptime build_options.diag) {
        std.log.warn("{s}", .{diag_mod.banner});
        diag_mod.handOff();
    }
    try coordinator.start();
    defer {
        coordinator.stop();
        // Why: A worker completion can outlive the last loop wake. Audit it without replying on a stopped loop.
        coordinator.reply_server = null;
        Coordinator.ReplyMethods.finishRequests(coordinator);
    }
    coordinator.startReader();
    const backend_name = if (coordinator.startup_backend) |selected| @tagName(selected) else "none";
    std.log.info(
        "fail2zig {s} running; backend={s}; native SQLite ingestion; protection admission pending; ipc={s}; http={s}",
        .{ version, backend_name, cfg.global.socket_path, if (cfg.global.metrics_enabled) cfg.global.metrics_bind else "off" },
    );
    try loop.run();
}
