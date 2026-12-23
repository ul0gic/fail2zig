// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Holds the ban runtime: one row per scope of active evidence in scope order, admission, sync, work and standing batches.
// Holds: Ready only from a current inventory where every row not yet due is confirmed at its wanted revision and matches the kernel.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const durable = @import("../store/store.zig");
const ban_records = durable.ban_records;
const ban_scope = @import("../ban/scope.zig");
const marker = @import("../ban/marker.zig");
const ban_limits = @import("../ban/limits.zig");
const effect = @import("../effect/effect.zig");
const firewall = @import("../firewall/inspection.zig");
pub const observation = @import("firewall_observation.zig");

pub const EffectDiagnostic = struct {
    backend: firewall.Transport,
    stage: firewall.OperationStage,
    cause: anyerror,
    mutation: firewall.MutationDisposition,
};
pub const Health = struct {
    ready: bool = false,
    uncertain: bool = false,
    overdue: usize = 0,
    confirmed: usize = 0,
    withdrawn: bool = false,
    cause: ?anyerror = null,
    diagnostic: ?EffectDiagnostic = null,
};
pub fn propagateFirewall(comptime T: type, cause: firewall.Error) firewall.Error!T {
    return cause;
}
pub fn transientReadback(cause: anyerror) bool {
    return cause == error.Changed or cause == error.DumpInterrupted or cause == error.Timeout or cause == error.Incomplete or cause == error.ToolFailed;
}
// Why: The runtime re-installs a lost table by itself, so status and publication treat it as recovering, like a transient readback.
pub fn transientCause(cause: anyerror) bool {
    return transientReadback(cause) or cause == error.InstallationLost;
}
const max_readback_wait_turns: u16 = 255;
// Why: With events subscribed, an audit starts this long before the verify interval ends, so a dump at the ceiling finishes inside it.
pub const audit_lead_ns: u64 = 5 * std.time.ns_per_s;
fn systemWall(_: ?*anyopaque) i64 {
    return shared.clock.microTimestamp();
}
fn systemMonotonic(_: ?*anyopaque) ?u64 {
    const ts = sys.clock_gettime(.MONOTONIC) catch return null;
    const seconds = std.math.cast(u64, ts.sec) orelse return null;
    const nanos = std.math.cast(u64, ts.nsec) orelse return null;
    return std.math.add(u64, std.math.mul(u64, seconds, std.time.ns_per_s) catch return null, nanos) catch null;
}
pub const Step = union(enum) {
    progress,
    wait: u64,
    idle,
    stop,
    fatal: anyerror,
};
pub const SliceLimits = struct {
    max_steps: u16 = 32,
    max_ns: u64 = 50 * std.time.ns_per_ms,
};
pub const StopSignal = struct {
    context: ?*anyopaque = null,
    requested: *const fn (?*anyopaque) bool,
};
pub const Counters = struct {
    rebuilds_completed: u64 = 0,
    rebuild_restarts: u64 = 0,
    incremental_updates: u64 = 0,
    full_readbacks: u64 = 0,
    acknowledged_batches: u64 = 0,
    redispatched: u64 = 0,
    events_applied: u64 = 0,
    events_dropped: u64 = 0,
    expiry_batches: u64 = 0,
    expiries_prepared: u64 = 0,
    overdue_expiries: u64 = 0,
    pending: u64 = 0,
    oldest_pending_us: ?i64 = null,
    overdue: u64 = 0,
    oldest_overdue_us: ?i64 = null,
    overdue_blocking: u64 = 0,
    oldest_overdue_blocking_us: ?i64 = null,
    overdue_bookkeeping: u64 = 0,
    dump_interrupted: u64 = 0,
    install_batches: u64 = 0,
    // Does:  Active placements whose first kernel confirmation this runtime committed.
    bans_confirmed: u64 = 0,
};
pub const Slice = struct {
    outcome: Step,
    steps: u16 = 0,
    elapsed_ns: u64 = 0,
    longest_step_ns: u64 = 0,
};
pub const Inventory = struct { snapshot: firewall.Snapshot, start_us: i64, end_us: i64, start_ns: ?u64 };
// Why: A released scope keeps its row until absence is confirmed, so active claims and owed releases can each fill the active cap.
pub const max_rows = firewall.max_inventory_entries;
// Does:  The scopes one catch-up re-reads or one reload page takes; a catch-up naming more scopes reloads every row in pages.
pub const sync_rows = 1024;
pub const live_bytes = @sizeOf(Manager) + max_rows * @sizeOf(Row) + sync_rows * @sizeOf(ban_records.ActiveRow);
pub const RetirementAuthority = enum { withdraw_only, enforcing };

// Does:  One scope's active evidence as the runtime works from it, with its kernel key and what the held inventory last showed.
pub const Row = struct {
    evidence: ban_records.ActiveRow,
    key: effect.Hash,
    // Does:  Whether the held inventory matched the wanted entry when last compared; false whenever no inventory is held.
    matched: bool,
    // Does:  When the runtime read this version of the row, the age reported for its owed work.
    read_us: i64,
};

// Does:  Tells whether work is owed: the kernel has not answered for the scope's current wanted revision.
pub fn owed(row: Row) bool {
    return row.evidence.confirmed_rev != row.evidence.wanted_rev;
}
// Does:  Tells whether an active placement on the scope has reached its deadline and waits for its natural expiry.
pub fn due(row: Row, now_us: i64) bool {
    return if (row.evidence.due_us) |at| at <= now_us else false;
}
// Does:  Tells whether every claim on the scope has passed its deadline, so no claim keeps its entry.
pub fn ended(row: Row, now_us: i64) bool {
    return switch (row.evidence.wanted) {
        .absent => false,
        .present => |deadline| !row.evidence.promoted and deadline != null and deadline.? <= now_us,
    };
}
// Does:  Tells whether the row waits on time rather than on the kernel: due for expiry, or wanting an entry whose deadline passed.
pub fn lapsed(row: Row, now_us: i64) bool {
    return due(row, now_us) or switch (row.evidence.wanted) {
        .absent => false,
        .present => |deadline| deadline != null and deadline.? <= now_us,
    };
}
pub fn wantedOperation(row: Row) firewall.EffectOperation {
    return switch (row.evidence.wanted) {
        .absent => .ensure_absent,
        .present => |deadline| .{ .ensure_present = if (deadline) |at| .{ .finite_deadline_us = at } else .permanent },
    };
}
// Holds: Orders scopes exactly as SQLite orders their encoded blobs, so rows read page by page arrive already sorted.
pub fn scopeOrder(a: ban_scope.Scope, b: ban_scope.Scope) std.math.Order {
    const set = std.math.order(@backingInt(a.set), @backingInt(b.set));
    if (set != .eq) return set;
    const addr = std.mem.order(u8, &a.addr, &b.addr);
    if (addr != .eq) return addr;
    return std.math.order(a.prefix, b.prefix);
}
// Does:  Converts a ban scope to the kernel scope the firewall layer installs: a host element or a network rule.
pub fn kernelScope(scope: ban_scope.Scope) effect.Error!effect.Scope {
    const result = effect.Scope{ .canonical = scope };
    try result.validate();
    return result;
}

pub const Manager = struct {
    allocator: std.mem.Allocator,
    store: *durable.Store,
    inspector: firewall.Inspector,
    installation: effect.Installation,
    rows: []Row,
    count: usize = 0,
    scratch: []ban_records.ActiveRow,
    // Does:  The store epoch whose changes the rows reflect; null until the first reload finishes.
    cached_epoch: ?u64 = null,
    reload: ?Reload = null,
    // Does:  Holds the earliest deadline of an active placement among the rows, fixed at the last selection.
    next_expiry_us: ?i64 = null,
    last_wall_us: i64,
    wall_context: ?*anyopaque = null,
    wall: *const fn (?*anyopaque) i64 = systemWall,
    monotonic_context: ?*anyopaque = null,
    monotonic: *const fn (?*anyopaque) ?u64 = systemMonotonic,
    wake_interval_ns: u64 = 100 * std.time.ns_per_ms,
    status: Health = .{},
    admitted: bool = false,
    upgrade_carry: bool = false,
    repair_epoch: u64 = 1,
    stop_cursor: usize = 0,
    stop_retries: u8 = 0,
    stopping: bool = false,
    withdrawn: bool = false,
    observation_cache: ?*observation.Cache = null,
    readback_failures: u8 = 0,
    readback_wait: u16 = 0,
    counters: Counters = .{},
    last_verified_ns: ?u64 = null,
    verify_interval_ns: u64 = 0,
    inventory: ?Inventory = null,
    inventory_discontinuity: u64 = 0,
    last_mutation_ns: ?u64 = null,
    last_mutation_wall_us: ?i64 = null,
    installed_live: u32 = 0,
    last_readback_ns: ?u64 = null,
    // Does:  The layout that readback found; the inventory can be dropped while its evidence is still fresh.
    last_layout: ?firewall.Layout = null,
    events_subscribed: bool = false,
    events_healthy: bool = false,
    last_generation: ?u32 = null,
    view_revision: u64 = 0,
    last_readback_wall_us: ?i64 = null,
    // Does:  The token the marker set holds after this process's last acknowledged standing batch; read from the store at admission.
    standing_token: marker.Token = @splat(0),
    // Does:  The placement id the next publish page reads after; null when no pending single host is owed.
    standing_publish: ?i64 = 0,
    // Does:  The placement id the next retire page reads after; null when no retired standing single is owed.
    standing_retire: ?i64 = 0,
    standing_rows: []durable.Store.standing_work.Single,
    standing_scopes: []ban_scope.Scope,
    // Does:  The standing sets' confirmation, the work queued on them and the global ignore list.
    standing_state: @import("standing_check.zig").State = .{},
    // Does:  The list editions' publish and retire in progress.
    standing_lists: @import("list_steps.zig").Work = .{},
    owned_marks: std.StaticBitSet(firewall.max_inventory_entries) = undefined,
    // Does:  Marks the rows whose lapsed entry a storage outage already tried to remove, so each is tried once.
    outage_tried: std.StaticBitSet(max_rows) = .empty,

    // Does:  A paged reload in progress: the epoch it started at and the last scope read.
    pub const Reload = struct { epoch: u64, after: ?ban_scope.Scope = null };

    pub fn create(a: std.mem.Allocator, store: *durable.Store, installation: effect.Installation) !*Manager {
        try installation.validate();
        const self = try a.create(Manager);
        errdefer a.destroy(self);
        const rows = try a.alloc(Row, max_rows);
        errdefer a.free(rows);
        const scratch = try a.alloc(ban_records.ActiveRow, sync_rows);
        errdefer a.free(scratch);
        const standing_rows = try a.alloc(durable.Store.standing_work.Single, ban_limits.standing_batch_elements);
        errdefer a.free(standing_rows);
        const standing_scopes = try a.alloc(ban_scope.Scope, ban_limits.standing_batch_elements);
        errdefer a.free(standing_scopes);
        self.* = .{
            .allocator = a,
            .store = store,
            .installation = installation,
            .inspector = try firewall.Inspector.open(a, transportInstallation(installation), .{}),
            .rows = rows,
            .scratch = scratch,
            .standing_rows = standing_rows,
            .standing_scopes = standing_scopes,
            .last_wall_us = shared.clock.microTimestamp(),
        };
        return self;
    }
    pub fn destroy(self: *Manager) void {
        self.dropInventory();
        self.inspector.close();
        self.allocator.free(self.rows);
        self.allocator.free(self.scratch);
        self.allocator.free(self.standing_rows);
        self.allocator.free(self.standing_scopes);
        self.standing_state.deinit(self.allocator);
        self.allocator.destroy(self);
    }
    pub fn attachObservationCache(self: *Manager, cache: *observation.Cache) void {
        self.observation_cache = cache;
    }
    pub fn forgetKernel(self: *Manager) void {
        self.dropInventory();
        for (self.rows[0..self.count]) |*row| row.matched = false;
        self.view_revision +%= 1;
    }
    pub fn storageReopened(self: *Manager) void {
        self.cached_epoch = null;
        self.reload = null;
        self.admitted = false;
        self.status.ready = false;
        self.repair_epoch +|= 1;
        self.stop_cursor = 0;
        self.stop_retries = 0;
        self.stopping = false;
        self.outage_tried = .empty;
    }
    pub fn rowOrder(scope: ban_scope.Scope, row: Row) std.math.Order {
        return scopeOrder(scope, row.evidence.scope);
    }
    fn findKey(self: *const Manager, key: effect.Hash) ?Row {
        for (self.rows[0..self.count]) |row| if (std.mem.eql(u8, &row.key, &key)) return row;
        return null;
    }
    // Does:  Tells whether claims on the scope with this kernel key want its entry present now.
    pub fn wantedKey(self: *const Manager, key: effect.Hash, now_us: i64) bool {
        const row = self.findKey(key) orelse return false;
        return row.evidence.wanted == .present and !lapsed(row, now_us);
    }
    pub fn appliedKey(self: *const Manager, key: effect.Hash, now_us: i64) bool {
        const row = self.findKey(key) orelse return false;
        return row.evidence.wanted == .present and !lapsed(row, now_us) and !owed(row);
    }
    // Does:  Tells whether the kernel answered the key's current wanted revision: no row left, or one with no work owed.
    pub fn settledKey(self: *const Manager, key: effect.Hash) bool {
        const row = self.findKey(key) orelse return true;
        return !owed(row);
    }
    // Does:  Tells whether the scope's entry is present, matched and owed nothing; found by binary search, the rows being in scope order.
    pub fn confirmedScope(self: *const Manager, scope: ban_scope.Scope, now_us: i64) bool {
        const index = std.sort.binarySearch(Row, self.rows[0..self.count], scope, rowOrder) orelse return false;
        const row = self.rows[index];
        return row.evidence.wanted == .present and !lapsed(row, now_us) and !owed(row) and row.matched;
    }
    pub fn recordFirewallFailure(self: *Manager, context: firewall.FailureContext) void {
        self.status.cause = context.cause;
        self.status.uncertain = true;
        self.status.diagnostic = .{
            .backend = context.backend,
            .stage = context.stage,
            .cause = context.cause,
            .mutation = context.mutation,
        };
        self.recordObservationFailure(context.stage, context.cause);
    }
    pub fn recordFirewallDirect(self: *Manager, stage: firewall.OperationStage, cause: firewall.Error) void {
        self.recordFirewallFailure(.{
            .backend = self.inspector.installation.transport,
            .stage = stage,
            .cause = cause,
            .mutation = .not_started,
        });
    }
    fn observationWall(self: *Manager) ?i64 {
        const now = self.wall(self.wall_context);
        return if (now < 0) null else now;
    }
    pub fn recordObservationFailure(self: *Manager, stage: firewall.OperationStage, cause: anyerror) void {
        const cache = self.observation_cache orelse return;
        cache.fail(.{
            .monotonic_ms = observation.monotonicMs(),
            .wall_us = self.observationWall(),
            .cause = cause,
            .stage = stage,
        });
    }
    pub fn captureObservation(self: *Manager, snapshot: *const firewall.Snapshot, origin: observation.Origin, wall_us: ?i64, inventory: observation.Inventory) void {
        const cache = self.observation_cache orelse return;
        cache.capture(snapshot, .{
            .monotonic_ms = observation.monotonicMs(),
            .wall_us = wall_us,
            .origin = origin,
            .inventory = inventory,
        });
    }
    pub fn validateAndCaptureObservation(self: *Manager, snapshot: *const firewall.Snapshot, origin: observation.Origin, wall_us: ?i64, stage: firewall.OperationStage) !void {
        self.validateInventory(snapshot) catch |failure| {
            self.captureObservation(snapshot, origin, wall_us, if (failure == error.UnownedInstalledEffect) .unexpected_entries else .not_checked);
            self.recordObservationFailure(stage, failure);
            return failure;
        };
        self.captureObservation(snapshot, origin, wall_us, .known_entries);
    }
    pub fn deferReadback(self: *Manager) Step {
        self.dropInventory();
        self.events_healthy = false;
        self.status.ready = false;
        self.backOff();
        return .{ .wait = self.waitDue() };
    }
    pub fn backOff(self: *Manager) void {
        self.readback_failures +|= 1;
        if (comptime build_options.diag) diag_mod.event(.readback_deferred, .{ .value = self.readback_failures });
        const shift: u4 = @intCast(@min(self.readback_failures - 1, 8));
        self.readback_wait = @min((@as(u16, 1) << shift) - 1, max_readback_wait_turns);
    }
    pub fn setClockRate(self: *Manager, rate: u32) void {
        self.inspector.clock_rate = rate;
    }
    pub fn clock(self: *Manager) !effect.Clock {
        const now = self.wall(self.wall_context);
        if (now < self.last_wall_us) return error.EffectClockReversed;
        self.last_wall_us = now;
        return .{ .prepared_us = now, .context = self.wall_context, .read = self.wall };
    }
    pub fn admit(self: *Manager) !void {
        return admitUnguarded(self) catch |failure| {
            self.status.ready = false;
            self.status.uncertain = true;
            self.status.cause = failure;
            return failure;
        };
    }

    fn admitUnguarded(self: *Manager) !void {
        self.dropInventory();
        const saved = try self.store.readInstallation() orelse return error.InstallationRequired;
        if (!std.meta.eql(saved, self.installation)) return error.InstallationMismatch;
        const id = effect.hashParts("fail2zig-native-installation-intent-v1", &.{ &saved.id, &.{@backingInt(saved.backend)}, saved.selector() });
        var result = self.inspector.admitInstallation(.{ .installation = self.inspector.installation, .intent_id = id, .revision = 1 }) catch |failure| {
            self.recordFirewallDirect(.admission_probe, failure);
            return propagateFirewall(void, failure);
        };
        defer result.deinit();
        switch (result) {
            .installed => |installed| {
                self.captureObservation(&installed.snapshot, .admission, self.observationWall(), .not_checked);
                if (installed.created) std.log.info("{s}: scaffold installed and verified (selector={s})", .{ @tagName(saved.backend), saved.selector() });
                if (self.inspector.standing_available) self.standing_token = try self.store.readStandingToken();
                self.admitted = true;
            },
            .uncertain => |failure| {
                self.recordFirewallFailure(failure);
                return error.EffectBackendUncertain;
            },
        }
    }
    pub fn token(self: *const Manager, row: Row, operation: firewall.EffectOperation) !firewall.DispatchToken {
        return .{
            .installation = self.inspector.installation,
            .effect_id = row.key,
            .aggregate_revision = std.math.cast(u64, row.evidence.wanted_rev) orelse return error.InvalidEffect,
            .scope = (try kernelScope(row.evidence.scope)).canonical,
            .operation = operation,
        };
    }
    // Does:  Tells whether the held inventory holds the row's kernel entry.
    pub fn presentIn(held: *const Inventory, row: Row) !bool {
        return try held.snapshot.claim((try kernelScope(row.evidence.scope)).canonical, row.key) == .owned;
    }
    pub fn waitDue(self: *Manager) u64 {
        const base = self.monotonic(self.monotonic_context) orelse 0;
        return base +| self.wake_interval_ns *| self.readback_wait;
    }
    pub fn step(self: *Manager) Step {
        return self.stepInner() catch |failure| .{ .fatal = failure };
    }
    pub fn runSlice(self: *Manager, limits: SliceLimits, stop: ?StopSignal) Slice {
        const start = systemMonotonic(null);
        var slice = Slice{ .outcome = .progress };
        self.drainEvents();
        if (self.readback_wait != 0) {
            self.readback_wait -= 1;
            self.status.ready = false;
            slice.outcome = .{ .wait = self.waitDue() };
            return slice;
        }
        while (slice.steps < limits.max_steps) {
            if (stop) |signal| if (signal.requested(signal.context)) {
                slice.outcome = .stop;
                break;
            };
            const before = systemMonotonic(null);
            slice.outcome = self.step();
            const after = systemMonotonic(null);
            slice.steps += 1;
            if (before != null and after != null) slice.longest_step_ns = @max(slice.longest_step_ns, after.? -| before.?);
            // Why: Without a monotonic reading the time budget cannot be enforced, so the slice ends after this step.
            if (start == null or after == null) break;
            slice.elapsed_ns = after.? -| start.?;
            if (slice.outcome != .progress or slice.elapsed_ns >= limits.max_ns) break;
        }
        return slice;
    }
    fn stepInner(self: *Manager) !Step {
        return stepInnerUnguarded(self) catch |failure| {
            if (failure == error.InstallationLost) return self.installationLost();
            if (!transientReadback(failure)) std.log.warn("native: effect runtime stopped with {d} rows: {s}", .{ self.count, @errorName(failure) });
            self.dropInventory();
            self.status.ready = false;
            self.status.uncertain = true;
            self.status.cause = failure;
            return failure;
        };
    }

    fn stepInnerUnguarded(self: *Manager) !Step {
        if (self.withdrawn) return self.withdrawnReadback();
        if (self.store.effect_publication_epoch == std.math.maxInt(u64)) return error.EffectCapacity;
        const sampled = try self.clock();
        if (self.readback_wait != 0) {
            self.status.ready = false;
            return .{ .wait = self.waitDue() };
        }
        if (!self.admitted) {
            self.admit() catch |failure| {
                if (transientReadback(failure)) return self.deferReadback();
                return @as(@TypeOf(failure)!Step, failure);
            };
            self.readback_failures = 0;
            return .progress;
        }
        if (try self.syncView()) {
            self.status.ready = false;
            return .progress;
        }
        // Why: A two-pass inspection can take more than one wake to publish, and status ages it from its start.
        const lead = if (self.events_subscribed) audit_lead_ns else 2 * self.wake_interval_ns;
        const audit_interval = self.verify_interval_ns -| lead;
        if (self.status.ready and self.verify_interval_ns != 0) {
            if (self.last_verified_ns) |verified| if (self.monotonic(self.monotonic_context)) |now| {
                // Why: Count at most one lead of elapsed inspection time so slow tools cannot force back-to-back polls.
                const start = if (self.events_subscribed) verified else @max(self.last_readback_ns orelse verified, verified -| lead);
                if (now -| start < audit_interval) return .idle;
            };
        }
        if (self.events_subscribed and self.inventory != null and self.verify_interval_ns != 0) if (self.last_readback_ns) |last| if (self.monotonic(self.monotonic_context)) |now| {
            if (now -| last >= audit_interval) return self.readback(sampled);
        };
        if (self.status.ready or !self.inventoryCurrent()) return self.readback(sampled);
        return self.select(sampled);
    }
    // Does:  Picks this step's one batch: owed host installs, else one owed range, else owed releases; with none left it turns ready.
    fn select(self: *Manager, sampled: effect.Clock) !Step {
        const held = &self.inventory.?;
        const now_us = sampled.prepared_us;
        var installs: [firewall.max_install_messages]usize = undefined;
        var install_count: usize = 0;
        var single: ?usize = null;
        var releases: [firewall.max_withdraw_messages]usize = undefined;
        var release_count: usize = 0;
        var pending: u64 = 0;
        var oldest_pending_us: ?i64 = null;
        var overdue: u64 = 0;
        var oldest_overdue_us: ?i64 = null;
        var blocking: u64 = 0;
        var oldest_blocking_us: ?i64 = null;
        var next_expiry: ?i64 = null;
        for (self.rows[0..self.count], 0..) |row, index| {
            if (row.evidence.due_us) |at| next_expiry = if (next_expiry) |prior| @min(prior, at) else at;
            if (lapsed(row, now_us)) {
                const since = row.evidence.due_us orelse row.read_us;
                overdue += 1;
                oldest_overdue_us = if (oldest_overdue_us) |prior| @min(prior, since) else since;
                if (try presentIn(held, row)) {
                    blocking += 1;
                    oldest_blocking_us = if (oldest_blocking_us) |prior| @min(prior, since) else since;
                }
                continue;
            }
            if (!owed(row) and row.matched) continue;
            pending += 1;
            oldest_pending_us = if (oldest_pending_us) |prior| @min(prior, row.read_us) else row.read_us;
            const scope = (try kernelScope(row.evidence.scope)).canonical;
            switch (row.evidence.wanted) {
                .absent => {
                    if (release_count == releases.len) continue;
                    releases[release_count] = index;
                    release_count += 1;
                },
                .present => if (firewall.batchable(scope)) {
                    if (install_count == installs.len) continue;
                    installs[install_count] = index;
                    install_count += 1;
                } else if (single == null) {
                    single = index;
                },
            }
        }
        self.next_expiry_us = next_expiry;
        self.counters.overdue_expiries = overdue;
        self.counters.pending = pending;
        self.counters.oldest_pending_us = oldest_pending_us;
        self.counters.overdue = overdue;
        self.counters.oldest_overdue_us = oldest_overdue_us;
        self.counters.overdue_blocking = blocking;
        self.counters.oldest_overdue_blocking_us = oldest_blocking_us;
        self.counters.overdue_bookkeeping = overdue - blocking;
        self.status.overdue = overdue;
        if (comptime build_options.diag) {
            diag_mod.gauge(.expiry_due, overdue);
            diag_mod.gauge(.live_pending, pending);
        }
        if (pending != 0) {
            self.status.ready = false;
            const sent: []const usize = if (install_count != 0) installs[0..install_count] else if (single) |*index| index[0..1] else releases[0..release_count];
            // Why: A drifted row is counted in the step that sends it, so a drift spread over several batches counts each row once.
            for (sent) |index| self.counters.redispatched +|= @intFromBool(!owed(self.rows[index]));
            if (install_count != 0) return self.installRows(installs[0..install_count], sampled);
            if (single) |index| return self.applyRow(index, sampled);
            return self.releaseRows(releases[0..release_count], sampled);
        }
        self.status = .{ .ready = true, .confirmed = self.status.confirmed, .overdue = overdue };
        self.last_verified_ns = self.monotonic(self.monotonic_context);
        if (comptime build_options.diag) diag_mod.verified();
        return .idle;
    }

    const EffectViewMethods = @import("effect_view.zig").Methods(@This());
    pub const syncView = EffectViewMethods.syncView;

    const EffectInventoryMethods = @import("effect_inventory.zig").Methods(@This());
    pub const validateInventory = EffectInventoryMethods.validateInventory;
    pub const keepInventory = EffectInventoryMethods.keepInventory;
    pub const dropInventory = EffectInventoryMethods.dropInventory;
    pub const inventoryCurrent = EffectInventoryMethods.inventoryCurrent;
    pub const compareRow = EffectInventoryMethods.compareRow;
    pub const recount = EffectInventoryMethods.recount;
    pub const evaluateInventory = EffectInventoryMethods.evaluateInventory;
    pub const readback = EffectInventoryMethods.readback;
    pub const unownedElementSeen = EffectInventoryMethods.unownedElementSeen;
    pub const installationLost = EffectInventoryMethods.installationLost;

    const EffectRetirementMethods = @import("effect_retirement.zig").Methods(@This());
    pub const observeRetirement = EffectRetirementMethods.observeRetirement;
    pub const settleRetirement = EffectRetirementMethods.settleRetirement;

    const EffectExpiryMethods = @import("effect_expiry.zig").Methods(@This());
    pub const expireGroup = EffectExpiryMethods.expireGroup;
    pub const expireDuringOutage = EffectExpiryMethods.expireDuringOutage;

    const EffectDispatchMethods = @import("effect_dispatch.zig").Methods(@This());
    pub const installRows = EffectDispatchMethods.installRows;
    pub const applyRow = EffectDispatchMethods.applyRow;
    pub const releaseRows = EffectDispatchMethods.releaseRows;
    pub const confirmRows = EffectDispatchMethods.confirmRows;

    const EffectStopMethods = @import("effect_stop.zig").Methods(@This());
    pub const withdrawStep = EffectStopMethods.withdrawStep;
    pub const stopFailure = EffectStopMethods.stopFailure;
    pub const stopStepInner = EffectStopMethods.stopStepInner;
    pub const withdrawnReadback = EffectStopMethods.withdrawnReadback;
    pub const residualInstalled = EffectStopMethods.residualInstalled;

    const EffectEventsMethods = @import("effect_events.zig").Methods(@This());
    pub const drainEvents = EffectEventsMethods.drainEvents;
    pub const discardEvents = EffectEventsMethods.discardEvents;
    pub const loseEvents = EffectEventsMethods.loseEvents;

    const StandingBatchMethods = @import("standing_batch.zig").Methods(@This());
    pub const runStanding = StandingBatchMethods.runStanding;
    pub const standingStep = StandingBatchMethods.standingStep;
    const StandingCheckMethods = @import("standing_check.zig").Methods(@This());
    pub const publishIgnore = StandingCheckMethods.publishIgnore;
    pub const ignoreCovering = StandingCheckMethods.ignoreCovering;
    pub const standingView = StandingCheckMethods.standingView;
};

pub fn transportInstallation(value: effect.Installation) firewall.Installation {
    return .{ .id = value.id, .transport = switch (value.backend) {
        .nftables => .nftables,
        .iptables => .iptables,
        .ipset => .ipset,
    } };
}
