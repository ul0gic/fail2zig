// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs a jail's log files through admission, continuity checks, loss settlement and round-robin polling into the pipeline.
// Holds: Read loss from truncation, replacement or removal with unread bytes is recorded in the store before reading resumes.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
// Why: F_DUPFD_CLOEXEC is F_LINUX_SPECIFIC_BASE + 6 = 1030 in include/uapi/linux/fcntl.h.
const linux_dupfd_cloexec = 1030;
const processing = @import("source_processor.zig");
const files = @import("durable_file_source.zig");
const durable = @import("../store/store.zig");
const pipeline = @import("record_pipeline.zig");
const records = @import("source_record.zig");
const time = @import("../time/time.zig");
const storage_health = @import("../platform/storage_health.zig");
const repair = @import("source_repair.zig");
const config = @import("../config/config.zig");

pub const Spec = struct { pattern: []const u8, start: files.Start = .head };
pub const ConsumerSources = struct {
    context: ?*anyopaque,
    admit: *const fn ([]const u8, [32]u8, ?*anyopaque) anyerror!void,
};
pub const Options = struct {
    processing: processing.Options,
    detection: ?@import("../detect/detection_record.zig").Consumer = null,
    staged_detection: ?@import("../detect/detection_record.zig").StagedConsumer = null,
    consumer_sources: ?ConsumerSources = null,
    retry: ?@import("../detect/retry.zig").Policy = null,
    suppress_retry_enforcement: bool = false,
    retry_hash: @import("../detect/retry.zig").HashForm = .identity,
    on_truncation: config.TruncationPolicy = .refuse,
    max_sources: usize,
    gate: ?*storage_health.Gate = null,
    monotonic_clock: ?storage_health.Clock = null,
    wall_clock: files.WallClock = .{},
    clock_context: ?*anyopaque = null,
    clock: ?*const fn (?*anyopaque) anyerror!time.Timestamp = null,
};
pub fn clonePending(a: std.mem.Allocator, saved: durable.Store.PendingSource) !durable.Store.PendingSource {
    var value = saved;
    value.identity.jail = try a.dupe(u8, saved.identity.jail);
    errdefer a.free(value.identity.jail);
    value.identity.source = try a.dupe(u8, saved.identity.source);
    errdefer a.free(value.identity.source);
    value.identity.occurrence = try a.dupe(u8, saved.identity.occurrence);
    errdefer a.free(value.identity.occurrence);
    value.identity.cursor = try a.dupe(u8, saved.identity.cursor);
    return value;
}
const Retained = struct {
    source: []const u8,
    path: []const u8,
    state: repair.Repair,
    health: records.Health,
    in_operation: bool,
    expected_durable: bool,
    incarnation: ?[16]u8,
    pending: ?durable.Store.PendingSource = null,
    descriptor: ?std.Io.File = null,
    proposal: ?files.Resume = null,
    tail_search: ?files.FileSource.TailSearch = null,
    continuity: ?files.ContinuityFailure = null,
    continuity_reported: bool = false,
    fn deinit(self: Retained, a: std.mem.Allocator) void {
        if (self.pending) |value| value.deinit(a);
        if (self.descriptor) |value| value.close(shared.runtime.io());
        a.free(self.path);
        a.free(self.source);
    }
};

pub const PausedSource = struct {
    pub const Cause = enum { resume_lost, rotated_incarnation_lost, other };
    path: []const u8,
    cause: Cause,
    // Does:  The continuity loss the source detected behind a ResumeLost pause; never missing, which path_absent reports.
    loss_reason: ?files.Discontinuity = null,
    inode: u64,
    committed_offset: u64,
    observed_size: ?u64,
    removed_inode: ?u64,
    current_inode: ?u64,
    detected_s: i64,
    repair_token: ?[56]u8,
    repair_token_len: u8,
    path_absent: bool = false,
};

pub const RecoveryReservation = struct { bytes: usize, allocations: usize, descriptors: usize };
pub const RecoverySnapshot = struct {
    allocator: std.mem.Allocator,
    generation: [32]u8,
    jail: []u8,
    max_sources: usize,
    entries: std.array_list.Managed(Retained),
    discovery_repair: repair.Repair,
    notices: shared.clock.Timer,

    pub fn reservation(max_sources: usize) !RecoveryReservation {
        if (max_sources == 0 or max_sources > durable.Limits.pending_receipts) return error.InvalidSourceLimit;
        const entry_bytes = @sizeOf(Retained) + 5 * durable.Limits.source_bytes + durable.Limits.cursor_bytes;
        return .{ .bytes = @sizeOf(RecoverySnapshot) + 64 + max_sources * entry_bytes, .allocations = 3 + 6 * max_sources, .descriptors = max_sources };
    }
    pub fn reservedBytes(self: *const RecoverySnapshot) usize {
        var bytes = @sizeOf(RecoverySnapshot) + self.jail.len + self.entries.capacity * @sizeOf(Retained);
        for (self.entries.items) |entry| {
            bytes += entry.source.len + entry.path.len;
            if (entry.pending) |pending| bytes += pending.identity.jail.len + pending.identity.source.len + pending.identity.occurrence.len + pending.identity.cursor.len;
        }
        return bytes;
    }
    pub fn descriptorCount(self: *const RecoverySnapshot) usize {
        var count: usize = 0;
        for (self.entries.items) |entry| if (entry.descriptor != null) {
            count += 1;
        };
        return count;
    }
    pub fn destroy(self: *RecoverySnapshot) void {
        const a = self.allocator;
        for (self.entries.items) |entry| entry.deinit(a);
        self.entries.deinit();
        a.free(self.jail);
        a.destroy(self);
    }
};

fn cloneRetained(a: std.mem.Allocator, original: Retained) !Retained {
    if (original.source.len == 0 or original.source.len > durable.Limits.source_bytes or original.path.len == 0 or original.path.len > durable.Limits.source_bytes) return error.InvalidSourceSpecification;
    if (original.pending) |pending| {
        if (pending.identity.jail.len > 64 or pending.identity.source.len > durable.Limits.source_bytes or pending.identity.occurrence.len > durable.Limits.source_bytes or pending.identity.cursor.len > durable.Limits.cursor_bytes) return error.PendingRecordMismatch;
    }
    var result = original;
    result.source = try a.dupe(u8, original.source);
    errdefer a.free(result.source);
    result.path = try a.dupe(u8, original.path);
    errdefer a.free(result.path);
    result.pending = if (original.pending) |pending| try clonePending(a, pending) else null;
    errdefer if (result.pending) |pending| pending.deinit(a);
    // Why: The duplicate takes the lowest free descriptor from 3 up (fcntl(2)), so it never lands on stdin, stdout or stderr.
    result.descriptor = if (original.descriptor) |file| .{ .handle = @intCast(try sys.fcntl(file.handle, linux_dupfd_cloexec, 3)), .flags = file.flags } else null;
    return result;
}
pub const SourceSlot = struct { repair: repair.Repair, pending: ?durable.Store.PendingSource };
pub const Session = struct {
    allocator: std.mem.Allocator,
    scratch: []u8,
    processor: processing.Processor,
    sources: files.FileSet,
    pipe: pipeline.Pipeline,
    next_source: usize = 0,
    notices: shared.clock.Timer,
    consumer_sources: ?ConsumerSources,
    // Does:  One slot per source in source order; only the first repair_count are set.
    slots: []SourceSlot,
    repair_count: usize = 0,
    retained: std.array_list.Managed(Retained),
    blocked_cause: ?anyerror = null,
    awaiting_discovery: bool = false,
    retained_index: usize = 0,
    discovery_repair: repair.Repair,
    scheduler_clock: ?storage_health.Clock,
    admission_phase: enum { positions, proposals, continuity, pending, discovery, ready } = .positions,
    admission_index: usize = 0,
    restore_after: ?[]const u8 = null,
    pending_after: ?[]const u8 = null,
    recovery_index: usize = 0,
    recovery_pending: bool = false,
    recovery_after: ?[]const u8 = null,
    discover_next: bool = true,
    last_failure_domain: ?repair.Domain = null,
    candidate_source: ?[]const u8 = null,
    recorded_loss: ?files.LossEvent = null,
    recorded_loss_text: ?[]u8 = null,
    limit_notice_ms: ?u64 = null,
    limit_notified: usize = 0,

    fn validateOptions(options: Options, specs: []const Spec) !void {
        if (options.staged_detection != null and (options.detection != null or options.consumer_sources == null)) return error.ConsumerManifestRequired;
        if (options.staged_detection == null and options.consumer_sources != null) return error.InvalidConsumer;
        if (options.max_sources == 0 or options.max_sources > durable.Limits.pending_receipts or specs.len == 0 or specs.len > options.max_sources) return error.InvalidSourceLimit;
        for (specs) |spec| if (spec.pattern.len == 0 or spec.pattern.len > durable.Limits.source_bytes or std.mem.indexOfScalar(u8, spec.pattern, 0) != null) return error.InvalidSourceSpecification;
        if (options.processing.max_decoded_bytes == 0 or options.processing.max_decoded_bytes > @import("source_text.zig").max_record_bytes) return error.InvalidSourceLimits;
        if (options.processing.timestamp == .journal) return error.InvalidFileTimestampSource;
    }

    pub fn prepareProcessor(allocator: std.mem.Allocator, options: Options, specs: []const Spec, scratch: []u8, now: time.Timestamp) !processing.Processor {
        try validateOptions(options, specs);
        const identity = try allocator.alloc(Spec, specs.len);
        defer allocator.free(identity);
        for (identity, specs) |*entry, spec| entry.* = .{ .pattern = spec.pattern, .start = .head };
        const configuration = try std.json.Stringify.valueAlloc(allocator, .{ .parent = options.processing.parent_generation, .sources = identity, .maximum_sources = options.max_sources }, .{});
        defer allocator.free(configuration);
        var bound = options.processing;
        std.crypto.hash.sha2.Sha256.hash(configuration, &bound.parent_generation, .{});
        var processor = if (options.staged_detection) |consumer| try processing.Processor.initWithStaged(allocator, bound, scratch, now, consumer) else try processing.Processor.initWithDetection(
            allocator,
            bound,
            scratch,
            now,
            options.detection,
        );
        if (options.retry) |policy| try processor.bindRetry(policy, options.suppress_retry_enforcement, options.retry_hash);
        return processor;
    }

    pub fn create(allocator: std.mem.Allocator, store: *durable.Store, options: Options, specs: []const Spec) !*Session {
        return createInternal(allocator, store, options, specs, false);
    }
    pub fn createDeferred(allocator: std.mem.Allocator, store: *durable.Store, options: Options, specs: []const Spec) !*Session {
        return createInternal(allocator, store, options, specs, true);
    }
    fn createInternal(allocator: std.mem.Allocator, store: *durable.Store, options: Options, specs: []const Spec, deferred: bool) !*Session {
        const admitted = store.receipt_limit orelse return error.ReceiptStorageRequired;
        if (store.schema_version < 4 or store.schema_version > durable.latest_schema) return error.NativeTimeStorageRequired;
        if (options.detection != null and store.schema_version < 6) return error.DetectionStorageRequired;
        if (options.staged_detection != null and (options.detection != null or options.consumer_sources == null or store.schema_version < 12)) return error.ConsumerManifestRequired;
        try validateOptions(options, specs);
        if (options.max_sources > admitted) return error.InvalidSourceLimit;
        if (options.processing.timestamp == .field and options.processing.timestamp.field.infer_year and store.schema_version < 5) return error.InferenceStorageRequired;
        if (options.processing.timestamp == .field and options.processing.timestamp.field.zone != null and store.schema_version < 11) return error.NativeTimeProvenanceRequired;
        var receipt_clock = pipeline.ReceiptAdmission{ .generation = @as([32]u8, @splat(0)), .clock_context = options.clock_context };
        if (options.clock) |read| receipt_clock.clock = read;
        const now = try receipt_clock.clock(receipt_clock.clock_context);
        const scratch = try allocator.alloc(u8, options.processing.max_decoded_bytes);
        errdefer allocator.free(scratch);
        var processor = try prepareProcessor(allocator, options, specs, scratch, now);
        const slots = try allocator.alloc(SourceSlot, options.max_sources);
        errdefer allocator.free(slots);
        if (options.retry) |policy| {
            try store.admitRetry(options.processing.jail, processor.generation, policy);
            try store.validateRetry(options.processing.jail, processor.generation, policy);
        }
        processor.processing_clock = .{ .read = receipt_clock.clock, .context = receipt_clock.clock_context };
        const notices = try shared.clock.Timer.start();
        const self = try allocator.create(Session);
        errdefer allocator.destroy(self);
        // Why: The pipeline and the discovery repair state need the session's own address and clock, so both are set just below.
        self.* = .{
            .allocator = allocator,
            .scratch = scratch,
            .processor = processor,
            .sources = try files.FileSet.init(allocator, options.processing.jail),
            .pipe = undefined,
            .notices = notices,
            .consumer_sources = options.consumer_sources,
            .slots = slots,
            .retained = std.array_list.Managed(Retained).init(allocator),
            .discovery_repair = undefined,
            .scheduler_clock = options.monotonic_clock,
        };
        errdefer self.sources.deinit();
        self.sources.max_sources = options.max_sources;
        self.sources.policy = options.on_truncation;
        self.sources.wall_clock = options.wall_clock;
        self.sources.initialize_source = bindFile;
        self.sources.initialize_userdata = self;
        for (specs) |spec| try self.sources.add(spec.pattern, spec.start);
        self.processor.monotonic_clock = .{ .read = monotonic, .context = self };
        self.discovery_repair = try repair.Repair.init(try repair.Binding.init(self.processor.generation, self.sources.jail), self.nowMs());
        receipt_clock.generation = self.processor.generation;
        self.pipe = .{ .store = store, .jail = self.sources.jail, .processor = self.processor.adapter(), .gate = options.gate, .receipts = receipt_clock };
        try self.pipe.restore(allocator);
        if (deferred) return self;
        try store.visitSources(self.pipe.jail, restoreSource, self);
        try store.visitPendingReceipts(restorePending, self);
        if (try store.revision(self.pipe.jail) != self.pipe.revision) return error.StaleCheckpoint;
        try self.sources.discover();
        try self.initializeRepairs();
        self.admission_phase = .ready;
        return self;
    }
    pub fn destroy(self: *Session) void {
        std.debug.assert(!self.processor.in_flight);
        self.sources.deinit();
        if (self.recorded_loss_text) |text| self.allocator.free(text);
        for (self.slots[0..self.repair_count]) |slot| if (slot.pending) |value| value.deinit(self.allocator);
        self.allocator.free(self.slots);
        for (self.retained.items) |value| value.deinit(self.allocator);
        self.retained.deinit();
        self.allocator.free(self.scratch);
        self.allocator.destroy(self);
    }

    pub fn exportRecovery(self: *const Session) !*RecoverySnapshot {
        if (self.processor.in_flight) return error.ConsumerBusy;
        _ = try RecoverySnapshot.reservation(self.sources.max_sources);
        if (self.repair_count > self.sources.sources.items.len) return error.RestoreRequired;
        const a = self.allocator;
        const out = try a.create(RecoverySnapshot);
        errdefer a.destroy(out);
        out.* = .{
            .allocator = a,
            .generation = self.processor.generation,
            .jail = try a.dupe(u8, self.pipe.jail),
            .max_sources = self.sources.max_sources,
            .entries = std.array_list.Managed(Retained).init(a),
            .discovery_repair = self.discovery_repair,
            .notices = self.notices,
        };
        errdefer {
            for (out.entries.items) |entry| entry.deinit(a);
            out.entries.deinit();
            a.free(out.jail);
        }
        try out.entries.ensureTotalCapacityPrecise(self.sources.max_sources);
        for (self.sources.sources.items, 0..) |source, index| {
            var previous: ?Retained = null;
            for (self.retained.items) |entry| if (std.mem.eql(u8, entry.source, source.source_id)) {
                previous = entry;
                break;
            };
            const initialized = index < self.repair_count;
            if (!initialized) if (previous) |entry| if (entry.incarnation) |expected| {
                const observed = source.committed orelse return error.MissingFileCheckpoint;
                if (!std.mem.eql(u8, &expected, &observed.incarnation)) return error.ResumeLost;
            };
            const state = if (initialized) self.slots[index].repair else if (previous) |entry| entry.state else try repair.Repair.init(
                try repair.Binding.init(self.processor.generation, source.source_id),
                self.discovery_repair.last_now_ms,
            );
            const pending = if (initialized) self.slots[index].pending else if (previous) |entry| entry.pending else null;
            const original = Retained{
                .source = source.source_id,
                .path = source.path,
                .state = state,
                .health = if (initialized) source.health else if (previous) |entry| entry.health else source.health,
                .in_operation = source.in_operation,
                .expected_durable = source.baseline_committed or (if (previous) |entry| entry.expected_durable else false),
                .incarnation = if (source.committed) |saved| saved.incarnation else if (previous) |entry| entry.incarnation else null,
                .pending = pending,
                .descriptor = source.file orelse if (previous) |entry| entry.descriptor else null,
                .proposal = if (!source.baseline_committed) source.committed orelse (if (previous) |entry| entry.proposal else null) else null,
                .tail_search = if (initialized) source.tail_search else if (previous) |entry| entry.tail_search else source.tail_search,
                .continuity = if (initialized) source.continuity_failure else if (previous) |entry| entry.continuity else source.continuity_failure,
                .continuity_reported = if (initialized) source.continuity_reported else if (previous) |entry| entry.continuity_reported else source.continuity_reported,
            };
            if (out.entries.items.len == self.sources.max_sources) return error.SourceLimit;
            out.entries.appendAssumeCapacity(try cloneRetained(a, original));
        }
        for (self.retained.items) |entry| {
            var adopted = false;
            for (out.entries.items) |copied| if (std.mem.eql(u8, copied.source, entry.source)) {
                adopted = true;
                break;
            };
            if (adopted) continue;
            if (out.entries.items.len == self.sources.max_sources) return error.SourceLimit;
            out.entries.appendAssumeCapacity(try cloneRetained(a, entry));
        }
        return out;
    }

    pub fn importRecovery(self: *Session, snapshot: *const RecoverySnapshot) !void {
        if (self.processor.in_flight or self.admission_phase != .positions or self.sources.sources.items.len != 0 or self.retained.items.len != 0) return error.RecoveryOutOfOrder;
        if (self.sources.max_sources != snapshot.max_sources or !std.mem.eql(
            u8,
            &self.processor.generation,
            &snapshot.generation,
        ) or !std.mem.eql(u8, self.pipe.jail, snapshot.jail)) return error.SourceGenerationMismatch;
        if (snapshot.entries.items.len > self.sources.max_sources) return error.SourceLimit;
        var staged = std.array_list.Managed(Retained).init(self.allocator);
        errdefer {
            for (staged.items) |entry| entry.deinit(self.allocator);
            staged.deinit();
        }
        try staged.ensureTotalCapacityPrecise(self.sources.max_sources);
        for (snapshot.entries.items) |entry| staged.appendAssumeCapacity(try cloneRetained(self.allocator, entry));
        self.retained.deinit();
        self.retained = staged;
        self.discovery_repair = snapshot.discovery_repair;
        self.notices = snapshot.notices;
    }

    fn retainedSource(self: *Session, source: []const u8) ?*Retained {
        for (self.retained.items) |*value| if (std.mem.eql(u8, value.source, source)) return value;
        return null;
    }
    pub fn verifyRecoverySources(self: *Session) !void {
        if (self.pipe.gate) |gate| {
            const status = gate.snapshot();
            if (status.phase != .recovering or status.recovery_step != .sources) return error.RecoveryOutOfOrder;
        }
        if (!self.pipe.ready) return error.RestoreRequired;
        var index: usize = 0;
        while (index < self.sources.sources.items.len) {
            const source = &self.sources.sources.items[index];
            const held = index < self.repair_count and self.slots[index].repair.state.phase == .intervention and source.continuity_failure != null;
            const failure = source.continuity_failure;
            const reported = source.continuity_reported;
            const detected = source.detected_s;
            var dropped = false;
            defer if (held and !dropped) {
                source.continuity_failure = failure;
                source.continuity_reported = reported;
                source.detected_s = detected;
            };
            const continuous = source.verifyContinuity() catch |err| {
                if (err == error.ResumeLost) if (self.sources.removedVerdict(index)) |verdict| if (!try self.hasPendingReceipt(source)) {
                    try self.resolveRemoved(index, verdict);
                    dropped = true;
                    continue;
                };
                return err;
            };
            if (!continuous) return error.ResumeLost;
            if (source.pending_loss != null) _ = try self.settleLoss(index, try self.hasPendingReceipt(source));
            index += 1;
        }
        try self.pipe.store.visitPendingReceipts(restorePending, self);
        if (try self.pipe.store.revision(self.pipe.jail) != self.pipe.revision) return error.StaleCheckpoint;
    }
    fn bindFile(source: *files.FileSource, context: ?*anyopaque) !void {
        const self: *Session = @ptrCast(@alignCast(context.?));
        try self.processor.bindFile(source);
        if (self.consumer_sources) |binding| binding.admit(source.source_id, self.processor.generation, binding.context) catch |err| return self.storageFailure(err);
    }
    fn monotonic(context: ?*anyopaque) u64 {
        const self: *Session = @ptrCast(@alignCast(context.?));
        return self.nowMs();
    }
    fn nowMs(self: *Session) u64 {
        if (self.scheduler_clock) |clock| return clock.read(clock.context);
        return self.notices.read() / std.time.ns_per_ms;
    }
    fn initializeRepairs(self: *Session) !void {
        while (self.repair_count < self.sources.sources.items.len) : (self.repair_count += 1) {
            const source = &self.sources.sources.items[self.repair_count];
            if (self.retainedSource(source.source_id)) |previous| {
                if (previous.incarnation) |expected| {
                    const saved = source.committed orelse return error.MissingFileCheckpoint;
                    if (!std.mem.eql(u8, &expected, &saved.incarnation)) return error.ResumeLost;
                }
                self.slots[self.repair_count] = .{ .repair = previous.state, .pending = previous.pending };
                previous.pending = null;
                source.health = previous.health;
                source.continuity_failure = previous.continuity;
                source.continuity_reported = previous.continuity_reported;
                source.in_operation = previous.in_operation;
                if (!source.baseline_committed) source.tail_search = previous.tail_search;
            } else self.slots[self.repair_count] = .{ .repair = try repair.Repair.init(try repair.Binding.init(self.processor.generation, source.source_id), self.nowMs()), .pending = null };
        }
    }
    pub fn awaitingPath(self: *const Session) bool {
        if (self.awaiting_discovery) return true;
        for (0..self.sources.configuredCount()) |i| if (self.sources.configuredStatus(i).?.presence == .missing) return true;
        for (self.sources.sources.items) |source| if (source.awaiting_path or source.named_path != .present or source.health == .missing) return true;
        return false;
    }
    pub fn repairSnapshot(self: *const Session) repair.Snapshot {
        var result = self.discovery_repair.snapshot();
        for (self.slots[0..self.repair_count]) |slot| {
            const candidate = slot.repair.snapshot();
            if (candidate.phase == .intervention) return candidate;
            if (result.phase == .healthy and candidate.phase != .healthy) result = candidate;
        }
        for (self.retained.items) |value| {
            var adopted = false;
            for (self.sources.sources.items) |source| if (std.mem.eql(u8, source.source_id, value.source)) {
                adopted = true;
                break;
            };
            if (adopted) continue;
            const candidate = value.state.snapshot();
            if (candidate.phase == .intervention) return candidate;
            if (result.phase == .healthy and candidate.phase != .healthy) result = candidate;
        }
        return result;
    }
    pub const ContinuityReport = struct {
        jail: []const u8,
        source: []const u8,
        path: []const u8,
        failure: files.ContinuityFailure,
    };

    pub fn nextUnreportedContinuityFailure(self: *Session) ?ContinuityReport {
        for (self.sources.sources.items[0..self.repair_count], self.slots[0..self.repair_count]) |*source, slot| {
            const state = slot.repair;
            if (state.state.phase != .intervention or source.continuity_reported) continue;
            const failure = source.continuity_failure orelse continue;
            source.continuity_reported = true;
            return .{ .jail = self.pipe.jail, .source = source.source_id, .path = source.path, .failure = failure };
        }
        for (self.retained.items) |*value| {
            if (value.state.state.phase != .intervention or value.continuity_reported) continue;
            const failure = value.continuity orelse continue;
            var adopted = false;
            for (self.sources.sources.items) |source| if (std.mem.eql(u8, source.source_id, value.source)) {
                adopted = true;
                break;
            };
            if (adopted) continue;
            value.continuity_reported = true;
            return .{ .jail = self.pipe.jail, .source = value.source, .path = value.path, .failure = failure };
        }
        return null;
    }
    fn storageFailure(self: *Session, cause: anyerror) anyerror {
        self.last_failure_domain = .storage;
        self.pipe.ready = false;
        if (self.pipe.gate) |gate| gate.failed(
            cause,
            .{ .sqlite_code = self.pipe.store.last_error_code, .rollback_code = self.pipe.store.rollback_error_code, .reopen_required = self.pipe.store.reopen_required },
        );
        return cause;
    }
    fn sourceFailure(self: *Session, state: *repair.Repair, cause: anyerror) anyerror {
        const domain = state.failed(cause, self.nowMs()) catch |failure| return failure;
        self.last_failure_domain = domain;
        self.blocked_cause = if (pipeline.Pipeline.commitBlocked(cause)) cause else null;
        self.sources.health = switch (cause) {
            error.SourceRepairPending, error.ReserveBackpressure, error.RetryCapacity, error.RetryEligibilityPending, error.StorageCapacity => .waiting,
            error.FileNotFound => .missing,
            error.AccessDenied => .permission_denied,
            error.ResumeLost, error.RotatedIncarnationLost, error.PendingRecordMismatch, error.PendingRecordUnavailable => .resume_lost,
            else => if (domain == .storage) .commit_failed else .read_failed,
        };
        return switch (domain) {
            .pending, .transient_source => error.SourceRepairPending,
            .source_intervention => error.SourceInterventionRequired,
            .storage => self.storageFailure(cause),
        };
    }
    fn sourceBinding(self: *Session, source: *const files.FileSource, pending: anytype) !repair.Binding {
        var result = try repair.Binding.init(self.processor.generation, source.source_id);
        if (pending) |saved| {
            if (!std.mem.eql(u8, &saved.identity.generation, &self.processor.generation)) return error.SourceGenerationMismatch;
            result = try result.withPending(saved.identity.occurrence, saved.identity.cursor, saved.identity.raw_hash, saved.receipt_us);
        }
        return result;
    }
    fn bindPending(self: *Session, index: usize, pending: ?durable.Store.PendingSource) !repair.Binding {
        const state = &self.slots[index].repair;
        const binding = try self.sourceBinding(&self.sources.sources.items[index], pending);
        if (state.state.phase != .healthy and !std.meta.eql(state.binding, binding)) {
            if (pending != null or state.binding.pending_digest == null) return error.PendingRecordMismatch;
            const proof = self.slots[index].pending orelse return error.PendingRecordMismatch;
            const original = try self.sourceBinding(&self.sources.sources.items[index], @as(?durable.Store.PendingSource, proof));
            if (!std.meta.eql(original, state.binding)) return error.PendingRecordMismatch;
            const committed = self.pipe.store.committedReceipt(proof.identity) catch |err| return self.storageFailure(err);
            if (committed == null or committed.?.us != proof.receipt_us) return error.PendingRecordMismatch;
            try state.resolveCommittedPending(original);
        }
        if (pending) |saved| {
            const replacement = try clonePending(self.allocator, saved);
            if (self.slots[index].pending) |value| value.deinit(self.allocator);
            self.slots[index].pending = replacement;
        } else {
            if (self.slots[index].pending) |value| value.deinit(self.allocator);
            self.slots[index].pending = null;
        }
        if (state.state.phase == .healthy) try state.bindHealthy(binding);
        return binding;
    }
    fn hasPendingReceipt(self: *Session, source: *const files.FileSource) !bool {
        const pending = self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source.source_id) catch |err| return self.storageFailure(err);
        defer if (pending) |saved| saved.deinit(self.allocator);
        return pending != null;
    }
    fn lossFailure(self: *Session, index: usize, cause: anyerror) anyerror {
        if (cause == error.InvalidRecord and index < self.repair_count) return self.sourceFailure(&self.slots[index].repair, cause);
        return self.storageFailure(cause);
    }
    const SizeText = struct {
        size: ?u64,
        pub fn format(self: SizeText, writer: *std.Io.Writer) std.Io.Writer.Error!void {
            if (self.size) |value| try writer.print("{d}", .{value}) else try writer.writeAll("unknown");
        }
    };
    fn rememberLoss(self: *Session, event: files.LossEvent) !void {
        const text = try self.allocator.alloc(u8, event.path.len + event.source_id.len);
        @memcpy(text[0..event.path.len], event.path);
        @memcpy(text[event.path.len..], event.source_id);
        if (self.recorded_loss_text) |previous| self.allocator.free(previous);
        self.recorded_loss_text = text;
        var copy = event;
        copy.jail = self.pipe.jail;
        copy.path = text[0..event.path.len];
        copy.source_id = text[event.path.len..];
        self.recorded_loss = copy;
    }
    fn settleLoss(self: *Session, index: usize, receipt_in_flight: bool) !bool {
        const source = &self.sources.sources.items[index];
        const loss = source.pending_loss orelse return false;
        const state = &self.slots[index].repair;
        var stored: ?durable.Store.PendingSource = null;
        defer if (stored) |saved| saved.deinit(self.allocator);
        if (receipt_in_flight) {
            if (source.policy != .restart or !self.pendingDiscardable()) return self.sourceFailure(state, error.ResumeLost);
            stored = self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source.source_id) catch |err| return self.storageFailure(err);
            if (stored) |saved| {
                const committed = self.pipe.store.committedReceipt(saved.identity) catch |err| return self.storageFailure(err);
                if (committed != null or !loss.checkpoint_durable) return self.sourceFailure(state, error.ResumeLost);
            }
        }
        const cursor = if (loss.checkpoint_durable) try std.json.Stringify.valueAlloc(self.allocator, source.committed.?, .{}) else null;
        defer if (cursor) |bytes| self.allocator.free(bytes);
        const reset: ?durable.Store.CheckpointReset = if (cursor) |bytes| .{ .jail = self.pipe.jail, .source_id = source.source_id, .cursor_json = bytes, .discard_pending = stored != null } else null;
        var event = loss.event;
        event.sequence = self.pipe.store.recordContinuityLoss(event, reset) catch |err| return self.lossFailure(index, err);
        _ = source.takePendingLoss();
        try self.rememberLoss(event);
        if (receipt_in_flight) self.dropPendingState(index);
        const dropped = if (receipt_in_flight) " (the uncommitted record read past that offset was dropped)" else "";
        if (event.reason == .replaced) {
            std.log.warn("native: jail={f} source=file path={f} continuity loss recorded: the log was replaced and its previous file (inode={d} committed_offset={d}) is gone; the new file (size={f}) is read from offset 0 under on_truncation=restart; records appended after offset {d} in the previous file were never read{s}", .{
                shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path), event.inode, event.committed_offset, SizeText{ .size = event.observed_size }, event.committed_offset, dropped,
            });
            return receipt_in_flight;
        }
        std.log.warn("native: jail={f} source=file path={f} continuity loss recorded: truncated in place (inode={d} committed_offset={d} size={f}) under on_truncation=restart; reading restarts at offset 0; records appended after offset {d} and removed by the truncation were never read{s}", .{
            shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path), event.inode, event.committed_offset, SizeText{ .size = event.observed_size }, event.committed_offset, dropped,
        });
        return receipt_in_flight;
    }
    fn pendingDiscardable(self: *const Session) bool {
        return self.processor.staged_detector == null or self.blocked_cause != null;
    }
    fn dropPendingState(self: *Session, index: usize) void {
        const source_id = self.sources.sources.items[index].source_id;
        if (self.slots[index].pending) |proof| proof.deinit(self.allocator);
        self.slots[index].pending = null;
        self.voidCandidate(source_id);
        self.slots[index].repair.discardPending();
    }
    fn voidCandidate(self: *Session, source_id: []const u8) void {
        const held = self.candidate_source orelse return;
        if (!std.mem.eql(u8, held, source_id)) return;
        if (self.processor.staged_detector) |consumer| if (consumer.void_hold) |release| release(held, consumer.context);
        self.candidate_source = null;
        self.pipe.candidate_receipt = null;
    }
    fn followCandidate(self: *Session, source_id: []const u8) void {
        if (self.pipe.candidate_receipt != null) {
            self.candidate_source = source_id;
        } else if (self.candidate_source) |held| self.voidCandidate(held);
    }
    fn parked(self: *Session) error{RestoreRequired} {
        self.pipe.park();
        return error.RestoreRequired;
    }
    fn resolveRemoved(self: *Session, index: usize, verdict: files.RemovedVerdict) !void {
        const source = &self.sources.sources.items[index];
        const failure = source.continuity_failure.?;
        const saved = source.committed.?;
        const successor = self.sources.removedSuccessor(index);
        const unread = verdict != .drained;
        if (unread and self.sources.policy == .refuse) return error.RotatedIncarnationLost;
        // Why: A drained rotated copy can still match under a new name, so it keeps its row and is found again by device and inode.
        if (!unread and failure.kind == .replaced) {
            try self.sources.addReleased(source.source_id, source.path, saved);
            std.log.info("native: jail={f} source=file path={f} released rotated incarnation inode={d}: read to its end; its saved position stays while a matching file has that inode", .{
                shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path), failure.committed_inode,
            });
            self.dropSource(index);
            self.awaiting_discovery = self.sources.sources.items.len == 0;
            return;
        }
        var event = files.LossEvent{
            .sequence = 0,
            .jail = self.pipe.jail,
            .path = source.path,
            .source_id = source.source_id,
            .wall_us = self.sources.wall_clock.us(),
            .reason = .rotated_unread_removed,
            .inode = failure.committed_inode,
            .committed_offset = failure.committed_offset,
            .observed_size = saved.observed_size,
        };
        if (unread) event.sequence = self.pipe.store.recordContinuityLoss(event, null) catch |err| return self.lossFailure(index, err);
        self.pipe.store.retireSourceCheckpoint(self.pipe.jail, source.source_id) catch |err| return self.storageFailure(err);
        if (unread) {
            const current_offset: ?u64 = if (successor) |position| self.sources.sources.items[position].committed.?.offset else null;
            try self.rememberLoss(event);
            std.log.warn("native: jail={f} source=file path={f} continuity loss recorded: rotated incarnation inode={d} was removed with unread bytes (committed_offset={d} last_size={f}) under on_truncation=restart; current inode={f} resumes at offset {f}", .{
                shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path),       event.inode,                        event.committed_offset,
                SizeText{ .size = event.observed_size }, SizeText{ .size = failure.observed_inode }, SizeText{ .size = current_offset },
            });
        } else std.log.info("native: jail={f} source=file path={f} released removed file inode={d}: read to its end, so nothing was lost; no file has appeared at the path; reading resumes when the path reappears", .{
            shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path), failure.committed_inode,
        });
        self.dropSource(index);
        if (successor == null) self.awaiting_discovery = self.sources.sources.items.len == 0;
    }
    fn retireUnlinked(self: *Session, index: usize) !bool {
        const source = &self.sources.sources.items[index];
        if (!try source.markUnlinkedAndDrained(self.nowMs())) return false;
        const verdict = if (source.continuity_failure.?.kind == .missing) .drained else self.sources.removedVerdict(index);
        if (verdict == .drained and !try self.hasPendingReceipt(source)) {
            try self.resolveRemoved(index, .drained);
            return true;
        }
        source.continuity_failure = null;
        return false;
    }
    // Does:  Frees the slot of a file read to its end and unchanged for five minutes while matches wait; its stored position stays.
    fn releaseQuiet(self: *Session, index: usize) !bool {
        const source = &self.sources.sources.items[index];
        if (!try source.drainedAndQuiet(self.nowMs()) or !self.sources.waiting()) return false;
        if (try self.hasPendingReceipt(source)) return false;
        const saved = source.committed.?;
        try self.sources.addReleased(source.source_id, source.path, saved);
        std.log.info("native: jail={f} source=file path={f} released its source slot: inode={d} read to offset {d} and unchanged for 5 minutes while other matching files wait; it resumes from that offset if it grows", .{
            shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path), saved.inode, saved.offset,
        });
        self.dropSource(index);
        return true;
    }
    // Does:  Places a stored position when every slot is taken: one read to its end is released, others take a drained one's slot or wait.
    // Holds: Every stored position is attached or released with its row; only one with a pending receipt can still refuse the start.
    fn placeOverflow(self: *Session, path: []const u8, source_id: []const u8, checkpoint: files.Resume) !void {
        const pending = self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source_id) catch |err| return self.storageFailure(err);
        defer if (pending) |saved| saved.deinit(self.allocator);
        if (pending == null) {
            // Why: A file that is not at its stored path may match under another name, so discovery finds it by device and inode instead.
            const size = try sizeAt(path, checkpoint) orelse return self.sources.addReleased(source_id, path, checkpoint);
            if (size == checkpoint.offset) return self.sources.addReleased(source_id, path, checkpoint);
        }
        for (self.sources.sources.items, 0..) |*source, index| {
            const saved = source.committed orelse continue;
            const size = try sizeAt(source.path, saved) orelse continue;
            if (size != saved.offset or try self.hasPendingReceipt(source)) continue;
            try self.sources.addReleased(source.source_id, source.path, saved);
            self.dropSource(index);
            return self.sources.addResume(path, source_id, checkpoint);
        }
        if (pending != null) return error.SourceLimit;
        try self.sources.addReleased(source_id, path, checkpoint);
    }
    // Does:  Gives the size of the file at path when it is the checkpoint's regular file by device and inode, else null.
    fn sizeAt(path: []const u8, checkpoint: files.Resume) !?u64 {
        const stat = sys.fstatat(std.posix.AT.FDCWD, path, 0) catch |err| switch (err) {
            error.FileNotFound => return null,
            else => return err,
        };
        if (!std.posix.S.ISREG(stat.mode) or stat.dev != checkpoint.device or stat.ino != checkpoint.inode) return null;
        return @intCast(stat.size);
    }
    // Does:  Deletes the stored positions of released files a whole discovery pass no longer found, recording a loss for unread bytes.
    // Holds: A loss is recorded at most once per row: its last size drops to the offset once the event is stored.
    fn retireReleasedRows(self: *Session) !void {
        while (self.sources.retired.items.len != 0) {
            const entry = &self.sources.retired.items[self.sources.retired.items.len - 1];
            const last_size = entry.last_size orelse entry.checkpoint.observed_size;
            // Why: An unknown last size counts as unread, as it does for a removed source, so a loss is never dropped unseen.
            if (if (last_size) |size| size > entry.checkpoint.offset else true) {
                var event = files.LossEvent{
                    .sequence = 0,
                    .jail = self.pipe.jail,
                    .path = entry.path,
                    .source_id = entry.source_id,
                    .wall_us = self.sources.wall_clock.us(),
                    .reason = .rotated_unread_removed,
                    .inode = entry.inode,
                    .committed_offset = entry.checkpoint.offset,
                    .observed_size = last_size,
                };
                event.sequence = self.pipe.store.recordContinuityLoss(event, null) catch |err| return self.storageFailure(err);
                entry.last_size = entry.checkpoint.offset;
                try self.rememberLoss(event);
                std.log.warn("native: jail={f} source=file path={f} continuity loss recorded: released file inode={d} is no longer found with unread bytes (committed_offset={d} last_size={f})", .{
                    shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(entry.path), entry.inode, entry.checkpoint.offset, SizeText{ .size = last_size },
                });
            }
            self.pipe.store.retireSourceCheckpoint(self.pipe.jail, entry.source_id) catch |err| return self.storageFailure(err);
            std.log.info("native: jail={f} source=file path={f} released file inode={d} is no longer found; its saved position is removed", .{
                shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(entry.path), entry.inode,
            });
            if (self.sources.retired.pop()) |done| self.sources.freeReleased(done);
        }
    }
    fn dropSource(self: *Session, index: usize) void {
        self.voidCandidate(self.sources.sources.items[index].source_id);
        var removed = self.sources.sources.orderedRemove(index);
        removed.deinit();
        if (index >= self.repair_count) return;
        if (self.slots[index].pending) |proof| proof.deinit(self.allocator);
        std.mem.copyForwards(SourceSlot, self.slots[index .. self.repair_count - 1], self.slots[index + 1 .. self.repair_count]);
        self.repair_count -= 1;
    }
    pub fn pausedSource(self: *const Session, index: usize) ?PausedSource {
        if (index >= self.repair_count) return null;
        const snapshot = self.slots[index].repair.snapshot();
        if (snapshot.phase != .intervention) return null;
        const source = &self.sources.sources.items[index];
        const last = snapshot.last_cause orelse return null;
        const cause: PausedSource.Cause = if (last == error.ResumeLost) .resume_lost else if (last == error.RotatedIncarnationLost) .rotated_incarnation_lost else .other;
        var result = PausedSource{
            .path = source.path,
            .cause = cause,
            .inode = 0,
            .committed_offset = 0,
            .observed_size = null,
            .removed_inode = null,
            .current_inode = null,
            .detected_s = source.detected_s,
            .repair_token = null,
            .repair_token_len = 0,
        };
        if (source.continuity_failure) |failure| {
            result.path_absent = failure.kind == .missing;
            if (cause == .resume_lost and failure.kind != .missing) result.loss_reason = failure.kind;
            result.inode = failure.committed_inode;
            result.committed_offset = failure.committed_offset;
            result.observed_size = failure.observed_size;
            if (cause == .rotated_incarnation_lost) {
                result.observed_size = source.committed.?.observed_size;
                result.removed_inode = failure.committed_inode;
                result.current_inode = failure.observed_inode;
            }
        } else if (source.pending_loss) |loss| {
            result.inode = loss.event.inode;
            result.committed_offset = loss.event.committed_offset;
            result.observed_size = loss.event.observed_size;
        } else if (source.committed) |saved| {
            result.inode = saved.inode;
            result.committed_offset = saved.offset;
            result.observed_size = saved.observed_size;
        }
        if (source.baseline_committed and cause != .other and result.loss_reason != .prefix_changed) {
            var buffer: [56]u8 = undefined;
            if (std.fmt.bufPrint(&buffer, "ack-{d}-{d}-{d}", .{ result.inode, result.committed_offset, result.detected_s })) |text| {
                result.repair_token = buffer;
                result.repair_token_len = @intCast(text.len);
            } else |err| switch (err) {
                error.NoSpaceLeft => {},
            }
        }
        return result;
    }
    fn verifySourceTurn(self: *Session, index: usize) !void {
        const source = &self.sources.sources.items[index];
        const state = &self.slots[index].repair;
        if (state.state.phase == .intervention) return error.SourceInterventionRequired;
        var token: ?repair.Token = null;
        if (state.state.phase != .healthy) {
            token = try state.begin(self.nowMs(), true);
            if (token == null) return error.SourceRepairPending;
        }
        const pending = self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source.source_id) catch |err| return self.storageFailure(err);
        defer if (pending) |saved| saved.deinit(self.allocator);
        var binding = self.bindPending(index, pending) catch |err| return if (self.last_failure_domain == .storage) err else self.sourceFailure(state, err);
        if (token != null) token = try state.begin(self.nowMs(), true);
        if (source.file == null) if (self.retainedSource(source.source_id)) |previous| if (previous.descriptor) |descriptor| {
            source.attachRetained(descriptor) catch |err| return self.sourceFailure(state, err);
            descriptor.close(shared.runtime.io());
            previous.descriptor = null;
        };
        const continuous = source.verifyContinuityTurn() catch |err| {
            if (err == error.ResumeLost and pending == null) if (self.sources.removedVerdict(index)) |verdict| {
                self.resolveRemoved(index, verdict) catch |failure| return if (failure == error.RotatedIncarnationLost) self.sourceFailure(state, failure) else failure;
                return;
            };
            return self.sourceFailure(state, err);
        };
        if (!continuous) {
            if (pending != null or !source.awaiting_path) return self.sourceFailure(state, error.FileNotFound);
        } else {
            if (pending) |saved| source.verifyPending(saved.identity) catch |err| {
                if (source.pending_loss == null or source.policy != .restart) return self.sourceFailure(state, if (source.pending_loss != null) error.ResumeLost else err);
            };
            if (try self.settleLoss(index, pending != null)) {
                binding = state.binding;
                if (token != null) token = try state.begin(self.nowMs(), true);
            }
        }
        if (token) |value| if (state.state.phase == .verifying) state.continuityVerified(value, binding) catch |err| return self.sourceFailure(state, err);
    }
    fn sourceIoAdmission(self: *Session) !void {
        if (!self.pipe.ready) return error.RestoreRequired;
        if (self.pipe.gate) |gate| {
            const status = gate.snapshot();
            if (status.phase != .healthy and !(status.phase == .recovering and status.recovery_step == .sources)) return error.RecoveryOutOfOrder;
            if (status.generation != self.pipe.recovery_generation) return error.RestoreRequired;
        }
    }
    pub fn admissionTurn(self: *Session) !bool {
        try self.sourceIoAdmission();
        self.last_failure_domain = null;
        switch (self.admission_phase) {
            .positions => {
                const position = self.pipe.store.readSourcePosition(self.allocator, self.pipe.jail, self.restore_after, self.pipe.revision) catch |err| return self.storageFailure(err);
                if (position) |saved| {
                    defer saved.deinit(self.allocator);
                    const parsed = try std.json.parseFromSlice(files.Resume, self.allocator, saved.cursor, .{});
                    defer parsed.deinit();
                    if (saved.path.len == 0) return error.InvalidFileCursor;
                    if (self.sources.sources.items.len < self.sources.max_sources)
                        try self.sources.addResume(saved.path, saved.source, parsed.value)
                    else
                        try self.placeOverflow(saved.path, saved.source, parsed.value);
                    try self.initializeRepairs();
                    self.restore_after = self.sources.knownId(saved.source) orelse return error.InvalidFileCursor;
                } else self.admission_phase = .proposals;
            },
            .proposals => {
                if (self.retained_index < self.retained.items.len) {
                    const previous = &self.retained.items[self.retained_index];
                    if (self.sources.knownId(previous.source) == null) {
                        if (previous.expected_durable) return error.MissingFileCheckpoint;
                        const proposal = previous.proposal orelse return error.MissingFileCheckpoint;
                        try self.sources.addProposal(previous.path, previous.source, proposal);
                        try self.initializeRepairs();
                    }
                    self.retained_index += 1;
                } else self.admission_phase = .continuity;
            },
            .continuity => {
                if (self.admission_index < self.sources.sources.items.len) {
                    const count = self.sources.sources.items.len;
                    try self.verifySourceTurn(self.admission_index);
                    if (self.sources.sources.items.len == count) self.admission_index += 1;
                } else self.admission_phase = .pending;
            },
            .pending => {
                if (try self.pendingTurn(&self.pending_after)) self.admission_phase = .discovery;
            },
            .discovery => {
                if (try self.discoveryTurn()) {
                    if (try self.pipe.store.revision(self.pipe.jail) != self.pipe.revision) return self.storageFailure(error.StaleCheckpoint);
                    self.admission_phase = .ready;
                    self.discover_next = false;
                }
            },
            .ready => return true,
        }
        return self.admission_phase == .ready;
    }
    fn pendingTurn(self: *Session, after: *?[]const u8) !bool {
        const pending = self.pipe.store.readPendingPosition(self.allocator, self.pipe.jail, after.*) catch |err| return self.storageFailure(err);
        const saved = pending orelse return true;
        defer saved.deinit(self.allocator);
        for (self.sources.sources.items, 0..) |source, index| {
            if (!std.mem.eql(u8, source.source_id, saved.identity.source)) continue;
            try self.verifySourceTurn(index);
            after.* = source.source_id;
            return false;
        }
        return error.PendingSourceMissing;
    }
    pub fn verifyRecoverySourcesTurn(self: *Session) !bool {
        try self.sourceIoAdmission();
        if (self.admission_phase != .ready) return self.admissionTurn();
        if (!self.recovery_pending) {
            if (self.recovery_index < self.sources.sources.items.len) {
                const count = self.sources.sources.items.len;
                try self.verifySourceTurn(self.recovery_index);
                if (self.sources.sources.items.len == count) self.recovery_index += 1;
                return false;
            }
            self.recovery_pending = true;
        }
        if (!try self.pendingTurn(&self.recovery_after)) return false;
        if (try self.pipe.store.revision(self.pipe.jail) != self.pipe.revision) return self.storageFailure(error.StaleCheckpoint);
        self.recovery_index = 0;
        self.recovery_pending = false;
        self.recovery_after = null;
        return true;
    }
    fn discoveryTurn(self: *Session) !bool {
        const state = &self.discovery_repair;
        if (state.state.phase == .intervention) return error.SourceInterventionRequired;
        var token: ?repair.Token = null;
        if (state.state.phase != .healthy) {
            token = try state.begin(self.nowMs(), true);
            if (token == null) return error.SourceRepairPending;
            if (state.state.phase == .polling) return true;
        }
        const result = self.sources.discoverTurn() catch |err| {
            if (self.last_failure_domain == .storage) return err;
            return self.sourceFailure(state, err);
        };
        try self.retireReleasedRows();
        try self.initializeRepairs();
        if (result != .complete) return false;
        self.awaiting_discovery = self.sources.sources.items.len == 0;
        if (token) |value| try state.continuityVerified(value, state.binding);
        return true;
    }
    const Acknowledgment = struct {
        session: *Session,
        source: *files.FileSource,
        pending: ?durable.ReceiptIdentity,
        committing: bool = false,

        fn notice(self: *Acknowledgment, record: records.Record) void {
            if (record.oversized_bytes != null) records.warnOversized(record, self.session.pipe.jail, self.session.nowMs(), &self.source.last_oversized_notice_ms);
        }

        fn single(record: records.Record, context: ?*anyopaque) !void {
            const self: *Acknowledgment = @ptrCast(@alignCast(context.?));
            if (record.oversized_bytes != null) {
                // Why: Reserving and finishing the rejection together keeps a long record out of pending-receipt verification.
                var acknowledged: usize = 0;
                return run(&.{record}, &acknowledged, self);
            }
            return pipeline.Pipeline.acknowledge(record, &self.session.pipe);
        }

        fn run(batch: []const records.Record, acknowledged: *usize, context: ?*anyopaque) !void {
            const self: *Acknowledgment = @ptrCast(@alignCast(context.?));
            acknowledged.* = 0;
            defer for (batch[0..acknowledged.*]) |item| self.notice(item);
            defer if (comptime build_options.diag) {
                for (batch[0..acknowledged.*]) |item| if (item.kind == .data) diag_mod.count(.file_records, 1);
            };
            const record = batch[0];
            if (self.pending) |expected| {
                if (record.kind != .data or !expected.sameRecord(.{
                    .jail = self.session.pipe.jail,
                    .source = record.source,
                    .occurrence = record.occurrence,
                    .cursor = record.cursor,
                    .raw_hash = record.raw_hash,
                    .generation = self.session.processor.generation,
                })) return error.PendingRecordMismatch;
            }
            self.committing = true;
            pipeline.Pipeline.acknowledgeBatch(batch, acknowledged, &self.session.pipe) catch |err| {
                self.session.followCandidate(record.source);
                return err;
            };
            self.session.followCandidate(record.source);
            self.committing = false;
            self.pending = null;
        }
    };
    pub fn pollTurn(self: *Session, budget: usize) !usize {
        defer self.logNotices();
        if (budget == 0 or budget > self.sources.max_sources) return error.InvalidPollBudget;
        try self.pipe.admit();
        if (self.admission_phase != .ready) {
            _ = try self.admissionTurn();
            return 0;
        }
        self.last_failure_domain = null;
        if (self.discover_next and self.candidate_source == null) {
            self.discover_next = false;
            _ = try self.discoveryTurn();
            return 0;
        }
        self.discover_next = true;
        const count = self.sources.sources.items.len;
        if (count == 0) return 0;
        var index = self.next_source % count;
        if (self.candidate_source) |candidate| {
            var found = false;
            for (self.sources.sources.items, 0..) |source, i| if (std.mem.eql(u8, source.source_id, candidate)) {
                index = i;
                found = true;
                break;
            };
            if (!found) return error.PendingSourceMissing;
        }
        self.next_source = (index + 1) % count;
        return self.pollSourceTurn(index);
    }
    pub fn sourcePath(self: *const Session, source_id: []const u8) ?[]const u8 {
        for (self.sources.sources.items) |source| if (std.mem.eql(u8, source.source_id, source_id)) return source.path;
        return null;
    }
    pub fn resumeConsumerSource(self: *Session, source_id: []const u8) !usize {
        try self.pipe.admit();
        if (self.admission_phase != .ready) return self.parked();
        self.last_failure_domain = null;
        if (self.candidate_source) |candidate| if (!std.mem.eql(u8, candidate, source_id)) return self.parked();
        for (self.sources.sources.items, 0..) |source, index| if (std.mem.eql(u8, source.source_id, source_id)) {
            const pending = try self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source_id);
            defer if (pending) |saved| saved.deinit(self.allocator);
            if (pending) |saved| {
                if (!std.mem.eql(u8, &saved.identity.generation, &self.processor.generation)) return self.parked();
            } else {
                // Why: A failed batch record leaves no pending row once its savepoint rolls back, but its receipt key stays held.
                const held_source = self.candidate_source orelse return self.parked();
                if (!std.mem.eql(u8, held_source, source_id) or self.pipe.candidate_receipt == null) return self.parked();
            }
            if (try self.repairTurn(index)) return 0;
            return self.pollPendingTurn(index, pending);
        };
        return self.parked();
    }
    fn pollFile(self: *Session, source: *files.FileSource, state: *repair.Repair, acknowledgment: *Acknowledgment, preserve_checkpoint: bool) !bool {
        return 0 != source.pollBatchTurn(Acknowledgment.run, acknowledgment, preserve_checkpoint) catch |err| {
            if (acknowledgment.committing) {
                if (pipeline.Pipeline.sourceLocalIntervention(err)) return self.sourceFailure(state, err);
                self.last_failure_domain = if (repair.classify(err) == .pending) .pending else .storage;
                self.blocked_cause = if (pipeline.Pipeline.commitBlocked(err)) err else null;
                if (err == error.RetryEligibilityPending) {
                    source.health = .waiting;
                    self.sources.health = .waiting;
                }
                return err;
            }
            return self.sourceFailure(state, err);
        };
    }
    fn pollSourceTurn(self: *Session, index: usize) !usize {
        if (try self.repairTurn(index)) return 0;
        const source_id = self.sources.sources.items[index].source_id;
        const pending = self.pipe.store.readPendingSource(self.allocator, self.pipe.jail, source_id) catch |err| return self.storageFailure(err);
        defer if (pending) |saved| saved.deinit(self.allocator);
        return self.pollPendingTurn(index, pending);
    }
    // Does:  Spends the turn on repair when the source is waiting or verifying; false means it is healthy enough to poll.
    fn repairTurn(self: *Session, index: usize) !bool {
        const phase = self.slots[index].repair.state.phase;
        if (phase == .intervention) return error.SourceInterventionRequired;
        if (phase != .waiting and phase != .verifying) return false;
        try self.verifySourceTurn(index);
        return true;
    }
    // Does:  Polls one source against the pending receipt its caller just read from the store.
    fn pollPendingTurn(self: *Session, index: usize, pending: ?durable.Store.PendingSource) !usize {
        const source = &self.sources.sources.items[index];
        const state = &self.slots[index].repair;
        _ = self.bindPending(index, pending) catch |err| return if (self.last_failure_domain == .storage) err else self.sourceFailure(state, err);
        var receipt_in_flight = pending != null or if (self.candidate_source) |candidate| std.mem.eql(u8, candidate, source.source_id) else false;
        var expected = if (pending) |saved| saved.identity else null;
        if (try self.settleLoss(index, receipt_in_flight)) {
            receipt_in_flight = false;
            expected = null;
        }
        var acknowledgment = Acknowledgment{ .session = self, .source = source, .pending = expected };
        var delivered = try self.pollFile(source, state, &acknowledgment, source.policy == .refuse or expected != null or self.candidate_source != null or state.state.phase == .polling);
        if (source.pending_loss != null) {
            if (try self.settleLoss(index, receipt_in_flight)) acknowledgment.pending = null;
            delivered = try self.pollFile(source, state, &acknowledgment, state.state.phase == .polling);
        }
        if (source.named_path == .absent) {
            source.named_path = .absent_reported;
            std.log.warn(
                "native: jail={f} source=file path={f} log path is absent (rotated or removed); reading continues from the held file and resumes when the path reappears",
                .{ shared.types.fmtEscapes(self.pipe.jail), shared.types.fmtEscapes(source.path) },
            );
        }
        if (!delivered and source.health == .healthy and state.state.phase == .healthy) {
            if (self.retireUnlinked(index) catch |err| return self.sourceFailure(state, err)) return 0;
            if (self.releaseQuiet(index) catch |err| return self.sourceFailure(state, err)) return 0;
        }
        if (source.health == .healthy) {
            self.blocked_cause = null;
            if (state.state.phase == .polling) try state.pollSucceeded((try state.begin(self.nowMs(), true)).?);
            if (self.discovery_repair.state.phase == .polling) try self.discovery_repair.pollSucceeded((try self.discovery_repair.begin(self.nowMs(), true)).?);
        }
        self.sources.health = source.health;
        return @intFromBool(delivered);
    }

    fn restoreSource(source: []const u8, path: []const u8, cursor: []const u8, context: ?*anyopaque) !void {
        const self: *Session = @ptrCast(@alignCast(context.?));
        if (path.len == 0) return error.InvalidFileCursor;
        const parsed = try std.json.parseFromSlice(files.Resume, self.allocator, cursor, .{});
        defer parsed.deinit();
        try self.sources.addResume(path, source, parsed.value);
        if (!try self.sources.sources.items[self.sources.sources.items.len - 1].verifyContinuity()) return error.ResumeLost;
    }
    fn restorePending(identity: durable.ReceiptIdentity, _: time.Timestamp, context: ?*anyopaque) !void {
        const self: *Session = @ptrCast(@alignCast(context.?));
        if (!std.mem.eql(u8, identity.jail, self.pipe.jail)) return;
        if (!std.mem.eql(u8, &identity.generation, &self.processor.generation)) return error.SourceGenerationMismatch;
        for (self.sources.sources.items, 0..) |*source, index| {
            if (!std.mem.eql(u8, source.source_id, identity.source)) continue;
            try source.verifyPending(identity);
            self.next_source = index;
            return;
        }
        return error.PendingSourceMissing;
    }
    fn logNotices(self: *Session) void {
        if (self.processor.encodingNotice(self.nowMs())) |count| std.log.scoped(.source_text).warn(
            "jail {s}: encoding damage in {d} committed records; invalid text replaced for matching, records exceeding decoded bounds excluded",
            .{ self.pipe.jail, count },
        );
        if (self.processor.timeNotice(self.nowMs())) |notice| std.log.scoped(.source_time).warn(
            "jail {s}: rejected source records: missing timestamp={d}, malformed text/timestamp={d}, future timestamp={d}; records excluded from detection evidence",
            .{ self.pipe.jail, notice.missing_since_notice, notice.malformed_since_notice, notice.future_since_notice },
        );
        self.limitNotice();
    }
    fn limitNotice(self: *Session) void {
        var unread: usize = 0;
        for (self.sources.specs.items) |spec| unread +|= spec.unread;
        if (unread == self.limit_notified) return;
        if (unread == 0) {
            self.limit_notified = 0;
            return;
        }
        const now = self.nowMs();
        if (self.limit_notice_ms) |last| if (now < last or now - last < std.time.ms_per_min) return;
        self.limit_notice_ms = now;
        self.limit_notified = unread;
        for (self.sources.specs.items) |spec| {
            if (spec.unread != 0) std.log.warn(
                "jail {s}: logpath {f} matches {d} files beyond the jail's {d} sources; each waits for a source unchanged at its end for 5 minutes",
                .{ self.pipe.jail, shared.types.fmtEscapes(spec.pattern), spec.unread, self.sources.max_sources },
            );
        }
    }
    pub fn poll(self: *Session, budget: usize) !usize {
        defer self.logNotices();
        if (budget == 0 or budget > self.sources.max_sources) return error.InvalidPollBudget;
        self.pipe.admit() catch |err| {
            if (err == error.ReceiptClockReversed) self.sources.health = .clock_failed;
            return err;
        };
        try self.sources.discover();
        const count = self.sources.sources.items.len;
        if (count == 0) return 0;
        var delivered: usize = 0;
        for (0..@min(budget, count)) |_| {
            const index = self.next_source % count;
            self.next_source = (index + 1) % count;
            const source = &self.sources.sources.items[index];
            var acknowledgment = Acknowledgment{ .session = self, .source = source, .pending = null };
            if (source.poll(Acknowledgment.single, &acknowledgment) catch |err| {
                self.next_source = index;
                self.sources.health = if (err == error.ReceiptClockReversed) .clock_failed else source.health;
                return err;
            }) delivered += 1;
        }
        return delivered;
    }
};
