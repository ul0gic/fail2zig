// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds the status, metrics and health pages and the protection state and cause the status line shares.
// Holds: Status and metrics values are captured while the coordinator mutex is held and serialized only after it is released.

const std = @import("std");
const shared = @import("shared");
const files = @import("../source/durable_file_source.zig");
const pipeline = @import("../source/record_pipeline.zig");
const build_options = @import("build_options");
const version = build_options.version;
const diag_mod = @import("../diag/diag.zig");
const query_v1 = @import("../net/query_v1.zig");
const readiness = @import("../platform/readiness.zig");
const metrics_mod = @import("../diag/metrics.zig");
const http = @import("../net/http.zig");
const health = @import("../platform/storage_health.zig");
const daemon = @import("daemon.zig");
const ban_limits = @import("../ban/limits.zig");
const effect = @import("../effect/effect.zig");
const standing_check = @import("../runtime/standing_check.zig");
const Jail = daemon.Jail;
const Knowledge = daemon.Knowledge;
const query_mod = @import("query.zig");
const query_lists = @import("query_lists.zig");
const CaptureMemory = query_mod.CaptureMemory;
const legacy_allowance = query_mod.legacy_allowance;
const LossJson = query_mod.LossJson;
const SourceJson = query_mod.SourceJson;
const status_capture_bytes = query_mod.status_capture_bytes;

// Does:  Why standing is unavailable, as status names it: ipset_missing on the iptables backend without ipset, else null.
pub fn standingUnavailableCause(standing: bool, backend: ?effect.Backend) ?[]const u8 {
    // Why: Standing is unavailable with a cause only on the iptables backend, where it needs the ipset tool.
    return if (!standing and backend == .iptables) "ipset_missing" else null;
}

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const jailPaused = Coordinator.jailPaused;
        const monotonic = Coordinator.monotonic;
        const observationMs = Coordinator.observationMs;
        const observationSound = Coordinator.observationSound;
        const redacted_text = Coordinator.redacted_text;
        pub fn lossJson(event: files.LossEvent) LossJson {
            return .{
                .sequence = event.sequence,
                .wall_us = event.wall_us,
                .reason = @tagName(event.reason),
                .inode = event.inode,
                .committed_offset = event.committed_offset,
                .observed_size = event.observed_size,
            };
        }
        fn captureSources(self: *const Coordinator, memory: *CaptureMemory, redact: bool) ![]SourceJson {
            var count: usize = 0;
            for (self.jails) |jail| count += jail.source_status.len;
            const result = try memory.fixed.allocator().alloc(SourceJson, count);
            var offset: usize = 0;
            for (self.jails) |jail| for (jail.source_status) |entry| {
                result[offset] = .{
                    .jail = try memory.text(entry.jail),
                    .kind = @tagName(entry.kind),
                    .path = if (entry.path) |path| (if (redact) redacted_text else try memory.text(path)) else null,
                    .on_truncation = if (entry.on_truncation) |policy| @tagName(policy) else null,
                    .state = @tagName(entry.state),
                    .cause = if (entry.cause) |cause| try memory.text(cause) else null,
                    .loss_reason = if (entry.loss_reason) |reason| @tagName(reason) else null,
                    .inode = entry.inode,
                    .committed_offset = entry.committed_offset,
                    .observed_size = entry.observed_size,
                    .repair = if (entry.repair) |repair| (if (redact) redacted_text else try memory.text(repair)) else null,
                    .loss_events = entry.loss_events,
                    .last_loss = if (entry.last_loss) |event| lossJson(event) else null,
                    .oversized_rejections = entry.oversized_rejections,
                    .unread_files = entry.unread_files,
                };
                offset += 1;
            };
            return result;
        }
        const HeldSource = struct { row: SourceJson, resolver_cause: []const u8, held_ms: u64 };
        fn captureHolds(self: *const Coordinator, memory: *CaptureMemory, redact: bool, now_ms: u64, out: *[daemon.max_jails]HeldSource) ![]HeldSource {
            var count: usize = 0;
            for (self.jails) |*jail| {
                const hold = if (jail.dns_hold) |*value| value else continue;
                const journal = jail.plan == .journal;
                out[count] = .{
                    .row = .{
                        .jail = try memory.text(jail.name),
                        .kind = if (journal) "journal" else "file",
                        .path = if (hold.path_len) |len| (if (redact) redacted_text else try memory.text(hold.path[0..len])) else null,
                        .on_truncation = if (journal) null else @tagName(jail.on_truncation),
                        .state = "waiting",
                        .cause = "DnsUnresolved",
                        .loss_reason = null,
                        .inode = null,
                        .committed_offset = null,
                        .observed_size = null,
                        .repair = null,
                        .loss_events = 0,
                        .last_loss = null,
                    },
                    .resolver_cause = hold.cause,
                    .held_ms = now_ms -| hold.since_ms,
                };
                count += 1;
            }
            return out[0..count];
        }
        // Holds: Every row is a SourceJson object; a held row only adds resolver_cause and held_ms after the shared keys.
        fn renderSources(out: *std.ArrayListUnmanaged(u8), writer: *std.Io.Writer, sources: []SourceJson, held: []const HeldSource) !void {
            std.sort.pdq(SourceJson, sources, {}, struct {
                fn less(_: void, x: SourceJson, y: SourceJson) bool {
                    return switch (std.mem.order(u8, x.jail, y.jail)) {
                        .lt => true,
                        .gt => false,
                        .eq => std.mem.lessThan(u8, x.path orelse "", y.path orelse ""),
                    };
                }
            }.less);
            try writer.writeByte('[');
            for (sources, 0..) |row, i| {
                if (i != 0) try writer.writeByte(',');
                try std.json.Stringify.value(row, .{}, writer);
            }
            for (held, sources.len..) |entry, i| {
                if (i != 0) try writer.writeByte(',');
                try std.json.Stringify.value(entry.row, .{}, writer);
                if (out.items[out.items.len - 1] != '}') return error.InvalidStatusPayload;
                out.items.len -= 1;
                try writer.writeAll(",\"resolver_cause\":");
                try std.json.Stringify.value(entry.resolver_cause, .{}, writer);
                try writer.print(",\"held_ms\":{d}}}", .{entry.held_ms});
            }
            try writer.writeByte(']');
        }
        fn rangeConfirmed(self: *const Coordinator, jail: *const Jail, now: i64, known: bool) u32 {
            if (!known or !self.jailEnforces(jail)) return 0;
            const range = jail.owner_range;
            var count: u32 = 0;
            for (self.owner_active[range.start..][0..range.len], self.owner_confirmed[range.start..][0..range.len]) |owner, confirmed| {
                if (confirmed and owner.lease.live(now)) count += 1;
            }
            return count;
        }
        pub const Protection = enum { active, @"log-only", unknown, degraded };
        pub const ProtectionView = struct { protection: Protection, cause: []const u8 };

        // Holds: fail2zig status and the systemd status line take protection and cause only from here, so they never disagree.
        pub fn protectionView(self: *const Coordinator, observation: health.WorkerStatus, known: ?Knowledge) ProtectionView {
            const gate = self.published_health;
            var healthy = gate.phase == .healthy and observationSound(observation);
            var paused_sources: u32 = 0;
            var unpaused_unhealthy: u32 = 0;
            var blocked_source: ?[]const u8 = null;
            var source_cause: ?[]const u8 = null;
            for (self.jails) |*jail| {
                healthy = healthy and jail.healthy;
                if (!jail.healthy and !jailPaused(jail)) {
                    unpaused_unhealthy += 1;
                    if (source_cause == null) if (jail.source_error) |cause| {
                        source_cause = @errorName(cause);
                    };
                }
                if (!jail.healthy and blocked_source == null) if (jail.source_error) |cause| if (pipeline.Pipeline.commitBlocked(cause)) {
                    blocked_source = @errorName(cause);
                };
                for (jail.source_status) |entry| paused_sources += @intFromBool(entry.state == .paused);
            }
            if (self.published_effects) |effects| healthy = healthy and !(effects.uncertain and !self.published_view.transient_uncertain);
            if (self.backend_failure != null) healthy = false;
            const withdrawn = if (self.published_effects) |effects| effects.withdrawn else false;
            const protection: Protection = if (!healthy or withdrawn) .degraded else if (self.published_effects == null) .@"log-only" else if (known.? == .none) .unknown else if (known.? == .stale or self.overBlocking()) .degraded else .active;
            const knowledge_cause: ?[]const u8 = if (known) |k| switch (k) {
                .stale => "ReadbackStale",
                .none => if (self.published_effects.?.cause == null) "ReadbackPending" else null,
                .fresh => null,
            } else null;
            const standing_cause: ?[]const u8 = if (self.published_standing) |standing| if (standing.not_confirmed) "StandingNotConfirmed" else null else null;
            const none_cause: []const u8 = standing_cause orelse if (paused_sources != 0 and unpaused_unhealthy == 0) "SourcePaused" else blocked_source orelse source_cause orelse "none";
            const cause: []const u8 = if (gate.phase == .intervention and gate.last_failure != null) @errorName(gate.last_failure.?.cause) else if (observation.clock_uncertain) "ClockUncertain" else if (observation.stalled) "WorkerStalled" else if (withdrawn) "FirewallWithdrawn" else if (known != null and known.? == .none and knowledge_cause != null) knowledge_cause.? else if (self.overBlocking()) "EffectRemovalOverdue" else if (knowledge_cause) |value| value else if (gate.last_failure) |failure| @errorName(failure.cause) else if (self.published_effects) |effects| if (effects.cause) |value| @errorName(value) else none_cause else if (self.backend_failure) |failure| @errorName(failure) else none_cause;
            return .{ .protection = protection, .cause = cause };
        }
        pub fn statusPayload(self: *Coordinator, out: *std.ArrayListUnmanaged(u8), a: std.mem.Allocator, redact: bool) !void {
            return self.statusPayloadLimit(out, a, redact, legacy_allowance);
        }
        pub fn statusPayloadLimit(self: *Coordinator, out: *std.ArrayListUnmanaged(u8), a: std.mem.Allocator, redact: bool, limit: usize) !void {
            var memory = try CaptureMemory.init(a, status_capture_bytes);
            defer memory.deinit(a);
            var generation_hex: [64]u8 = undefined;
            var held_buffer: [daemon.max_jails]HeldSource = undefined;
            const captured = blk: {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                const gate = self.published_health;
                const sampled_wall = self.observationWall();
                const sampled_ms = observationMs();
                const effect_ms = monotonic(self);
                const observation = self.worker_observation.read(sampled_ms, sampled_wall);
                var decisions: u64 = 0;
                var unhealthy_sources: u32 = 0;
                var paused_sources: u32 = 0;
                var missing_sources: u32 = 0;
                var missing_known = true;
                var waiting_sources: u32 = 0;
                const now = sampled_wall orelse self.start_us;
                for (self.jails) |jail| {
                    if (jail.plan == .file and (!jail.source_signature.built or !jail.source_signature.presence_known)) missing_known = false;
                    waiting_sources += @intFromBool(Coordinator.capacityWaiting(&jail));
                    if (!jail.healthy) unhealthy_sources += 1;
                    for (jail.source_status) |entry| {
                        paused_sources += @intFromBool(entry.state == .paused);
                        missing_sources += @intFromBool(entry.state == .missing);
                    }
                    decisions +|= jail.summary.decisions;
                }
                const known = self.knowledge(effect_ms);
                const view = protectionView(self, observation, known);
                const protection: []const u8 = @tagName(view.protection);
                const active_bans: ?u32 = if (known) |k| (if (k == .none) null else self.published_view.installed_live) else 0;
                generation_hex = std.fmt.bytesToHex(self.published_generation, .lower);
                const effect_diagnostic = if (self.published_effects) |effects| effects.diagnostic else null;
                break :blk .{
                    .payload = .{
                        .version = version,
                        .runtime = "native",
                        .generation = &generation_hex,
                        .mutation_revision = self.published_revision,
                        .state = protection,
                        .protection = protection,
                        .protection_cause = if (self.backend_failure) |failure| @as(?[]const u8, @errorName(failure)) else null,
                        .active_bans = active_bans,
                        .total_bans = self.published_confirmations,
                        .knowledge = if (known) |k| @as(?[]const u8, @tagName(k)) else null,
                        .confirmed_at_us = if (known != null and known.? != .none) self.published_view.readback_wall_us else null,
                        .knowledge_age_ms = if (known != null and known.? != .none) self.knowledgeAgeMs(effect_ms) else null,
                        .pending_bans = if (known != null) @as(?u64, self.published_view.pending) else null,
                        .oldest_pending_ms = if (known != null) ageMs(now, self.published_view.oldest_pending_us) else null,
                        .overdue_removals = if (known != null) @as(?u64, self.published_view.overdue_blocking) else null,
                        .oldest_overdue_ms = if (known != null) ageMs(now, self.published_view.oldest_overdue_blocking_us) else null,
                        .overdue_bookkeeping = if (known != null) @as(?u64, self.published_view.overdue -| self.published_view.overdue_blocking) else null,
                        .dump_interrupted = if (known != null) @as(?u64, self.published_view.dump_interrupted) else null,
                        .storage = @tagName(gate.phase),
                        .cause = view.cause,
                        .sqlite_code = if (gate.last_failure) |failure| failure.diagnostics.sqlite_code else null,
                        .next_retry_ms = gate.next_retry_ms,
                        .committed_records = gate.committed_records,
                        .decisions_total = decisions,
                        .jails_active = self.jails.len,
                        .unhealthy_sources = unhealthy_sources,
                        .missing_sources = if (missing_known) @as(?u32, missing_sources) else null,
                        .backend = self.published_backend,
                        .effect_backend = if (effect_diagnostic) |detail| @as(?[]const u8, @tagName(detail.backend)) else null,
                        .effect_stage = if (effect_diagnostic) |detail| @as(?[]const u8, @tagName(detail.stage)) else null,
                        .effect_cause = if (effect_diagnostic) |detail| @as(?[]const u8, @errorName(detail.cause)) else null,
                        .effect_mutation = if (effect_diagnostic) |detail| @as(?[]const u8, @tagName(detail.mutation)) else null,
                        .effects_uncertain = observation.expiry_uncertain or (if (self.published_effects) |effects| effects.uncertain else false),
                        .overdue_effects = if (self.published_effects) |effects| effects.overdue else 0,
                        .worker_busy = observation.busy,
                        .worker_stalled = observation.stalled,
                        .worker_busy_age_ms = observation.busy_age_ms,
                        .worker_heartbeat_age_ms = observation.heartbeat_age_ms,
                        .clock_uncertain = observation.clock_uncertain,
                        .expiry_overdue = observation.expiry_overdue,
                        .expiry_uncertain = observation.expiry_uncertain,
                        .next_committed_expiry_us = observation.next_committed_expiry_us,
                        .memory_admission_bytes = self.resources.snapshot().used_bytes,
                        .uptime_seconds = if (observation.clock_uncertain) @as(?u64, null) else @as(u64, @intCast(@max(0, @divTrunc(now -| self.start_us, 1_000_000)))),
                    },
                    .paused = paused_sources,
                    .waiting_sources = waiting_sources,
                    .intake_waiting = self.published_intake_waiting,
                    .host_addresses_cause = if (self.self_address_retry) |retry| @as(?[]const u8, @errorName(retry.cause)) else null,
                    .footprint = self.published_footprint,
                    .pool = self.published_pool,
                    .sources = try captureSources(self, &memory, redact),
                    .held = try captureHolds(self, &memory, redact, effect_ms, &held_buffer),
                };
            };
            var sink = query_v1.ByteSink{ .out = out, .allocator = a, .limit = limit };
            const writer = sink.writer();
            const payload_start = out.items.len;
            std.json.Stringify.value(captured.payload, .{ .emit_null_optional_fields = false }, writer) catch |raw| return sink.failure orelse raw;
            if (out.items.len == payload_start or out.items[out.items.len - 1] != '}') return error.InvalidStatusPayload;
            out.items.len -= 1;
            writer.print(",\"paused_sources\":{d}", .{captured.paused}) catch |raw| return sink.failure orelse raw;
            if (captured.footprint) |footprint| {
                writer.print(
                    ",\"state_file_bytes\":{d},\"state_file_pages\":{d},\"state_file_max_pages\":{d},\"state_file_used_pages\":{d},\"state_file_capacity_pages\":{d},\"state_file_owed_pages\":",
                    .{ footprint.bytes, footprint.pages, footprint.max_pages, footprint.used_pages, footprint.capacity_pages },
                ) catch |raw| return sink.failure orelse raw;
                std.json.Stringify.value(footprint.owed_pages, .{}, writer) catch |raw| return sink.failure orelse raw;
            }
            writer.print(",\"intake\":\"{s}\",\"intake_cause\":", .{if (captured.intake_waiting) "waiting" else "open"}) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(if (captured.intake_waiting) @as(?[]const u8, "StorageCapacity") else null, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.print(",\"waiting_sources\":{d}", .{captured.waiting_sources}) catch |raw| return sink.failure orelse raw;
            writer.print(",\"host_addresses\":\"{s}\",\"host_addresses_cause\":", .{if (captured.host_addresses_cause == null) "read" else "unreadable"}) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(captured.host_addresses_cause, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.print(",\"pool_sample_available\":{},\"pool_sample_pending\":{},\"pool_sample_as_of_us\":", .{ captured.pool.sample != null, captured.pool.pending }) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(if (captured.pool.sample) |sample| @as(?i64, sample.as_of_us) else null, .{}, writer) catch |raw| return sink.failure orelse raw;
            if (captured.pool.sample) |sample| {
                const pool = sample.occupancy;
                writer.print(",\"pool_tracked\":{d},\"pool_banned\":{d},\"pool_tracking_limit\":{d},\"pool_ban_limit\":{d}", .{ pool.tracked, pool.banned, pool.tracking_limit, pool.ban_limit }) catch |raw| return sink.failure orelse raw;
            }
            const retention_s, const now_us, const ceiling, const standing, const standing_view, const list_load = retention: {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                const cfg = self.live_cfg.global;
                const shown: ?@import("../runtime/list_table.zig").Row = if (query_lists.statusRow(&self.list_table)) |row| row.* else null;
                break :retention .{ cfg.history_retention, self.observationWall() orelse self.start_us, cfg.standing_ceiling, self.startup_standing, self.published_standing, shown };
            };
            const records_since_us: ?i64, const shed_through_us: ?i64, const waiting: ?i64 = if (self.history_reader) |*reader|
                .{ try reader.recordsSince(), try reader.shedThroughUs(), try reader.promotionsWaiting() }
            else
                .{ null, null, null };
            const held_s = if (shed_through_us) |through| @min(retention_s, @as(u64, @intCast(@divFloor(@max(0, now_us -| through), std.time.us_per_s)))) else retention_s;
            writer.writeAll(",\"active\":{\"held\":") catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(if (captured.pool.sample) |sample| @as(?u32, sample.occupancy.banned) else null, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.print(",\"cap\":{d}}},\"standing\":{{\"available\":{},\"unavailable_cause\":", .{ ban_limits.active_cap, standing }) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(standingUnavailableCause(standing, self.startup_backend), .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.writeAll(",\"entries\":") catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(captured.pool.standing_entries, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.print(",\"ceiling\":{d},\"ceiling_setting\":\"standing_ceiling\",\"promotions_waiting\":", .{ceiling}) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(waiting, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.writeAll(",\"pending\":") catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(if (standing_view) |view| @as(?u64, view.pending) else null, .{}, writer) catch |raw| return sink.failure orelse raw;
            renderStandingSets(writer, standing_view) catch |raw| return sink.failure orelse raw;
            query_lists.writeStatusLoad(writer, list_load, redact) catch |raw| return sink.failure orelse raw;
            writer.writeByte('}') catch |raw| return sink.failure orelse raw;
            writer.print(",\"records\":{{\"retention_asked_s\":{d},\"retention_held_s\":{d},\"records_since_us\":", .{ retention_s, held_s }) catch |raw| return sink.failure orelse raw;
            std.json.Stringify.value(records_since_us, .{}, writer) catch |raw| return sink.failure orelse raw;
            writer.writeByte('}') catch |raw| return sink.failure orelse raw;
            writer.writeAll(",\"sources\":") catch |raw| return sink.failure orelse raw;
            renderSources(out, writer, captured.sources, captured.held) catch |raw| return sink.failure orelse raw;
            writer.print(",\"schema_version\":{d}}}", .{query_v1.schema_version}) catch |raw| return sink.failure orelse raw;
        }
        // Does:  Writes the sets key of the standing object: one item a set, empty when no firewall manager has published them.
        fn renderStandingSets(writer: *std.Io.Writer, view: ?standing_check.View) std.Io.Writer.Error!void {
            try writer.writeAll(",\"sets\":[");
            if (view) |published| for (published.sets, 0..) |set, index| {
                if (index != 0) try writer.writeByte(',');
                try writer.print("{{\"name\":\"{s}\",\"family\":\"{s}\",\"entries\":{d},\"confirmed\":{},\"confirmed_us\":", .{ set.name, set.family, set.entries, set.confirmed });
                try std.json.Stringify.value(set.confirmed_us, .{}, writer);
                try writer.writeAll(",\"loaded_us\":");
                try std.json.Stringify.value(set.loaded_us, .{}, writer);
                if (set.reload_percent) |percent| try writer.print(",\"reload\":{{\"percent\":{d}}}}}", .{percent}) else try writer.writeAll(",\"reload\":null}");
            };
            try writer.writeByte(']');
        }
        pub fn knowledgeAgeMs(self: *const Coordinator, now_ms: ?u64) ?u64 {
            const readback = self.published_view.readback_ns orelse return null;
            const now = now_ms orelse return null;
            return ((now *| std.time.ns_per_ms) -| readback) / std.time.ns_per_ms;
        }
        pub fn ageMs(now_us: i64, then_us: ?i64) ?u64 {
            const then = then_us orelse return null;
            return @intCast(@max(0, @divTrunc(now_us -| then, 1000)));
        }
        pub fn metrics(ctx: ?*anyopaque, out: *std.ArrayListUnmanaged(u8), a: std.mem.Allocator) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            self.mutex.lockUncancelable(shared.runtime.io());
            const captured = blk: {
                defer self.mutex.unlock(shared.runtime.io());
                const observation = self.observedWorker();
                var snapshot = self.metrics_state.snapshot();
                snapshot.native = .{
                    .storage_healthy = self.published_health.phase == .healthy and observationSound(observation),
                    .committed_records = self.published_health.committed_records,
                    .worker_stalled = observation.stalled,
                    .worker_busy = observation.busy,
                    .worker_heartbeat_age_ms = observation.heartbeat_age_ms,
                    .worker_busy_age_ms = observation.busy_age_ms,
                    .clock_uncertain = observation.clock_uncertain,
                    .expiry_overdue = observation.expiry_overdue,
                    .expiry_uncertain = observation.expiry_uncertain,
                };
                snapshot.pool_sample_available = self.published_pool.sample != null;
                snapshot.pool_sample_pending = self.published_pool.pending;
                snapshot.pool_sample_as_of_us = if (self.published_pool.sample) |sample| sample.as_of_us else null;
                if (self.published_pool.sample) |sample| {
                    const pool = sample.occupancy;
                    snapshot.pool_tracked = pool.tracked;
                    snapshot.pool_banned = pool.banned;
                    snapshot.pool_tracking_limit = pool.tracking_limit;
                    snapshot.pool_ban_limit = pool.ban_limit;
                }
                const now = self.observationWall() orelse self.start_us;
                const effect_ms = monotonic(self);
                var live: usize = 0;
                for (snapshot.perJail()) |series| {
                    const jail = self.findJail(series.name()) orelse continue;
                    var kept = series;
                    kept.active_bans = rangeConfirmed(self, jail, now, self.confirmationKnown(effect_ms));
                    kept.source_state = sourceState(jail);
                    snapshot.jails[live] = kept;
                    live += 1;
                }
                snapshot.jails_len = live;
                break :blk .{ .snapshot = snapshot, .clock = if (comptime build_options.diag) self.clock.snapshot() else {} };
            };
            var sink = query_v1.ByteSink{ .out = out, .allocator = a, .limit = http.max_response_bytes };
            const writer = sink.writer();
            metrics_mod.renderPrometheus(&captured.snapshot, writer) catch |raw| return sink.failure orelse raw;
            if (comptime build_options.diag) diag_mod.writeMetrics(writer) catch |raw| return sink.failure orelse raw;
            if (comptime build_options.diag) {
                const sample = captured.clock;
                writer.print("f2z_diag_clock_rate {d}\nf2z_diag_clock_wall_us {d}\nf2z_diag_clock_regressions {d}\n", .{ sample.rate, sample.wall_us, sample.regressions }) catch |raw| return sink.failure orelse raw;
            }
        }
        pub fn sourceState(jail: *const Jail) u8 {
            if (jail.source_error) |cause| if (pipeline.Pipeline.commitBlocked(cause)) return 3;
            if (jail.source_missing) return 2;
            if (jailPaused(jail) or !jail.healthy) return 1;
            return 0;
        }
        pub fn healthView(ctx: ?*anyopaque, out: *std.ArrayListUnmanaged(u8), a: std.mem.Allocator) !void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const report = self.readinessReport();
            var sink = query_v1.ByteSink{ .out = out, .allocator = a, .limit = http.max_response_bytes };
            readiness.writeJson(report, sink.writer()) catch |raw| return sink.failure orelse raw;
        }
        pub const StatusQuery = struct { coordinator: *Coordinator, redact: bool };
        pub fn statusCallback(ctx: ?*anyopaque, a: std.mem.Allocator, out: *std.array_list.Managed(u8)) anyerror!void {
            const query: *StatusQuery = @ptrCast(@alignCast(ctx.?));
            var unmanaged: std.ArrayListUnmanaged(u8) = .empty;
            defer unmanaged.deinit(a);
            try query.coordinator.statusPayload(&unmanaged, a, query.redact);
            if (unmanaged.items.len > query_v1.max_response_bytes) return error.ResponseTooLarge;
            try out.ensureTotalCapacityPrecise(query_v1.max_response_bytes);
            out.appendSliceAssumeCapacity(unmanaged.items);
        }
        pub fn healthCallback(ctx: ?*anyopaque, a: std.mem.Allocator, out: *std.array_list.Managed(u8)) anyerror!void {
            var unmanaged: std.ArrayListUnmanaged(u8) = .empty;
            defer unmanaged.deinit(a);
            try healthView(ctx, &unmanaged, a);
            if (unmanaged.items.len > query_v1.max_response_bytes) return error.ResponseTooLarge;
            try out.ensureTotalCapacityPrecise(query_v1.max_response_bytes);
            out.appendSliceAssumeCapacity(unmanaged.items);
        }
    };
}
