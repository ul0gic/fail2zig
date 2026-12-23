// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Publishes the pool, jail, owner, source-status and health snapshots that IPC, HTTP and the systemd status line show.
// Holds: READY follows the STATUS line, only after the readiness report shows every component verified, and stops once a send succeeds.

const std = @import("std");
const shared = @import("shared");
const config = @import("../config/config.zig");
const detection = @import("../detect/detection_record.zig");
const effect = @import("../effect/effect.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const effect_view = @import("../runtime/effect_view.zig");
const durable = @import("../store/store.zig");
const ban_records = durable.ban_records;
const ban_limits = @import("../ban/limits.zig");
// Why: A rebuild reads a full active pool in four pages, so a commit landing between two pages restarts it rarely.
const owner_page_rows = ban_limits.active_cap / 4;
const pipeline = @import("../source/record_pipeline.zig");
const files = @import("../source/durable_file_source.zig");
const journal_sessions = @import("../source/journal_session.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const sd_notify = @import("../platform/sd_notify.zig");
const daemon = @import("daemon.zig");
const max_sources_per_jail = daemon.max_sources_per_jail;
const Source = daemon.Source;
const Jail = daemon.Jail;
const SourceStatus = daemon.SourceStatus;
const SourceSignature = daemon.SourceSignature;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const observationMs = Coordinator.observationMs;
        const capacityWaiting = Coordinator.capacityWaiting;
        const OptionalNumber = Coordinator.OptionalNumber;
        const shell_safe = Coordinator.shell_safe;
        const quiet_interval_ms = Coordinator.quiet_interval_ms;
        const monotonic = Coordinator.monotonic;
        const StatusMethods = @import("query_status.zig").Methods(Coordinator);

        // Does:  Reads how far back the ban records reach; null when that cannot be read, which status shows as unknown.
        // Holds: A failure here never fails the worker's turn; the reads and writes protection needs raise a storage fault themselves.
        fn readHistory(self: *Coordinator) ?daemon.RecordHistory {
            const prior_code = self.store.last_error_code;
            return recordHistory(&self.store) catch |failure| {
                // Why: The next storage failure reports this code, so one left by a tolerated read would name the wrong cause.
                self.store.last_error_code = prior_code;
                if (self.published_pool.pending or self.published_pool.history != null)
                    std.log.warn("native: ban record history cannot be read: {s}; status reports it as unknown", .{@errorName(failure)});
                return null;
            };
        }

        fn recordHistory(store: *durable.Store) !daemon.RecordHistory {
            return .{ .since_us = try store.recordsSince(), .shed_through_us = try store.shedThroughUs() };
        }

        pub fn publishPool(self: *Coordinator, now_ms: u64) !void {
            if (!self.published_pool.pending) if (self.last_pool_ms) |last| if (now_ms -| last < quiet_interval_ms) return;
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.publish_state) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            self.last_pool_ms = now_ms;
            const counts = self.store.ban_counts;
            const sample: durable.Store.RetryPoolSample = .{
                .occupancy = .{
                    .tracked = std.math.cast(u32, counts.tracked) orelse return error.DatabaseFailure,
                    .banned = std.math.cast(u32, counts.active) orelse return error.DatabaseFailure,
                    .tracking_limit = ban_limits.active_cap,
                    .ban_limit = ban_limits.active_cap,
                },
                .as_of_us = self.clock.wallUs(),
            };
            self.metrics_state.setPoolOccupancy(sample.occupancy.tracked, sample.occupancy.banned);
            for (self.jails) |jail| {
                self.metrics_state.jailSetPoolEvictions(jail.name, jail.totals.evictions);
                self.metrics_state.jailSetFailuresCounted(jail.name, jail.totals.failures);
                self.metrics_state.jailSetIgnoredDetections(jail.name, jail.totals.ignored);
                self.metrics_state.jailSetBansTotal(jail.name, jail.totals.decisions +| jail.manual_bans +| jail.config_bans);
            }
            const footprint = try self.store.stateFileFootprint();
            self.metrics_state.setStateFile(footprint.bytes, footprint.pages, footprint.used_pages);
            var waiting_sources: u32 = 0;
            for (self.jails) |*jail| waiting_sources += @intFromBool(capacityWaiting(jail));
            self.metrics_state.setCapacity(footprint.capacity_pages, footprint.owed_pages, self.store.intake_closed, waiting_sources);
            if (comptime build_options.diag) {
                diag_mod.gauge(.state_allocated_pages, footprint.pages);
                diag_mod.gauge(.state_max_pages, footprint.max_pages);
                if (footprint.owed_pages) |owed| {
                    diag_mod.limit(.state_pages, footprint.used_pages +| owed, footprint.capacity_pages);
                } else diag_mod.limitUnavailable(.state_pages);
            }
            const history = readHistory(self);
            self.mutex.lockUncancelable(shared.runtime.io());
            self.published_pool = .{ .sample = sample, .pending = false, .standing_entries = counts.standing, .history = history };
            if (comptime build_options.diag) diag_mod.gauge(.retry_projection_pending_state, 0);
            self.metrics_state.setPoolSample(true, false, sample.as_of_us);
            self.published_footprint = footprint;
            self.published_intake_waiting = self.store.intake_closed;
            self.mutex.unlock(shared.runtime.io());
        }

        pub fn publishJail(self: *Coordinator, jail: *Jail) !void {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.publish) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const revision = try self.store.revision(jail.name);
            const healthy = jail.session.?.healthy();
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            jail.healthy = healthy;
            publishProgressLocked(jail, revision);
        }

        fn publishProgressLocked(jail: *Jail, revision: u64) void {
            jail.revision = revision;
            jail.summary = .{ .decisions = jail.totals.decisions, .failures = jail.totals.failures };
        }

        // Does:  Shows an active claim as its jail's owner of its kernel entry, an import with no jail; null for a list's claim.
        fn ownerOf(manager: *const effect_runtime.Manager, claim: ban_records.ActiveClaim) !?daemon.OperatorOwner {
            const origin: shared.types.Origin = switch (claim.origin) {
                .detection => .detection,
                .operator => .manual,
                .config => .config,
                .import => .import,
                .list => return null,
            };
            // Why: An import run is no jail, so its claims carry an empty name, sort before every jail's range and belong to none.
            const jail = claim.jail orelse if (origin == .import) detection.Name{ .len = 0 } else return null;
            const scope = try effect_runtime.kernelScope(claim.scope);
            var id: [8]u8 = undefined;
            std.mem.writeInt(i64, &id, claim.id, .big);
            return .{
                .key = try scope.key(manager.installation),
                .jail = jail,
                .scope = scope,
                .lease = if (claim.deadline_us) |at| .{ .finite = at } else .permanent,
                .decision_id = effect.hashParts("fail2zig-placement-v1", &.{&id}),
                .ordinal = @max(1, claim.strike),
                .origin = origin,
                .placement_id = claim.id,
                .strike = claim.strike,
                .held = if (claim.flags.held_ceiling) .ceiling else if (claim.flags.held_unavailable) .unavailable else null,
            };
        }

        fn ownerLess(_: void, a: daemon.OperatorOwner, b: daemon.OperatorOwner) bool {
            return switch (std.mem.order(u8, a.jail.slice(), b.jail.slice())) {
                .lt => true,
                .gt => false,
                .eq => daemon.OperatorOwner.comparePosition(a.position(), b) == .lt,
            };
        }

        // Holds: All changed scopes are read at one epoch; a missing attribution or a full page falls back to the paged rebuild.
        fn changedOwners(self: *Coordinator, manager: *effect_runtime.Manager, epoch: u64, now: i64) !?usize {
            var scopes: [effect_runtime.sync_rows]ban_records.Scope = undefined;
            const changed = effect_view.changedScopes(&self.store, self.owner_read_epoch, epoch, &scopes) orelse return null;
            var count: usize = 0;
            for (self.owner_active[0..self.owner_count]) |owner| {
                if (!owner.lease.live(now) or std.sort.binarySearch(ban_records.Scope, changed, owner.scope.canonical, effect_runtime.scopeOrder) != null) continue;
                self.owner_scratch[count] = owner;
                count += 1;
            }
            const kept = count;
            var claims: [owner_page_rows]ban_records.ActiveClaim = undefined;
            var read: usize = 0;
            try self.store.beginRead();
            {
                errdefer self.store.rollback();
                for (changed) |scope| {
                    const size = try self.store.activeClaimsForScope(scope, claims[read..]) orelse {
                        self.store.rollback();
                        return null;
                    };
                    read += size;
                }
                try self.store.commitTransaction();
            }
            for (claims[0..read]) |claim| {
                const owner = try ownerOf(manager, claim) orelse continue;
                if (!owner.lease.live(now)) continue;
                if (count == self.owner_scratch.len) return error.EffectCapacity;
                self.owner_scratch[count] = owner;
                count += 1;
            }
            if (count != kept) std.sort.pdq(daemon.OperatorOwner, self.owner_scratch[0..count], {}, ownerLess);
            return count;
        }

        // Holds: Owners are published only if the manager's cached epoch still equals the store's after the read; otherwise StaleEffect.
        pub fn publishOwners(self: *Coordinator) !void {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.owners) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const manager = self.effects orelse return;
            if (manager.withdrawn) {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                self.owner_rebuild = null;
                self.owner_publication_pending = false;
                @memset(self.owner_confirmed[0..self.owner_count], false);
                // Why: A readback of an empty withdrawn firewall rules out every match without a retained inventory.
                self.owner_confirmation_revision = if (manager.last_readback_ns != null and manager.installed_live == 0) manager.view_revision else null;
                return;
            }
            const expected_epoch = manager.cached_epoch orelse return error.StaleEffect;
            const fatal = manager.status.uncertain and !(manager.status.cause != null and effect_runtime.transientCause(manager.status.cause.?));
            if (fatal or expected_epoch != self.store.effect_publication_epoch) return error.StaleEffect;
            // Why: Losing the inventory clears matches without changing the store epoch or the last successful readback revision.
            const revision = if (manager.inventory != null) manager.view_revision else null;
            const reread = self.owner_read_epoch != expected_epoch;
            if (self.owner_rebuild == null and !reread and self.owner_confirmation_revision == revision) return;
            const now = self.clock.wallUs();
            var count: usize = 0;
            if (self.owner_rebuild) |state| {
                if (state.epoch != expected_epoch) self.owner_rebuild = null;
            }
            if (self.owner_rebuild == null and reread) {
                if (try changedOwners(self, manager, expected_epoch, now)) |updated| {
                    count = updated;
                } else {
                    self.owner_rebuild = .{ .epoch = expected_epoch };
                    self.mutex.lockUncancelable(shared.runtime.io());
                    self.owner_publication_pending = true;
                    self.mutex.unlock(shared.runtime.io());
                }
            } else if (self.owner_rebuild == null) for (self.owner_active[0..self.owner_count]) |owner| if (owner.lease.live(now)) {
                self.owner_scratch[count] = owner;
                count += 1;
            };
            if (self.owner_rebuild) |*state| {
                var claims: [owner_page_rows]ban_records.ActiveClaim = undefined;
                const page = try self.store.activeClaimPage(state.after, &claims);
                for (claims[0..page.count]) |claim| {
                    const owner = try ownerOf(manager, claim) orelse continue;
                    if (state.count == self.owner_scratch.len) return error.EffectCapacity;
                    self.owner_scratch[state.count] = owner;
                    state.count += 1;
                }
                if (page.next) |next| {
                    state.after = next;
                    self.effect_backlog = true;
                    return;
                }
                // Why: The list cursor and firewall origin lookup share the order by jail, scope and placement id.
                std.sort.pdq(daemon.OperatorOwner, self.owner_scratch[0..state.count], {}, ownerLess);
                for (self.owner_scratch[0..state.count]) |owner| if (owner.lease.live(now)) {
                    self.owner_scratch[count] = owner;
                    count += 1;
                };
                self.owner_rebuild = null;
            }
            var held: usize = 0;
            for (self.owner_scratch[0..count], 0..) |owner, i| {
                held += @intFromBool(owner.held != null);
                self.owner_scratch_confirmed[i] = revision != null and manager.confirmedScope(owner.scope.canonical, now);
            }
            if (expected_epoch != self.store.effect_publication_epoch or manager.cached_epoch == null or manager.cached_epoch.? != expected_epoch) return error.StaleEffect;
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            for (self.jails) |*jail| jail.owner_range = daemon.OperatorOwner.jailRange(self.owner_scratch[0..count], jail.name);
            @memcpy(self.owner_active[0..count], self.owner_scratch[0..count]);
            @memcpy(self.owner_confirmed[0..count], self.owner_scratch_confirmed[0..count]);
            self.owner_count = count;
            self.owner_held = held;
            self.owner_read_epoch = expected_epoch;
            self.owner_confirmation_revision = revision;
            self.owner_publication_pending = false;
        }

        pub fn publishSource(self: *Coordinator, jail: *Jail) !void {
            const source = jail.session.?;
            const cause: ?anyerror = switch (source) {
                .file => |value| value.repairSnapshot().last_cause orelse value.blocked_cause,
                .journal => |value| value.repairSnapshot().last_cause orelse value.blockedCause(),
            };
            const healthy = source.healthy();
            const missing = source == .file and source.file.awaitingPath();
            const diagnostic = switch (source) {
                .journal => |value| if (value.failureDiagnostic()) |detail|
                    (if (cause != null and detail.cause == cause.?) detail else null)
                else
                    null,
                else => null,
            };
            const stderr_present = source == .journal and source.journal.stderrPresent();
            const pipe = switch (source) {
                .file => |value| &value.pipe,
                .journal => |value| &value.pipe,
            };
            self.mutex.lockUncancelable(shared.runtime.io());
            const previous_cause = jail.source_error;
            const previous_diagnostic = jail.source_diagnostic;
            const changed = jail.healthy != healthy or previous_cause != cause or !std.meta.eql(previous_diagnostic, diagnostic);
            // Why: A poll can commit a prefix before reporting a wait, while a failed frame parks its provisional revision.
            if (pipe.ready and pipe.revision > jail.revision) publishProgressLocked(jail, pipe.revision);
            jail.healthy = healthy;
            jail.source_missing = missing;
            jail.source_error = cause;
            jail.source_diagnostic = diagnostic;
            jail.source_stderr = stderr_present;
            self.mutex.unlock(shared.runtime.io());
            if (source == .file) for (0..2 * source.file.sources.max_sources) |_| {
                const report = source.file.nextUnreportedContinuityFailure() orelse break;
                if (comptime build_options.diag) diag_mod.event(.source_paused, .{ .subject = jail.name, .cause = @tagName(report.failure.kind) });
                std.log.err(
                    "file source for jail '{f}' path '{f}' cannot resume its checkpoint: {f}; unknown extent of unread data lost; source paused pending repair",
                    .{ shared.types.fmtEscapesSingleQuote(jail.name), shared.types.fmtEscapesSingleQuote(report.path), report.failure },
                );
            };
            if (source == .journal and changed) {
                if (cause) |failure| {
                    if (!pipeline.Pipeline.commitBlocked(failure)) logJournalFailure(jail, failure, diagnostic);
                } else if (healthy and jail.last_journal_notice != null) {
                    jail.last_journal_notice = null;
                    std.log.info("journal source for jail '{f}' recovered", .{shared.types.fmtEscapesSingleQuote(jail.name)});
                }
            }
            try self.refreshSourceStatus(jail);
        }

        pub fn publishBlocked(self: *Coordinator, jail: *Jail, cause: anyerror) !void {
            if (jail.healthy or jail.source_error == null or jail.source_error.? != cause) try self.publishSource(jail);
        }

        pub fn startupSourceRefusal(self: *Coordinator, jail: *Jail, failure: anyerror) !bool {
            if (failure != error.SourceInterventionRequired) return false;
            const source = jail.session.?;
            if (source == .file) for (0..2 * source.file.sources.max_sources) |_| {
                _ = source.file.nextUnreportedContinuityFailure() orelse break;
            };
            try self.publishSource(jail);
            try logPausedAtStartup(self, jail);
            self.verify_jail += 1;
            return true;
        }

        fn logPausedAtStartup(self: *Coordinator, jail: *Jail) !void {
            const tail_unrepairable = "; other jails enforce; no offline repair applies to this cause; see fail2zig status";
            var logged = false;
            if (jail.session.? == .file) {
                const session = jail.session.?.file;
                for (session.slots[0..@min(session.repair_count, session.sources.sources.items.len)], 0..) |*slot, index| {
                    const state = &slot.repair;
                    const facts = session.pausedSource(index) orelse continue;
                    logged = true;
                    const cause = @errorName(state.snapshot().last_cause orelse error.SourceInterventionRequired);
                    var detail_buffer: [192]u8 = undefined;
                    const detail = switch (facts.cause) {
                        .resume_lost => if (facts.loss_reason) |reason| try std.fmt.bufPrint(
                            &detail_buffer,
                            " (inode={d} committed_offset={d} size={f} reason={s})",
                            .{ facts.inode, facts.committed_offset, OptionalNumber{ .value = facts.observed_size }, @tagName(reason) },
                        ) else try std.fmt.bufPrint(
                            &detail_buffer,
                            " (inode={d} committed_offset={d} size={f})",
                            .{ facts.inode, facts.committed_offset, OptionalNumber{ .value = facts.observed_size } },
                        ),
                        .rotated_incarnation_lost => try std.fmt.bufPrint(
                            &detail_buffer,
                            " (removed inode={d} committed_offset={d} last_size={f}; current inode={f})",
                            .{ facts.inode, facts.committed_offset, OptionalNumber{ .value = facts.observed_size }, OptionalNumber{ .value = facts.current_inode } },
                        ),
                        .other => "",
                    };
                    const repair_line = if (facts.repair_token) |token| try repairCommand(self.allocator, self.config_path, jail.name, facts.path, token[0..facts.repair_token_len]) else null;
                    defer if (repair_line) |text| self.allocator.free(text);
                    if (repair_line != null and facts.path_absent)
                        std.log.warn(
                            "native: jail={f} source=file path={f} paused at startup: {s}{s}; the file is absent; other jails enforce; once a file exists at the path, stop fail2zig and run: {s}",
                            .{ shared.types.fmtEscapes(jail.name), shared.types.fmtEscapes(facts.path), cause, detail, repair_line.? },
                        )
                    else if (repair_line) |text|
                        std.log.warn(
                            "native: jail={f} source=file path={f} paused at startup: {s}{s}; other jails enforce; to repair, stop fail2zig and run: {s}",
                            .{ shared.types.fmtEscapes(jail.name), shared.types.fmtEscapes(facts.path), cause, detail, text },
                        )
                    else
                        std.log.warn(
                            "native: jail={f} source=file path={f} paused at startup: {s}{s}" ++ tail_unrepairable,
                            .{ shared.types.fmtEscapes(jail.name), shared.types.fmtEscapes(facts.path), cause, detail },
                        );
                }
            }
            if (logged) return;
            const snapshot = switch (jail.session.?) {
                .file => |session| session.repairSnapshot(),
                .journal => |session| session.repairSnapshot(),
            };
            std.log.warn(
                "native: jail={f} source={s} paused at startup: {s}" ++ tail_unrepairable,
                .{ shared.types.fmtEscapes(jail.name), @tagName(jail.plan), @errorName(snapshot.last_cause orelse error.SourceInterventionRequired) },
            );
        }

        fn sourceSignature(source: Source) SourceSignature {
            var signature = SourceSignature{ .built = true };
            switch (source) {
                .file => |session| {
                    signature.sources = session.sources.sources.items.len;
                    signature.configured = session.sources.configuredCount();
                    signature.presence_revision = session.sources.presence_revision;
                    for (0..signature.configured) |i| {
                        const presence = session.sources.configuredStatus(i).?.presence;
                        if (presence == .unknown or presence == .failed) signature.presence_known = false;
                    }
                    const tracked = @min(session.repair_count, session.sources.sources.items.len);
                    for (session.sources.sources.items[0..tracked], session.slots[0..tracked], 0..) |*file, *slot, index| {
                        const state = &slot.repair;
                        const snapshot = state.snapshot();
                        if (snapshot.phase == .intervention) signature.causes[index] = snapshot.last_cause orelse error.SourceInterventionRequired;
                        if (file.acknowledgedCheckpoint()) |saved| signature.files[index] = .{
                            .incarnation = saved.incarnation,
                            .has_rejections = saved.oversized_rejections != 0,
                        };
                    }
                    const discovery = session.discovery_repair.snapshot();
                    if (discovery.phase == .intervention) signature.causes[max_sources_per_jail] = discovery.last_cause orelse error.SourceInterventionRequired;
                    if (session.recorded_loss) |loss| signature.loss_sequence = loss.sequence;
                },
                .journal => |session| {
                    const snapshot = session.repairSnapshot();
                    if (snapshot.phase == .intervention) signature.causes[max_sources_per_jail] = snapshot.last_cause orelse error.SourceInterventionRequired;
                    signature.journal_has_rejections = session.oversizedRejections() != 0;
                },
            }
            return signature;
        }

        fn sameSignature(a: SourceSignature, b: SourceSignature) bool {
            return a.built == b.built and a.sources == b.sources and a.configured == b.configured and
                a.presence_revision == b.presence_revision and a.presence_known == b.presence_known and
                a.loss_sequence == b.loss_sequence and a.stuck == b.stuck and
                a.journal_has_rejections == b.journal_has_rejections and std.meta.eql(a.files, b.files) and std.mem.eql(?anyerror, &a.causes, &b.causes);
        }

        pub fn refreshSourceStatus(self: *Coordinator, jail: *Jail) !void {
            const source = jail.session orelse return;
            var signature = sourceSignature(source);
            if (!jail.healthy and std.mem.allEqual(?anyerror, &signature.causes, null)) signature.stuck = jail.source_error;
            if (sameSignature(jail.source_signature, signature)) return refreshSourceProgress(self, jail, source);
            var arena = std.heap.ArenaAllocator.init(self.allocator);
            errdefer arena.deinit();
            const entries = try buildSourceStatus(self, jail, arena.allocator(), signature.stuck);
            self.mutex.lockUncancelable(shared.runtime.io());
            const previous = jail.source_status_arena;
            jail.source_status = entries;
            jail.source_status_arena = arena;
            jail.source_signature = signature;
            self.mutex.unlock(shared.runtime.io());
            if (previous) |old| {
                var released = old;
                released.deinit();
            }
        }

        fn refreshSourceProgress(self: *Coordinator, jail: *Jail, source: Source) void {
            if (jail.source_status.len == 0) return;
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            switch (source) {
                .file => |session| for (jail.source_status) |*entry| {
                    const slot = entry.file_slot orelse continue;
                    const saved = session.sources.sources.items[slot].acknowledgedCheckpoint() orelse continue;
                    entry.oversized_rejections = saved.oversized_rejections;
                    if (entry.state != .reading) continue;
                    entry.inode = saved.inode;
                    entry.committed_offset = saved.offset;
                    entry.observed_size = saved.observed_size;
                },
                .journal => |session| for (jail.source_status) |*entry| {
                    entry.oversized_rejections = session.oversizedRejections();
                },
            }
        }

        fn buildSourceStatus(self: *Coordinator, jail: *Jail, arena: std.mem.Allocator, stuck: ?anyerror) ![]SourceStatus {
            var list = std.ArrayListUnmanaged(SourceStatus).empty;
            switch (jail.session.?) {
                .file => |session| {
                    var paused_seen = false;
                    const count = @min(session.repair_count, session.sources.sources.items.len);
                    for (session.sources.sources.items[0..count], session.slots[0..count], 0..) |*source, *slot, index| {
                        const state = &slot.repair;
                        const facts = session.pausedSource(index);
                        var newest: files.LossEvent = undefined;
                        const events = try self.store.continuitySummary(jail.name, source.path, &newest);
                        const checkpoint = source.acknowledgedCheckpoint();
                        const rejected: ?u64 = if (checkpoint) |saved| saved.oversized_rejections else null;
                        if (facts == null and events == 0 and (rejected orelse 0) == 0) continue;
                        const path = try arena.dupe(u8, source.path);
                        var entry = SourceStatus{
                            .jail = jail.name,
                            .kind = .file,
                            .path = path,
                            .on_truncation = jail.on_truncation,
                            .state = .reading,
                            .cause = null,
                            .inode = null,
                            .committed_offset = null,
                            .observed_size = null,
                            .repair = null,
                            .loss_events = events,
                            .last_loss = null,
                            .oversized_rejections = rejected,
                            .file_slot = index,
                        };
                        if (events != 0) {
                            newest.jail = jail.name;
                            newest.path = path;
                            newest.source_id = "";
                            entry.last_loss = newest;
                        }
                        if (facts) |paused| {
                            paused_seen = true;
                            entry.state = .paused;
                            entry.cause = @errorName(state.snapshot().last_cause orelse error.SourceInterventionRequired);
                            entry.loss_reason = paused.loss_reason;
                            entry.inode = paused.inode;
                            entry.committed_offset = paused.committed_offset;
                            entry.observed_size = paused.observed_size;
                            if (paused.repair_token) |token| entry.repair = try repairCommand(arena, self.config_path, jail.name, source.path, token[0..paused.repair_token_len]);
                        } else if (checkpoint) |saved| {
                            entry.inode = saved.inode;
                            entry.committed_offset = saved.offset;
                            entry.observed_size = saved.observed_size;
                        }
                        try list.append(arena, entry);
                    }
                    if (!paused_seen) {
                        const snapshot = session.repairSnapshot();
                        if (snapshot.phase == .intervention) try list.append(arena, sourceWithoutPath(jail, .file, .paused, snapshot.last_cause orelse error.SourceInterventionRequired));
                    }
                    for (0..session.sources.configuredCount()) |i| {
                        const configured = session.sources.configuredStatus(i).?;
                        if (configured.presence == .present and configured.unread != 0) {
                            try list.append(arena, .{
                                .jail = jail.name,
                                .kind = .file,
                                .path = try arena.dupe(u8, configured.pattern),
                                .on_truncation = jail.on_truncation,
                                .state = .limited,
                                .cause = "SourceLimit",
                                .inode = null,
                                .committed_offset = null,
                                .observed_size = null,
                                .repair = null,
                                .loss_events = 0,
                                .last_loss = null,
                                .unread_files = configured.unread,
                            });
                            continue;
                        }
                        if (configured.presence != .missing) continue;
                        var paused = false;
                        for (list.items) |entry| if (entry.state == .paused and entry.path != null and std.mem.eql(u8, entry.path.?, configured.pattern)) {
                            paused = true;
                            break;
                        };
                        if (paused) continue;
                        try list.append(
                            arena,
                            .{
                                .jail = jail.name,
                                .kind = .file,
                                .path = try arena.dupe(u8, configured.pattern),
                                .on_truncation = jail.on_truncation,
                                .state = .missing,
                                .cause = null,
                                .inode = null,
                                .committed_offset = null,
                                .observed_size = null,
                                .repair = null,
                                .loss_events = 0,
                                .last_loss = null,
                            },
                        );
                    }
                    if (stuck) |cause| for (list.items) |entry| {
                        if (entry.state == .paused) break;
                    } else try list.append(arena, stuckWithoutPath(jail, cause));
                },
                .journal => |session| journal: {
                    const snapshot = session.repairSnapshot();
                    const rejected = session.oversizedRejections();
                    var entry = if (snapshot.phase == .intervention)
                        sourceWithoutPath(jail, .journal, .paused, snapshot.last_cause orelse error.SourceInterventionRequired)
                    else if (stuck) |cause|
                        stuckWithoutPath(jail, cause)
                    else if (rejected != 0)
                        sourceWithoutPath(jail, .journal, .reading, null)
                    else
                        break :journal;
                    entry.oversized_rejections = rejected;
                    try list.append(arena, entry);
                },
            }
            std.sort.pdq(SourceStatus, list.items, {}, sourceStatusLess);
            return list.toOwnedSlice(arena);
        }

        fn sourceWithoutPath(jail: *const Jail, kind: @FieldType(SourceStatus, "kind"), state: SourceState, cause: ?anyerror) SourceStatus {
            return .{
                .jail = jail.name,
                .kind = kind,
                .path = null,
                .on_truncation = if (kind == .file) jail.on_truncation else null,
                .state = state,
                .cause = if (cause) |err| @errorName(err) else null,
                .inode = null,
                .committed_offset = null,
                .observed_size = null,
                .repair = null,
                .loss_events = 0,
                .last_loss = null,
            };
        }

        fn stuckWithoutPath(jail: *const Jail, cause: anyerror) SourceStatus {
            const kind: @FieldType(SourceStatus, "kind") = if (jail.plan == .journal) .journal else .file;
            return sourceWithoutPath(jail, kind, if (pipeline.Pipeline.commitBlocked(cause)) .waiting else .broken, cause);
        }

        fn sourceStatusLess(_: void, a: SourceStatus, b: SourceStatus) bool {
            return std.mem.lessThan(u8, a.path orelse "", b.path orelse "");
        }

        // Holds: A repair command is a single printable ASCII line even when a Linux filename contains arbitrary bytes.
        fn writeShellArgument(writer: *std.Io.Writer, argument: []const u8) !void {
            var bare = argument.len != 0;
            for (argument) |byte| {
                if (!std.ascii.isPrint(byte)) return writer.print("$'{f}'", .{shared.types.fmtEscapesSingleQuote(argument)});
                if (std.mem.indexOfScalar(u8, shell_safe, byte) == null) bare = false;
            }
            if (bare) return writer.writeAll(argument);
            try writer.writeByte('\'');
            for (argument) |byte| {
                if (byte == '\'') try writer.writeAll("'\"'\"'") else try writer.writeByte(byte);
            }
            try writer.writeByte('\'');
        }

        fn repairCommand(allocator: std.mem.Allocator, config_path: []const u8, jail: []const u8, path: []const u8, token: []const u8) ![]u8 {
            var text: std.Io.Writer.Allocating = .init(allocator);
            errdefer text.deinit();
            const writer = &text.writer;
            writer.writeAll("fail2zig repair-source") catch return error.OutOfMemory;
            if (!std.mem.eql(u8, config_path, config.default_path)) {
                writer.writeAll(" --config ") catch return error.OutOfMemory;
                writeShellArgument(writer, config_path) catch return error.OutOfMemory;
            }
            writer.writeAll(" --jail ") catch return error.OutOfMemory;
            writeShellArgument(writer, jail) catch return error.OutOfMemory;
            writer.writeAll(" --source ") catch return error.OutOfMemory;
            writeShellArgument(writer, path) catch return error.OutOfMemory;
            writer.writeAll(" --token ") catch return error.OutOfMemory;
            writeShellArgument(writer, token) catch return error.OutOfMemory;
            writer.writeAll(" --acknowledge-truncation") catch return error.OutOfMemory;
            return text.toOwnedSlice();
        }

        const SourceState = @FieldType(SourceStatus, "state");

        // Holds: The text names jails and causes but never a path, since systemd shows STATUS to every local user.
        fn writeStatusLine(self: *Coordinator, writer: *std.Io.Writer) !void {
            const effect_ms = monotonic(self);
            const view = StatusMethods.protectionView(self, self.worker_observation.read(observationMs(), self.observationWall()), self.knowledge(effect_ms));
            switch (view.protection) {
                .active => try writer.writeAll("Enforcing"),
                .@"log-only" => try writer.writeAll("Log-only"),
                .unknown, .degraded => {
                    try writer.writeAll(if (view.protection == .unknown) "Unknown" else "Degraded");
                    if (!std.mem.eql(u8, view.cause, "none")) try writer.print(" ({s})", .{view.cause});
                },
            }
            var listed = false;
            for ([_]SourceState{ .paused, .broken, .waiting }) |state| {
                if (try writeSourceGroup(self, writer, state)) listed = true;
            }
            if (!listed) try writer.print("; {d} {s}", .{ self.jails.len, if (self.jails.len == 1) "jail" else "jails" });
            if (listed or view.protection == .unknown or view.protection == .degraded) try writer.writeAll("; see fail2zig status");
        }

        fn writeSourceGroup(self: *Coordinator, writer: *std.Io.Writer, state: SourceState) !bool {
            var count: usize = 0;
            var first: ?SourceStatus = null;
            for (self.jails) |*jail| for (jail.source_status) |entry| if (entry.state == state) {
                if (first == null) first = entry;
                count += 1;
            };
            const only = first orelse return false;
            if (count == 1) {
                try writer.print("; 1 source {s}: {f}", .{ @tagName(state), shared.types.fmtEscapes(only.jail) });
                if (only.cause) |cause| try writer.print(" ({s})", .{cause});
                return true;
            }
            try writer.print("; {d} sources {s} (", .{ count, @tagName(state) });
            var listed: usize = 0;
            var previous: []const u8 = "";
            for (self.jails) |*jail| for (jail.source_status) |entry| if (entry.state == state) {
                if (listed != 0 and std.mem.eql(u8, previous, entry.jail)) continue;
                if (listed != 0) try writer.writeAll(", ");
                try writer.print("{f}", .{shared.types.fmtEscapes(entry.jail)});
                previous = entry.jail;
                listed += 1;
            };
            try writer.writeByte(')');
            return true;
        }

        fn publishStatusLine(self: *Coordinator) void {
            const progress = self.startup_progress orelse return;
            if (progress.notifier == null) return;
            var text_buffer: [4 * sd_notify.max_status_bytes]u8 = undefined;
            var stream: std.Io.Writer = .fixed(&text_buffer);
            self.mutex.lockUncancelable(shared.runtime.io());
            writeStatusLine(self, &stream) catch |err| switch (err) {
                // Why: A full buffer already holds more than max_status_bytes, which the notifier cuts to that length with an ellipsis.
                error.WriteFailed => {},
            };
            self.mutex.unlock(shared.runtime.io());
            progress.publishStatus(stream.buffered());
        }

        pub fn journalFailureDetail(jail: *const Jail, failure: anyerror) ?journal_sessions.FailureDiagnostic {
            const source = jail.session orelse return null;
            return switch (source) {
                .journal => |value| if (value.failureDiagnostic()) |detail| (if (detail.cause == failure) detail else null) else null,
                else => null,
            };
        }

        pub fn logJournalFailure(jail: *Jail, failure: anyerror, diagnostic: ?journal_sessions.FailureDiagnostic) void {
            const notice = diagnostic orelse journal_sessions.FailureDiagnostic{ .cause = failure, .exit_code = null, .signal = null, .stderr_present = false };
            if (std.meta.eql(jail.last_journal_notice, @as(?journal_sessions.FailureDiagnostic, notice))) return;
            jail.last_journal_notice = notice;
            std.log.warn("journal source for jail '{f}' is unhealthy: {s}; journalctl exit={?d}, signal={?d}, stderr_present={}; inspect journal access and selection", .{
                shared.types.fmtEscapesSingleQuote(jail.name),             @errorName(failure),
                if (diagnostic) |detail| detail.exit_code else null,       if (diagnostic) |detail| detail.signal else null,
                if (diagnostic) |detail| detail.stderr_present else false,
            });
        }

        pub fn publishHealth(self: *Coordinator) void {
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.publish_state) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const snapshot = self.gate.snapshot();
            var next_expiry: ?i64 = null;
            var expiry_current = self.effects == null;
            if (self.effects) |manager| {
                expiry_current = !self.store.reopen_required and manager.cached_epoch != null and manager.cached_epoch.? == self.store.effect_publication_epoch;
                if (expiry_current) next_expiry = manager.next_expiry_us;
            }
            self.mutex.lockUncancelable(shared.runtime.io());
            var wall_floor = snapshot.receipt_clock_floor_us;
            if (self.effects) |manager| wall_floor = if (wall_floor) |floor| @max(floor, manager.last_wall_us) else manager.last_wall_us;
            if (self.store_open) {
                if (self.store.consumer_clock_floor_us) |floor| wall_floor = if (wall_floor) |prior| @max(prior, floor) else floor;
            }
            if (wall_floor) |floor| self.worker_observation.wall_floor_us = if (self.worker_observation.wall_floor_us) |prior| @max(prior, floor) else floor;
            self.worker_observation.publication(observationMs(), self.observationWall(), next_expiry, expiry_current);
            self.published_health = snapshot;
            self.published_standing = if (self.effects) |manager| manager.standingView() else null;
            if (self.effects) |manager| {
                self.published_effects = manager.status;
                self.published_confirmations = manager.counters.bans_confirmed;
                if (manager.cached_epoch == null or manager.cached_epoch.? != self.store.effect_publication_epoch) self.published_effects.?.ready = false;
                self.published_backend = @tagName(manager.installation.backend);
                self.published_view = .{
                    .readback_ns = manager.last_readback_ns,
                    .readback_wall_us = manager.last_readback_wall_us,
                    .installed_live = manager.installed_live,
                    .pending = manager.counters.pending,
                    .oldest_pending_us = manager.counters.oldest_pending_us,
                    .overdue = manager.counters.overdue,
                    .oldest_overdue_us = manager.counters.oldest_overdue_us,
                    .overdue_blocking = manager.counters.overdue_blocking,
                    .oldest_overdue_blocking_us = manager.counters.oldest_overdue_blocking_us,
                    .dump_interrupted = manager.counters.dump_interrupted,
                    .verify_interval_ns = manager.verify_interval_ns,
                    .wake_interval_ns = manager.wake_interval_ns,
                    .transient_uncertain = manager.status.uncertain and manager.status.cause != null and effect_runtime.transientCause(manager.status.cause.?),
                    .events_subscribed = manager.events_subscribed,
                    .events_healthy = manager.events_healthy,
                    .layout = manager.last_layout,
                };
                self.published_stats = .{
                    .available = true,
                    .reason = null,
                    .backend = @tagName(manager.installation.backend),
                    .view_ready = self.published_effects.?.ready,
                    .view_entries = manager.count,
                    .last_observed_installed = manager.installed_live,
                    .pending_live_dispatches = manager.counters.pending,
                    .overdue_blocking_removals = manager.counters.overdue_blocking,
                    .overdue_bookkeeping = manager.counters.overdue_bookkeeping,
                    .accepted_readbacks = manager.counters.full_readbacks,
                    .dump_interruptions = manager.counters.dump_interrupted,
                    .acknowledged_batches = manager.counters.acknowledged_batches,
                    .events_applied = manager.counters.events_applied,
                    .events_dropped = manager.counters.events_dropped,
                    .view_rebuilds = manager.counters.rebuilds_completed,
                    .view_restarts = manager.counters.rebuild_restarts,
                    .incremental_updates = manager.counters.incremental_updates,
                    .expiry_batches = manager.counters.expiry_batches,
                    .expiries_prepared = manager.counters.expiries_prepared,
                    .retirement_batches = self.retire_batches,
                    .retry_subjects_retired = self.retired_total,
                    .retry_subjects_examined = self.retire_examined,
                    .retirement_pinned_state = self.retire_pinned_state,
                    .retirement_pinned_effect = self.retire_pinned_effect,
                    .retirement_refused = self.retire_refused,
                };
                self.stats_published_ms = observationMs();
                self.stats_generation = self.published_generation;
            }
            self.mutex.unlock(shared.runtime.io());
            if (self.effects) |manager| {
                const detail = manager.status.diagnostic;
                if (!std.meta.eql(self.last_effect_notice, detail)) {
                    if (detail) |failure| {
                        std.log.warn("firewall {s}: {s} failed ({s}); mutation={s}; enforcement confirmation pending", .{
                            @tagName(failure.backend), @tagName(failure.stage), @errorName(failure.cause), @tagName(failure.mutation),
                        });
                    } else if (manager.status.ready) {
                        std.log.info("firewall {s}: readback recovered", .{@tagName(manager.installation.backend)});
                    }
                    self.last_effect_notice = detail;
                }
            }
            if (snapshot.notice_sequence != self.last_notice) {
                self.last_notice = snapshot.notice_sequence;
                std.log.info(
                    "native ingestion: {s}; cause={s}; committed={d}",
                    .{ @tagName(snapshot.phase), if (snapshot.last_failure) |failure| @errorName(failure.cause) else "none", snapshot.committed_records },
                );
            }
            // Holds: READY is first attempted only after readinessReport reports every component verified, and always after STATUS.
            if (!self.notified_ready) {
                const report = self.readinessReport();
                if (report.ready) {
                    self.notified_ready = true;
                    if (comptime build_options.diag) diag_mod.startupReady();
                    if (self.startup_progress) |progress| progress.finish();
                    publishStatusLine(self);
                    std.log.info("native: ready; all readiness components verified", .{});
                } else self.reportReadinessProgress(report);
            } else publishStatusLine(self);
            if (self.startup_progress) |progress| progress.deliverReady();
            self.notifyReloadReady();
        }
    };
}
