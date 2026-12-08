// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Keeps the standing sets confirmed: the presence and marker check, the reloads it queues, foreign events, the global ignore list.
// Holds: A set reads confirmed only after a check found its probe and the current token, or after its own reload or build ended.

const std = @import("std");
const shared = @import("shared");
const store_mod = @import("../store/store.zig");
const ban_scope = @import("../ban/scope.zig");
const marker = @import("../ban/marker.zig");
const ban_limits = @import("../ban/limits.zig");
const placement = @import("../ban/placement.zig");
const firewall = @import("../firewall/inspection.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const standing_ignore = @import("standing_ignore.zig");
const evidence = @import("../store/standing_evidence.zig");
const ban_records = @import("../store/ban_records.zig");
const walk = @import("../store/standing_build_walk.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const Scope = ban_scope.Scope;
const StandingSet = placement.StandingSet;
const standing = firewall.standing;
const EvidenceMethods = evidence.Methods(store_mod.Store);
pub const families = evidence.families;

// Does:  Why a set is reloaded, as the journal names it: it was created absent, lost its probe, or the marker check failed.
pub const Reason = enum { absent, emptied, stale };

// Does:  A family's step: a build flushes its idle slot, fills it, goes live and flushes the other; a host reload flushes, then fills.
pub const Phase = enum { flush_idle, fill, flush_other, flush_host, fill_host };

// Does:  One family's build, reload or start flush in progress; nothing per entry, only the walk's cursor.
pub const Work = struct {
    phase: Phase,
    // Does:  A reload's cause; null for a build that a raised wanted_gen asked for.
    reload: ?Reason = null,
    // Does:  Only the idle slot is flushed, at start, for a range or ignore family whose check passed and whose built_gen is wanted_gen.
    flush_only: bool = false,
    gen: i64 = 0,
    slot: u1 = 0,
    // Does:  The highest placement id when the build began: pending single ranges up to it are published when it ends.
    through: i64 = 0,
    after: walk.Key = .{},
    index: usize = 0,
    version: u32 = 0,
    last: ?Scope = null,
    first: ?Scope = null,
    emitted: u64 = 0,
    started_ns: ?u64 = null,
};

// Does:  What the daemon holds about one content family: its work and what status reports of it.
pub const Family = struct {
    work: ?Work = null,
    confirmed: bool = false,
    confirmed_us: ?i64 = null,
    loaded_us: ?i64 = null,
    // Does:  Elements the live slot got from this process's last finished fill or build; null until one ends.
    slot_elements: ?u64 = null,
};

pub const State = struct {
    admissions: u32 = 0,
    // Does:  No check was tried since the last admission.
    first: bool = true,
    // Does:  No check passed since the last admission, so the next one accepts the token's successor and queues the start work.
    start: bool = true,
    // Does:  A batch was refused or a check failed: standing work waits for the next check.
    blocked: bool = false,
    check_due: bool = false,
    checked_readback: ?u64 = null,
    families: [families.len]Family = @splat(.{}),
    // Does:  Range and ignore families whose wanted_gen a foreign event or an ignore list change raises at the next step.
    raise: [families.len]bool = @splat(false),
    // Does:  Hosts a foreign event deleted from one host set, to add again while an in-force membership holds them.
    readd: []Scope = &.{},
    readd_count: usize = 0,
    readd_family: StandingSet = .hosts4,
    ignore: standing_ignore.List = .{},
    ignore_ready: bool = false,
    ignore_version: u32 = 0,

    pub fn deinit(self: *State, allocator: std.mem.Allocator) void {
        allocator.free(self.readd);
        self.ignore.deinit(allocator);
        self.* = .{};
    }

    // Does:  Starts over after an admission: every set is checked again before any standing batch, and no work survives.
    pub fn restart(self: *State, admissions: u32) void {
        self.admissions = admissions;
        self.first = true;
        self.start = true;
        self.blocked = false;
        self.check_due = false;
        self.readd_count = 0;
        for (&self.families) |*family| {
            family.work = null;
            family.confirmed = false;
            family.confirmed_us = null;
        }
    }
};

// Does:  One set's line of the standing object of status.
pub const SetView = struct {
    name: []const u8,
    family: []const u8,
    entries: u64,
    confirmed: bool,
    confirmed_us: ?i64,
    loaded_us: ?i64,
    // Does:  Percent of a reload done, 0 to 100; null when the set is not being reloaded.
    reload_percent: ?u8,
};

// Does:  The standing facts the worker publishes for status.
pub const View = struct {
    available: bool = false,
    // Does:  Standing placements recorded and not yet published.
    pending: u64 = 0,
    sets: [families.len]SetView = undefined,
    // Does:  A set that should hold entries is not confirmed: the protection cause StandingNotConfirmed.
    not_confirmed: bool = false,
};

pub fn familyIndex(tag: StandingSet) usize {
    return @backingInt(tag) - 1;
}

pub fn isHost(tag: StandingSet) bool {
    return tag == .hosts4 or tag == .hosts6;
}

pub fn isV6(tag: StandingSet) bool {
    return tag == .hosts6 or tag == .ranges6 or tag == .ignore6;
}

// Does:  The membership key range a family is walked over; null for an ignore family, whose list is held in memory.
pub fn setKind(tag: StandingSet) ?ban_scope.SetKind {
    return switch (tag) {
        .hosts4 => .ipv4_host,
        .hosts6 => .ipv6_host,
        .ranges4 => .ipv4_range,
        .ranges6 => .ipv6_range,
        .ignore4, .ignore6, .marker => null,
    };
}

pub fn Methods(comptime Manager: type) type {
    return struct {
        // Does:  Runs the presence and marker check, after each admission, each readback and each foreign event on a standing object.
        // Holds: On stale evidence a new epoch is stored before the marker set is given it, and every set is queued for a reload.
        pub fn standingCheck(self: *Manager, now_us: i64) !void {
            const state = &self.standing_state;
            state.first = false;
            state.check_due = false;
            state.checked_readback = self.last_readback_ns;
            state.blocked = false;
            const rows = try EvidenceMethods.readStandingEvidence(self.store);
            const held = self.inspector.standingMarker() catch |failure| return checkFailed(self, failure);
            const current = switch (held) {
                .one => |token| if (std.mem.eql(u8, &token, &self.standing_token))
                    true
                else if (state.start and isSuccessor(self.standing_token, token)) taken: {
                    // Why: The last batch reached the kernel and its transaction was lost; its work is still owed in the rows.
                    try EvidenceMethods.storeStandingTokenNow(self.store, token);
                    self.standing_token = token;
                    break :taken true;
                } else false,
                .empty, .several => false,
            };
            if (!current) return restartEpoch(self);
            for (families, &state.families, rows, 0..) |tag, *family, row, index| {
                if (family.work != null) continue;
                const live = standing.setIndex(tag, row.live_slot);
                const holds = if (row.probe) |probe| self.inspector.standingHolds(live, probe) catch |failure| return checkFailed(self, failure) else true;
                const absent = state.start and self.inspector.standing_created & (@as(u32, 1) << @intCast(live)) != 0;
                if (!holds or (state.start and row.confirmed_us == null)) {
                    const reason: Reason = if (absent) .absent else .emptied;
                    try EvidenceMethods.unconfirmStanding(self.store, tag);
                    std.log.warn("standing set {s} is not confirmed ({s}); reloading {d} entries", .{ @tagName(tag), @tagName(reason), entriesOf(self, index) });
                    queueWork(self, index, reason, false);
                    continue;
                }
                family.confirmed = true;
                family.confirmed_us = now_us;
                if (family.loaded_us == null) family.loaded_us = row.loaded_us;
                if (state.start and !isHost(tag)) queueWork(self, index, null, row.built_gen == row.wanted_gen);
            }
            state.start = false;
            if (comptime build_options.diag) noteAllConfirmed(self);
        }

        fn noteAllConfirmed(self: *const Manager) void {
            for (self.standing_state.families) |family| if (!family.confirmed) return;
            diag_mod.standingConfirmed();
        }

        fn isSuccessor(stored: marker.Token, held: marker.Token) bool {
            const next = marker.successor(stored) catch return false;
            return std.mem.eql(u8, &next, &held);
        }

        // Does:  Answers stale evidence: a new epoch at generation 0 stored, the marker set flushed and given it, every set reloaded.
        fn restartEpoch(self: *Manager) !void {
            const state = &self.standing_state;
            var token: marker.Token = @splat(0);
            while (std.mem.allEqual(u8, token[0..8], 0)) shared.runtime.io().random(token[0..8]);
            try EvidenceMethods.restartStandingEpoch(self.store, token);
            self.inspector.standingBatch(.{ .set = standing.hosts4_set, .op = .none }, null, token) catch |failure| return checkFailed(self, failure);
            self.standing_token = token;
            self.drainEvents();
            for (families, 0..) |tag, index| {
                const created = self.inspector.standing_created & (@as(u32, 1) << @intCast(standing.setIndex(tag, 0))) != 0;
                const reason: Reason = if (state.start and created) .absent else .stale;
                std.log.warn("standing set {s} is not confirmed ({s}); reloading {d} entries", .{ @tagName(tag), @tagName(reason), entriesOf(self, index) });
                queueWork(self, index, reason, false);
            }
            state.start = false;
        }

        // Does:  Leaves every set unconfirmed and standing work waiting for the next check; logs each set that was confirmed.
        fn checkFailed(self: *Manager, failure: anyerror) void {
            const state = &self.standing_state;
            state.blocked = true;
            for (families, &state.families) |tag, *family| {
                if (family.confirmed) std.log.warn("standing set {s} is not confirmed ({s}); retrying at the next check", .{ @tagName(tag), @errorName(failure) });
                family.confirmed = false;
            }
        }

        // Does:  Queues a family's reload (a reason), build (none) or start flush of its idle slot, replacing work not yet begun.
        pub fn queueWork(self: *Manager, index: usize, reason: ?Reason, flush_only: bool) void {
            const tag = families[index];
            const family = &self.standing_state.families[index];
            family.work = .{
                .phase = if (isHost(tag)) .flush_host else .flush_idle,
                .reload = reason,
                .flush_only = flush_only,
                .after = if (setKind(tag)) |kind| walk.Key.start(kind) else .{},
                .started_ns = self.monotonic(self.monotonic_context),
            };
            if (reason == null) return;
            family.confirmed = false;
            family.confirmed_us = null;
        }

        // Does:  Records a finished fill or build: the set confirmed now with the entries it emitted, and the journal line.
        pub fn finishWork(self: *Manager, index: usize, now_us: i64) !void {
            const family = &self.standing_state.families[index];
            const work = family.work orelse return;
            // Why: SQLite's shrink_memory pragma releases pages warmed by a multi-batch scan after its last commit.
            if (work.emitted > self.standing_scopes.len) try self.store.exec("PRAGMA shrink_memory;");
            family.confirmed = true;
            family.confirmed_us = now_us;
            family.loaded_us = now_us;
            family.slot_elements = work.emitted;
            if (comptime build_options.diag) noteAllConfirmed(self);
            const now_ns = self.monotonic(self.monotonic_context);
            const elapsed_ms = if (work.started_ns != null and now_ns != null) (now_ns.? -| work.started_ns.?) / std.time.ns_per_ms else 0;
            std.log.info("standing set {s} confirmed: {d} entries in {d} ms", .{ @tagName(families[index]), work.emitted, elapsed_ms });
            if (comptime build_options.diag) diag_mod.gauge(if (isHost(families[index])) .standing_fill_ms else .standing_build_ms, elapsed_ms);
        }

        // Does:  Handles a refused standing batch: the set unconfirmed, work waiting for the next check, a torn tool marker restored.
        // Holds: The marker is given the next token only when the batch stopped after deleting the current one and the set holds none.
        pub fn standingRefused(self: *Manager, set_index: usize, failure: firewall.Error, next: marker.Token) !void {
            const state = &self.standing_state;
            const tag = standing.sets[set_index].tag;
            std.log.warn("standing set {s} is not confirmed ({s}); retrying at the next check", .{ @tagName(tag), @errorName(failure) });
            state.families[familyIndex(tag)].confirmed = false;
            state.blocked = true;
            if (failure != error.Incomplete or self.inspector.installation.transport == .nftables) return;
            // Why: When the marker cannot be read or restored the next check finds it empty and reloads every set from the state file.
            const held = self.inspector.standingMarker() catch return;
            if (held != .empty) return;
            self.inspector.standingBatch(.{ .set = standing.hosts4_set, .op = .none }, null, next) catch return;
            self.standing_token = next;
            try EvidenceMethods.storeStandingTokenNow(self.store, next);
        }

        // Does:  Answers a foreign event on a standing set: a check at once, a deleted host queued to be added again, a range set rebuilt.
        pub fn foreignStandingEvent(self: *Manager, set_index: usize, event: firewall.nft.ElementEvent) void {
            const state = &self.standing_state;
            const set = standing.sets[set_index];
            state.check_due = true;
            switch (set.kind) {
                .marker => {},
                .range => state.raise[familyIndex(set.tag)] = true,
                .host => {
                    if (!event.removed) return;
                    if (state.readd_count != 0 and state.readd_family != set.tag) return;
                    if (state.readd.len == 0) state.readd = self.allocator.alloc(Scope, ban_limits.standing_batch_elements) catch return;
                    // Why: A delete the buffer cannot hold is left to the check, the only assurance the tool backends have for one element.
                    const count = (firewall.standingEventHosts(event, set.v6, state.readd[state.readd_count..]) catch null) orelse return;
                    state.readd_family = set.tag;
                    state.readd_count += count;
                },
            }
        }

        // Does:  Replaces the global ignore list from every enabled jail's effective list and marks the families whose content changed.
        // Holds: The first list after a start marks both families, so a configuration changed while stopped is built at once.
        pub fn publishIgnore(self: *Manager, lists: []const standing_ignore.JailList, now_us: i64) !void {
            const state = &self.standing_state;
            const next = try standing_ignore.compute(self.allocator, lists, now_us);
            const changed4 = !state.ignore_ready or !standing_ignore.sameEntries(state.ignore.v4, next.v4);
            const changed6 = !state.ignore_ready or !standing_ignore.sameEntries(state.ignore.v6, next.v6);
            state.ignore.deinit(self.allocator);
            state.ignore = next;
            state.ignore_ready = true;
            if (changed4 or changed6) state.ignore_version +%= 1;
            if (changed4) state.raise[familyIndex(.ignore4)] = true;
            if (changed6) state.raise[familyIndex(.ignore6)] = true;
        }

        // Does:  The source of the global ignore entry that holds every address of the scope; null when none does or no list is known.
        // Holds: Reads the worker's list: off the worker it is called only under the coordinator mutex that every publishIgnore runs under.
        pub fn ignoreCovering(self: *const Manager, scope: Scope) ?ignore_set.Source {
            const state = &self.standing_state;
            if (!state.ignore_ready) return null;
            const v6 = scope.set == .ipv6_host or scope.set == .ipv6_range;
            const found = standing_ignore.covering(state.ignore.family(v6), scope) orelse return null;
            return found.source;
        }

        // Does:  The entries a family should hold: an ignore list's length, else the in-force singles of its key range the writer counts.
        fn entriesOf(self: *const Manager, index: usize) u64 {
            const tag = families[index];
            const kind = setKind(tag) orelse return self.standing_state.ignore.family(isV6(tag)).len;
            return @intCast(@max(0, self.store.currentBanCounts().in_force[ban_records.setIndex(kind)]));
        }

        // Does:  Builds the standing facts status shows from the counts the writer keeps and the state of each family's work.
        pub fn standingView(self: *const Manager) View {
            const state = &self.standing_state;
            var view = View{ .available = self.inspector.standing_available, .pending = @intCast(@max(0, self.store.currentBanCounts().pending)) };
            for (families, state.families, 0..) |tag, family, index| {
                const expected = entriesOf(self, index);
                const reload: ?u8 = if (family.work) |work| if (work.reload != null)
                    (if (expected == 0) 0 else @intCast(@min(99, work.emitted * 100 / expected)))
                else
                    null else null;
                view.sets[index] = .{
                    .name = @tagName(tag),
                    .family = if (isV6(tag)) "ipv6" else "ipv4",
                    .entries = entriesOf(self, index),
                    .confirmed = family.confirmed,
                    .confirmed_us = family.confirmed_us,
                    .loaded_us = family.loaded_us,
                    .reload_percent = reload,
                };
                if (view.available and !family.confirmed and expected != 0) view.not_confirmed = true;
            }
            return view;
        }
    };
}
