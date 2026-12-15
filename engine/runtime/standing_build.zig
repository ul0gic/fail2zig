// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs one step of a standing family's work: a host set's flush and fill, a range or ignore set's two-slot build, a start flush.
// Holds: A build makes a slot live only after every add of its walk was acknowledged, and flushes the old slot only after that commit.

const std = @import("std");
const store_mod = @import("../store/store.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const firewall = @import("../firewall/inspection.zig");
const standing_check = @import("standing_check.zig");
const evidence = @import("../store/standing_evidence.zig");
const walk = @import("../store/standing_build_walk.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const Scope = ban_scope.Scope;
const StandingSet = placement.StandingSet;
const standing = firewall.standing;
const families = standing_check.families;
const EvidenceMethods = evidence.Methods(store_mod.Store);
const WalkMethods = walk.Methods(store_mod.Store);

// Does:  The durable step of a host set's flush: its probe and confirmation cleared.
const Flushed = struct {
    tag: StandingSet,
    pub fn durable(self: Flushed, store: *store_mod.Store) !void {
        try EvidenceMethods.standingFlushed(store, self.tag);
    }
};

// Does:  The durable step of an add: the set's probe set to its first element when it has none.
const Probe = struct {
    tag: StandingSet,
    scope: Scope,
    pub fn durable(self: Probe, store: *store_mod.Store) !void {
        try EvidenceMethods.noteStandingProbe(store, self.tag, self.scope);
    }
};

pub fn Methods(comptime Manager: type) type {
    return struct {
        const Check = standing_check.Methods(Manager);

        // Does:  Runs one step of a family's queued work: true when it did one, false when it has none or waits for the ignore list.
        // Holds: A cursor moves past a page only after its batch and transaction committed, so a refused page is read again.
        pub fn standingFamilyStep(self: *Manager, index: usize, now_us: i64, authority: @import("effect_runtime.zig").RetirementAuthority) !bool {
            const state = &self.standing_state;
            if (state.families[index].work == null) return false;
            const work = &state.families[index].work.?;
            const tag = families[index];
            switch (work.phase) {
                .flush_host => {
                    const change = standing.Change{ .set = standing.setIndex(tag, 0), .op = .flush };
                    if (!try self.runStanding(change, Flushed{ .tag = tag })) return true;
                    work.phase = .fill_host;
                },
                .fill_host => {
                    const page = try WalkMethods.standingWalkPage(self.store, standing_check.setKind(tag).?, work.after, work.last, self.standing_scopes, !self.upgrade_carry);
                    if (page.kept != 0) {
                        const scopes = self.standing_scopes[0..page.kept];
                        const change = standing.Change{ .set = standing.setIndex(tag, 0), .op = .add, .elements = scopes };
                        if (!try self.runStanding(change, Probe{ .tag = tag, .scope = scopes[0] })) return true;
                        work.last = scopes[scopes.len - 1];
                        work.emitted += page.kept;
                    }
                    work.after = page.next;
                    if (!page.done) return true;
                    if (comptime build_options.diag) {
                        if (tag == .hosts4 and work.reload == .stale) diag_mod.stopPoint(.standing_reload_applied);
                    }
                    try self.store.beginWrite();
                    errdefer self.store.rollback();
                    try EvidenceMethods.standingLoaded(self.store, tag, now_us);
                    try self.store.commitTransaction();
                    try Check.finishWork(self, index, now_us);
                    state.families[index].work = null;
                },
                .flush_idle => {
                    const row = (try EvidenceMethods.readStandingEvidence(self.store))[index];
                    work.gen = row.wanted_gen;
                    work.slot = 1 - row.live_slot;
                    work.version = state.ignore_version;
                    if (standing_check.setKind(tag) != null) work.through = try WalkMethods.standingPlacedThrough(self.store);
                    const change = standing.Change{ .set = standing.setIndex(tag, work.slot), .op = .flush };
                    if (!try self.runStanding(change, null)) return true;
                    // Why: A write committed after the start check can raise wanted_gen, and its build is owed whatever the check found.
                    if (work.flush_only and row.wanted_gen == row.built_gen) {
                        state.families[index].work = null;
                        return true;
                    }
                    work.phase = .fill;
                },
                .fill => if (standing_check.setKind(tag)) |kind| {
                    const page = try WalkMethods.standingWalkPage(self.store, kind, work.after, work.last, self.standing_scopes, true);
                    if (page.kept != 0 and authority == .withdraw_only) return error.EffectReconciliationRequired;
                    if (!try fillPage(self, index, page.kept)) return true;
                    work.after = page.next;
                    if (page.done) try finishBuild(self, index, now_us);
                } else {
                    if (!state.ignore_ready) return false;
                    if (work.version != state.ignore_version) {
                        Check.queueWork(self, index, work.reload, false);
                        return true;
                    }
                    const list = state.ignore.family(standing_check.isV6(tag));
                    const count = @min(list.len - work.index, self.standing_scopes.len);
                    for (list[work.index..][0..count], self.standing_scopes[0..count]) |item, *scope| scope.* = Scope.fromEntry(item.entry);
                    if (!try fillPage(self, index, count)) return true;
                    work.index += count;
                    if (work.index == list.len) try finishBuild(self, index, now_us);
                },
                .flush_other => {
                    const change = standing.Change{ .set = standing.setIndex(tag, 1 - work.slot), .op = .flush };
                    const started_ns = if (comptime build_options.diag) self.monotonic(self.monotonic_context) else {};
                    if (!try self.runStanding(change, null)) return true;
                    if (comptime build_options.diag) if (standing_check.setKind(tag) != null) if (started_ns) |at| if (self.monotonic(self.monotonic_context)) |now|
                        diag_mod.gauge(.standing_flush_ms, (now -| at) / std.time.ns_per_ms);
                    const rows = try EvidenceMethods.readStandingEvidence(self.store);
                    if (rows[index].wanted_gen > work.gen) {
                        Check.queueWork(self, index, null, false);
                    } else state.families[index].work = null;
                },
            }
            return true;
        }

        // Does:  Adds the first count scopes of the scope buffer to the idle slot of a build; false when the kernel refused them.
        fn fillPage(self: *Manager, index: usize, count: usize) !bool {
            const work = &self.standing_state.families[index].work.?;
            if (count == 0) return true;
            const scopes = self.standing_scopes[0..count];
            const change = standing.Change{ .set = standing.setIndex(families[index], work.slot), .op = .add, .elements = scopes };
            if (!try self.runStanding(change, null)) return false;
            if (work.first == null) work.first = scopes[0];
            work.last = scopes[count - 1];
            work.emitted += count;
            return true;
        }

        // Does:  Makes a build's slot live: generation, slot, probe and times in one transaction with the ranges it publishes.
        fn finishBuild(self: *Manager, index: usize, now_us: i64) !void {
            const work = &self.standing_state.families[index].work.?;
            const tag = families[index];
            try self.store.beginWrite();
            errdefer self.store.rollback();
            try EvidenceMethods.standingBuilt(self.store, tag, work.gen, work.slot, work.first, now_us);
            var promoted = false;
            if (!self.upgrade_carry) if (standing_check.setKind(tag)) |kind| {
                try WalkMethods.publishBuiltRanges(self.store, kind, work.through, now_us);
                promoted = try self.store.publishPromotedRanges(kind, work.through, now_us);
            };
            try self.store.commitEffectTransaction(promoted);
            if (comptime build_options.diag) if (promoted) diag_mod.stopPoint(.promote_settled);
            // Why: The slot live until now is the one the next step flushes, so its last known size is that flush's element count.
            if (comptime build_options.diag) if (standing_check.setKind(tag) != null) if (self.standing_state.families[index].slot_elements) |held|
                diag_mod.gauge(.standing_flush_elements, held);
            try Check.finishWork(self, index, now_us);
            work.reload = null;
            work.phase = .flush_other;
        }

        // Does:  Adds back hosts a foreign event deleted, those an in-force membership still holds; true when it sent a batch.
        pub fn standingReadd(self: *Manager) !bool {
            const state = &self.standing_state;
            if (state.readd_count == 0) return false;
            const held = state.readd_count;
            var kept: usize = 0;
            for (state.readd[0..held]) |scope| if (try WalkMethods.standingInForce(self.store, scope)) {
                self.standing_scopes[kept] = scope;
                kept += 1;
            };
            if (kept != 0) {
                const scopes = self.standing_scopes[0..kept];
                const change = standing.Change{ .set = standing.setIndex(state.readd_family, 0), .op = .add, .elements = scopes };
                if (!try self.runStanding(change, Probe{ .tag = state.readd_family, .scope = scopes[0] })) return true;
            }
            // Why: Events drained during the batch may have queued more hosts behind the ones it added.
            std.mem.copyForwards(Scope, state.readd[0 .. state.readd_count - held], state.readd[held..state.readd_count]);
            state.readd_count -= held;
            return true;
        }
    };
}
