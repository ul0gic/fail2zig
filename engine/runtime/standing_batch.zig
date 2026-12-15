// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Sends standing batches through the effect runtime's inspector and picks each turn's one standing batch in the work order.
// Holds: A token is stored only after the kernel acknowledged its batch, in the one write transaction that follows that batch.

const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const firewall = @import("../firewall/inspection.zig");
const marker = @import("../ban/marker.zig");
const placement = @import("../ban/placement.zig");
const store_mod = @import("../store/store.zig");
const standing_check = @import("standing_check.zig");
const standing_build = @import("standing_build.zig");
const evidence = @import("../store/standing_evidence.zig");
const EvidenceMethods = evidence.Methods(store_mod.Store);
const Single = store_mod.Store.standing_work.Single;
const StandingSet = placement.StandingSet;
const families = standing_check.families;

// Does:  The durable step of a publish batch: its placements marked standing.
const Publish = struct {
    items: []const Single,
    now_us: i64,
    pub fn durable(self: Publish, store: *store_mod.Store) !void {
        try store.publishStanding(self.items, self.now_us);
    }
};

// Does:  The durable step of a retire batch: its placements closed.
const Close = struct {
    items: []const Single,
    now_us: i64,
    pub fn durable(self: Close, store: *store_mod.Store) !void {
        try store.closeStanding(self.items, self.now_us);
    }
};

fn hostSet(single: Single) usize {
    return if (single.scope.set == .ipv6_host) firewall.standing.hosts6_set else firewall.standing.hosts4_set;
}

pub fn Methods(comptime Manager: type) type {
    return struct {
        const Check = standing_check.Methods(Manager);
        const Build = standing_build.Methods(Manager);
        const ListSteps = @import("list_steps.zig").Methods(Manager);

        // Does:  Sends one standing batch, drains its echoes, then commits its token and work's durable step (null for none) together.
        // Holds: A refused batch changes no cursor: it returns false, leaves the set unconfirmed and stops standing work until a check.
        pub fn runStanding(self: *Manager, change: firewall.standing.Change, work: anytype) !bool {
            const next = try marker.successor(self.standing_token);
            {
                const diag_span = if (comptime build_options.diag) diag_mod.enter(.standing_batch) else {};
                defer if (comptime build_options.diag) diag_mod.leave(diag_span);
                self.inspector.standingBatch(change, self.standing_token, next) catch |failure| {
                    try Check.standingRefused(self, change.set, failure, next);
                    return false;
                };
            }
            self.standing_token = next;
            if (comptime build_options.diag) {
                diag_mod.count(.standing_batch_elements, change.elements.len);
                if (self.inspector.eventQueue()) |queue| diag_mod.limit(.event_buffer, queue.queued, queue.capacity);
            }
            self.drainEvents();
            try self.store.beginWrite();
            errdefer self.store.rollback();
            try self.store.storeStandingToken(next);
            if (@TypeOf(work) != @TypeOf(null)) try work.durable(self.store);
            try self.store.commitEffectTransaction(self.store.noted_count != 0 or self.store.noted_ambiguous);
            return true;
        }

        // Does:  Runs the check when one is owed, else one standing batch from the first kind of work that has one; false with none.
        // Holds: Ignore builds, single publishes, reloads, list publishes, range builds and retires run in that order, one batch a turn.
        pub fn standingStep(self: *Manager) !bool {
            if (!self.inspector.standing_available or !self.admitted or self.withdrawn or self.stopping) return false;
            if (self.readback_wait != 0 or self.store.reopen_required) return false;
            const now_us = (try self.clock()).prepared_us;
            const state = &self.standing_state;
            if (try checkStanding(self, now_us)) return true;
            if (state.blocked) return false;
            try raiseWanted(self);
            if (try ignoreStep(self, now_us)) return true;
            if (try publishStep(self, now_us)) return true;
            if (try Build.standingReadd(self)) return true;
            for (families, state.families, 0..) |tag, family, index| if (tag != .ignore4 and tag != .ignore6) {
                const work = family.work orelse continue;
                if (!standing_check.isHost(tag) and work.reload == null) continue;
                if (try Build.standingFamilyStep(self, index, now_us, .enforcing)) return true;
            };
            if (try ListSteps.listPublishStep(self, now_us)) return true;
            for (families, 0..) |tag, index| if (tag == .ranges4 or tag == .ranges6) {
                if (try Build.standingFamilyStep(self, index, now_us, .enforcing)) return true;
            };
            if (try retireStep(self, now_us)) return true;
            return ListSteps.listRetireStep(self, now_us);
        }

        // Does:  Raises wanted_gen of the families a foreign event or the ignore list marked, then queues a build where a raise has none.
        // Holds: After any raise, each range or ignore family with no work and wanted_gen above built_gen has a build queued.
        fn raiseWanted(self: *Manager) !void {
            const state = &self.standing_state;
            var tags: [families.len]StandingSet = undefined;
            var count: usize = 0;
            for (families, state.raise) |tag, raise| if (raise) {
                tags[count] = tag;
                count += 1;
            };
            if (count != 0) {
                try self.store.beginWrite();
                errdefer self.store.rollback();
                for (tags[0..count]) |tag| try self.store.raiseWantedGen(tag);
                try self.store.commitTransaction();
                state.raise = @splat(false);
            }
            if (!self.store.standing.raised) return;
            const rows = try EvidenceMethods.readStandingEvidence(self.store);
            self.store.standing.raised = false;
            for (families, state.families, rows, 0..) |tag, family, row, index| {
                if (family.work == null and !standing_check.isHost(tag) and row.wanted_gen > row.built_gen) Check.queueWork(self, index, null, false);
            }
        }

        fn publishStep(self: *Manager, now_us: i64) !bool {
            const after = self.standing_publish orelse return false;
            const page = try self.store.standingPublishPage(after, self.standing_rows);
            const items = self.standing_rows[0..page.kept];
            if (items.len != 0) {
                for (items, self.standing_scopes[0..items.len]) |item, *scope| scope.* = item.scope;
                const change = firewall.standing.Change{ .set = hostSet(items[0]), .op = .add, .elements = self.standing_scopes[0..items.len] };
                if (!try self.runStanding(change, Publish{ .items = items, .now_us = now_us })) return true;
                if (comptime build_options.diag) for (items) |item| if (item.promoted) {
                    diag_mod.stopPoint(.promote_settled);
                    break;
                };
            }
            self.standing_publish = page.next;
            return true;
        }

        fn ignoreStep(self: *Manager, now_us: i64) !bool {
            for (families, 0..) |tag, index| if (tag == .ignore4 or tag == .ignore6) {
                if (try Build.standingFamilyStep(self, index, now_us, .enforcing)) return true;
            };
            return false;
        }

        fn checkStanding(self: *Manager, now_us: i64) !bool {
            const state = &self.standing_state;
            if (state.admissions != self.inspector.standing_admissions) state.restart(self.inspector.standing_admissions);
            if (!state.first and !state.check_due and self.last_readback_ns == state.checked_readback) return false;
            try Check.standingCheck(self, now_us);
            return true;
        }

        // Holds: A range closes only after its replacement is live and the old slot has been flushed.
        pub fn retireJailStanding(self: *Manager, items: []const Single, now_us: i64, authority: @import("effect_runtime.zig").RetirementAuthority) !void {
            if (!self.inspector.standing_available) return error.StandingUnavailable;
            const checked = try checkStanding(self, now_us);
            if (self.standing_state.blocked) return error.EffectBackendUncertain;
            if (checked) return;
            if (store_mod.ban_records.rangeSet(items[0].scope)) |tag| {
                try raiseWanted(self);
                if (authority == .enforcing and try ignoreStep(self, now_us)) return;
                if (try Build.standingFamilyStep(self, standing_check.familyIndex(tag), now_us, authority)) return;
            }
            if (!try closeRetiring(self, items, now_us)) return error.EffectBackendUncertain;
        }

        fn retireStep(self: *Manager, now_us: i64) !bool {
            const after = self.standing_retire orelse return false;
            const page = try self.store.retirementPage(after, self.standing_rows, .standing);
            if (try closeRetiring(self, self.standing_rows[0..page.kept], now_us)) self.standing_retire = page.next;
            return true;
        }

        fn closeRetiring(self: *Manager, items: []const Single, now_us: i64) !bool {
            var deletes: usize = 0;
            for (items) |item| if (item.delete) {
                self.standing_scopes[deletes] = item.scope;
                deletes += 1;
            };
            if (deletes != 0) {
                const change = firewall.standing.Change{ .set = hostSet(items[0]), .op = .delete, .elements = self.standing_scopes[0..deletes] };
                return self.runStanding(change, Close{ .items = items, .now_us = now_us });
            } else if (items.len != 0) {
                try self.store.closeStandingNow(items, now_us);
            }
            return true;
        }
    };
}
