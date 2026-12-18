// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Applies kernel element, generation and table structure events to the held inventory and hands standing set events to the check.
// Holds: A generation gap, a lost event or a foreign change to the owned table marks events unhealthy until the next readback.

const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const firewall = @import("../firewall/inspection.zig");

pub fn Methods(comptime Manager: type) type {
    return struct {
        const StandingCheckMethods = @import("standing_check.zig").Methods(Manager);

        pub fn drainEvents(self: *Manager) void {
            if (!self.events_subscribed or self.inventory == null or !self.admitted) return;
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.events) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            const before = self.counters.events_applied;
            _ = self.inspector.drainEvents(.{ .context = self, .apply = applyKernelEvent }, 256) catch |failure| {
                if (failure == error.EventsLost) {
                    self.counters.events_dropped += 1;
                    if (comptime build_options.diag) diag_mod.count(.events_dropped, 1);
                    if (comptime build_options.diag) diag_mod.event(.events_overflowed, .{ .value = self.counters.events_dropped });
                }
                self.loseEvents();
                return;
            };
            // Why: A replacement can change a deadline without changing membership.
            if (self.counters.events_applied == before) return;
            const held = &self.inventory.?;
            self.validateInventory(&held.snapshot) catch {
                self.loseEvents();
                return;
            };
            _ = self.recount() catch {
                self.loseEvents();
                return;
            };
            self.status.ready = false;
            self.last_verified_ns = null;
        }
        pub fn discardEvents(self: *Manager) void {
            if (!self.events_subscribed) return;
            _ = self.inspector.drainEvents(.{ .context = self, .apply = ignoreKernelEvent }, 4096) catch {};
            self.last_generation = null;
        }
        pub fn loseEvents(self: *Manager) void {
            self.inventory_discontinuity +|= 1;
            self.events_healthy = false;
            self.status.ready = false;
        }
        fn ignoreKernelEvent(_: *anyopaque, _: firewall.nft.Event) firewall.Error!void {}
        fn applyKernelEvent(ctx: *anyopaque, event: firewall.nft.Event) firewall.Error!void {
            const self: *Manager = @ptrCast(@alignCast(ctx));
            if (comptime build_options.diag) diag_mod.count(.events_received, 1);
            switch (event) {
                .generation => |generation| {
                    // Why: nf_tables_commit raises generation id by one per commit (net/netfilter/nf_tables_api.c); a gap is lost events.
                    if (self.last_generation) |last| if (generation.id != last +% 1) self.loseEvents();
                    self.last_generation = generation.id;
                },
                .elements => |elements| {
                    // Why: Acknowledged batches are applied to the snapshot, so events from this process's netlink ports are skipped.
                    if (self.inspector.ownPort(elements.pid)) {
                        if (comptime build_options.diag) if (firewall.standing.byNft(elements.set) != null) diag_mod.count(.standing_echo_events, 1);
                        return;
                    }
                    if (self.inspector.ownedTable(elements.family, elements.table)) if (firewall.standing.byNft(elements.set)) |set| {
                        // Why: An added element is a foreign change the daemon cannot attribute, so the audit runs as for the active sets.
                        if (!elements.removed) self.loseEvents();
                        StandingCheckMethods.foreignStandingEvent(self, set, elements);
                        return;
                    };
                    const held = &(self.inventory orelse return);
                    const offset_ms = @divTrunc(self.wall(self.wall_context) - held.end_us, 1000);
                    const delta = try self.inspector.applyEvent(&held.snapshot, elements, offset_ms) orelse return;
                    const applied = delta.added + delta.replaced + delta.removed;
                    self.counters.events_applied += applied;
                    if (comptime build_options.diag) diag_mod.count(.events_applied, applied);
                },
                .structure => |structure| {
                    // Why: A foreign change to the owned table, chain, rules or sets carries no element events, so only an audit shows it.
                    if (!self.inspector.ownPort(structure.pid) and self.inspector.ownedTable(structure.family, structure.table)) self.loseEvents();
                },
                .other => {},
            }
        }
    };
}
