// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Places a jail's permanent banip entries as config standing placements, retires unlisted or dropped ones, counts a list's change.
// Holds: A listed entry the ceiling or capacity line keeps out is counted pending, never dropped; an unlisted one retires in one commit.

const std = @import("std");
const store = @import("store.zig");
const budget = @import("budget.zig");
const ban_records = @import("ban_records.zig");
const ban_origins = @import("ban_origins.zig");
const ban_origin = @import("../effect/ban_origin.zig");
const placement = @import("../ban/placement.zig");
const detection = @import("../detect/detection_record.zig");
const Error = store.Error;
const Scope = ban_records.Scope;
const BanListChange = ban_origins.BanListChange;
const BanListError = ban_origins.BanListError;

// Does:  What a jail's permanent banip list would change in the standing entries held: placements added and retired.
pub const Delta = struct { added: u32 = 0, retired: u32 = 0 };

// Does:  A scope with its encoded key, so a sorted list of them is searched in the order the stored scope key sorts in.
const Keyed = struct {
    scope: Scope,
    id: i64 = 0,
    // Does:  A held placement not yet published, in state standing_pending.
    pending: bool = false,
    bytes: [18]u8,
    len: u8,

    fn of(scope: Scope, id: i64, pending: bool) Keyed {
        var out = Keyed{ .scope = scope, .id = id, .pending = pending, .bytes = undefined, .len = 0 };
        out.len = @intCast(scope.encode(&out.bytes).len);
        return out;
    }
};

fn keyedLess(_: void, a: Keyed, b: Keyed) bool {
    return std.mem.order(u8, a.bytes[0..a.len], b.bytes[0..b.len]) == .lt;
}

fn keyedOrder(target: Keyed, item: Keyed) std.math.Order {
    return std.mem.order(u8, target.bytes[0..target.len], item.bytes[0..item.len]);
}

fn listedIn(sorted: []const Keyed, item: Keyed) bool {
    return std.sort.binarySearch(Keyed, sorted, item, keyedOrder) != null;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Makes the jail's config standing placements match its permanent banip entries: places listed ones, retires unlisted ones.
        // Holds: The ceiling is read before each placement, so the entries this pass places never take the count past it.
        pub fn applyStandingBanList(self: *Store, jail: []const u8, entries: []const ban_origin.BanListEntry, ceiling: u64, now_us: i64) BanListError!BanListChange {
            _ = detection.Name.init(jail) catch return error.InvalidBanListEntry;
            const wanted = try listedScopes(self, jail, entries);
            defer self.allocator.free(wanted);
            try self.beginWrite();
            errdefer self.rollback();
            const placer = try self.placerId(.jail, jail);
            const held = try heldPlacements(self, placer);
            defer self.allocator.free(held);
            var change = BanListChange{};
            var ranges: [2]bool = .{ false, false };
            for (held) |item| {
                if (listedIn(wanted, item)) {
                    change.unchanged += 1;
                    continue;
                }
                try retireStandingTx(self, item, .config_removed, now_us);
                if (ban_records.rangeSet(item.scope)) |set| ranges[@intFromBool(set == .ranges6)] = true;
                change.lifted += 1;
            }
            for (wanted) |item| {
                if (listedIn(held, item)) continue;
                const count = self.currentBanCounts().standing;
                if (count < 0) return error.InvalidEffect;
                if (@as(u64, @intCast(count)) >= ceiling) {
                    change.pending += 1;
                    continue;
                }
                self.admitIntake(budget.ban_pages) catch |failure| switch (failure) {
                    error.StorageCapacity => {
                        change.pending += 1;
                        continue;
                    },
                    else => return failure,
                };
                _ = try self.placeStanding(.{ .origin = .config, .placer = placer, .scope = item.scope }, now_us);
                change.added += 1;
            }
            if (ranges[0]) try self.raiseWantedGen(.ranges4);
            if (ranges[1]) try self.raiseWantedGen(.ranges6);
            if (change.added == 0 and change.lifted == 0) {
                self.rollback();
                return change;
            }
            try self.commitTransaction();
            return change;
        }

        // Does:  Counts the standing entries the jail's permanent banip entries would add and the config placements they would retire.
        // Holds: Reads only, in one read transaction, so a reload weighs the list against one committed state.
        pub fn configStandingDelta(self: *Store, jail: []const u8, entries: []const ban_origin.BanListEntry) BanListError!Delta {
            _ = detection.Name.init(jail) catch return error.InvalidBanListEntry;
            const wanted = try listedScopes(self, jail, entries);
            defer self.allocator.free(wanted);
            try self.beginRead();
            errdefer self.rollback();
            const placer = placer: {
                var row = try self.statement("SELECT id FROM placer WHERE kind=1 AND name=?1;");
                defer row.deinit();
                try row.text(1, jail);
                if (!try row.row()) break :placer null;
                break :placer try row.signed(0);
            };
            const held: []Keyed = if (placer) |id| try heldPlacements(self, id) else &.{};
            defer if (placer != null) self.allocator.free(held);
            try self.commitTransaction();
            var delta = Delta{};
            for (held) |item| delta.retired += @intFromBool(!listedIn(wanted, item));
            for (wanted) |item| delta.added += @intFromBool(!listedIn(held, item));
            return delta;
        }

        // Does:  Retires up to max_rows of a removed or disabled jail's config standing placements with the given end; returns how many.
        // Holds: Runs inside the caller's write transaction; fewer than max_rows retired means the jail holds no config standing placement.
        pub fn retireJailConfigStandingTx(self: *Store, jail: []const u8, reason: placement.EndReason, max_rows: u8, now_us: i64) Error!u32 {
            const placer = placer: {
                var row = try self.statement("SELECT id FROM placer WHERE kind=1 AND name=?1;");
                defer row.deinit();
                try row.text(1, jail);
                if (!try row.row()) return 0;
                break :placer try row.signed(0);
            };
            var held: [64]Keyed = undefined;
            var count: usize = 0;
            {
                var row = try self.statement("SELECT id,scope,state FROM placement INDEXED BY placement_config WHERE origin=3 AND placer=?1 AND state IN (2,3) AND scope IS NOT NULL ORDER BY id LIMIT ?2;");
                defer row.deinit();
                try row.int(1, placer);
                try row.int(2, @min(max_rows, held.len));
                while (try row.row()) {
                    const scope = Scope.decode(try row.boundedBytes(1, 18)) catch return error.InvalidEffect;
                    const state = try ban_records.decodeEnum(placement.State, try row.signed(2));
                    held[count] = Keyed.of(scope, try row.signed(0), state == .standing_pending);
                    count += 1;
                }
            }
            var ranges: [2]bool = .{ false, false };
            for (held[0..count]) |item| {
                try retireStandingTx(self, item, reason, now_us);
                if (ban_records.rangeSet(item.scope)) |set| ranges[@intFromBool(set == .ranges6)] = true;
            }
            if (ranges[0]) try self.raiseWantedGen(.ranges4);
            if (ranges[1]) try self.raiseWantedGen(.ranges6);
            return @intCast(count);
        }

        // Does:  Returns the distinct scopes of the jail's permanent entries, sorted by key; a timed entry or another jail's is refused.
        fn listedScopes(self: *Store, jail: []const u8, entries: []const ban_origin.BanListEntry) BanListError![]Keyed {
            const listed = try self.allocator.alloc(Keyed, entries.len);
            errdefer self.allocator.free(listed);
            for (entries, listed) |item, *out| {
                if (!std.mem.eql(u8, item.jail, jail) or item.duration_s != null) return error.InvalidBanListEntry;
                out.* = Keyed.of(Scope.fromEntry(item.entry).containing(item.entry.prefix), 0, false);
            }
            std.mem.sort(Keyed, listed, {}, keyedLess);
            var distinct: usize = 0;
            for (listed) |item| {
                if (distinct != 0 and keyedOrder(listed[distinct - 1], item) == .eq) continue;
                listed[distinct] = item;
                distinct += 1;
            }
            return self.allocator.realloc(listed, distinct);
        }

        // Does:  Reads the placer's config standing placements, pending or in force, sorted by scope key.
        // Holds: Runs inside the caller's transaction; a stored scope that does not decode is refused as a malformed effect.
        fn heldPlacements(self: *Store, placer: i64) Error![]Keyed {
            var held = std.ArrayListUnmanaged(Keyed).empty;
            errdefer held.deinit(self.allocator);
            {
                var row = try self.statement("SELECT id,scope,state FROM placement WHERE origin=3 AND placer=?1 AND state IN (2,3) AND scope IS NOT NULL ORDER BY id;");
                defer row.deinit();
                try row.int(1, placer);
                while (try row.row()) {
                    const scope = Scope.decode(try row.boundedBytes(1, 18)) catch return error.InvalidEffect;
                    const state = try ban_records.decodeEnum(placement.State, try row.signed(2));
                    try held.append(self.allocator, Keyed.of(scope, try row.signed(0), state == .standing_pending));
                }
            }
            const out = try held.toOwnedSlice(self.allocator);
            std.mem.sort(Keyed, out, {}, keyedLess);
            return out;
        }

        // Does:  Moves one standing placement, not a promotion, to retiring with its end and takes it from the standing counts.
        // Holds: Runs inside the caller's write transaction; the caller raises the range family's wanted_gen once for the page.
        fn retireStandingTx(self: *Store, item: Keyed, reason: placement.EndReason, now_us: i64) Error!void {
            var row = try self.statement("UPDATE placement SET state=5,ended_us=?2,end_reason=?3 WHERE id=?1 AND state=?4 AND promoted_us IS NULL;");
            defer row.deinit();
            try row.int(1, item.id);
            try row.int(2, now_us);
            try row.int(3, @backingInt(reason));
            try row.int(4, @backingInt(if (item.pending) placement.State.standing_pending else placement.State.standing));
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            self.ban_delta.addSingles(item.scope, -1, if (item.pending) -1 else 0);
        }
    };
}
