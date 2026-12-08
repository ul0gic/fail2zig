// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Walks the membership key range of one standing set for a build or a fill, and publishes what a finished range build covers.
// Holds: A page reads at most examine_rows membership rows, hands each to the walk, and keeps no scope the last kept scope covers.

const std = @import("std");
const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;
const Scope = ban_scope.Scope;
const SetKind = ban_scope.SetKind;

// Does:  A walk's cursor: the membership key (scope bytes, placement id) last read; a lone set byte sorts before every key of its set.
pub const Key = struct {
    bytes: [18]u8 = @splat(0),
    len: u8 = 1,
    placement: i64 = 0,

    pub fn start(set: SetKind) Key {
        var key = Key{};
        key.bytes[0] = @backingInt(set);
        return key;
    }
    pub fn scope(self: *const Key) []const u8 {
        return self.bytes[0..self.len];
    }
};

// Does:  What a page kept, the key the next page reads after, and whether no row of the set is left past it.
pub const Walk = struct { kept: usize = 0, next: Key, done: bool = false };

// Does:  Tells whether the outer scope holds every address of the inner one: same family, no longer prefix, same network.
pub fn covers(outer: Scope, inner: Scope) bool {
    const outer_v4 = outer.set == .ipv4_host or outer.set == .ipv4_range;
    const inner_v4 = inner.set == .ipv4_host or inner.set == .ipv4_range;
    if (outer_v4 != inner_v4 or outer.prefix > inner.prefix) return false;
    const network = inner.containing(outer.prefix);
    return std.mem.eql(u8, &network.addr, &outer.addr);
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Reads one page of a set's key range after the cursor, keeping in-force scopes the last kept one does not cover.
        // Holds: The statement filters nothing, so every row it reads counts toward examine_rows whichever placement it belongs to.
        pub fn standingWalkPage(self: *Store, set: SetKind, after: Key, last: ?Scope, out: []Scope, include_pending: bool) Error!Walk {
            if (out.len == 0) return error.InvalidEffect;
            var walk = Walk{ .next = after };
            const end = [_]u8{@backingInt(set) + 1};
            var row = try self.statement("SELECT m.scope,m.placement,p.state FROM membership m LEFT JOIN placement p ON p.id=m.placement " ++
                "WHERE (m.scope,m.placement)>(?1,?2) AND m.scope<?3 ORDER BY m.scope,m.placement LIMIT ?4;");
            defer row.deinit();
            try row.blob(1, after.scope());
            try row.int(2, after.placement);
            try row.blob(3, &end);
            try row.int(4, limits.examine_rows);
            var held = last;
            var read: usize = 0;
            var full = false;
            while (try row.row()) {
                read += 1;
                const raw = try row.boundedBytes(0, 18);
                walk.next.len = @intCast(raw.len);
                @memcpy(walk.next.bytes[0..raw.len], raw);
                walk.next.placement = try row.signed(1);
                const state = try ban_records.decodeEnum(placement.State, try row.optionalSigned(2) orelse return error.InvalidEffect);
                if (state != .standing and !(include_pending and state == .standing_pending)) continue;
                const scope = Scope.decode(raw) catch return error.InvalidEffect;
                if (scope.set != set) return error.InvalidEffect;
                if (held) |prior| if (covers(prior, scope)) continue;
                out[walk.kept] = scope;
                walk.kept += 1;
                held = scope;
                if (walk.kept == out.len) {
                    full = true;
                    break;
                }
            }
            walk.done = !full and read < limits.examine_rows;
            if (comptime build_options.diag) if (set == .ipv4_range or set == .ipv6_range) diag.gauge(.standing_build_rows, read);
            return walk;
        }

        // Does:  Marks pending single ranges of the set standing once a build that started after them finished: ids up to through.
        // Holds: Runs inside the transaction of that build's last step; a promotion is left to the move, which ends its active claim.
        pub fn publishBuiltRanges(self: *Store, set: SetKind, through: i64, now_us: i64) Error!void {
            if (set != .ipv4_range and set != .ipv6_range) return error.InvalidEffect;
            const low = [_]u8{@backingInt(set)};
            const high = [_]u8{@backingInt(set) + 1};
            // Why: Single publishes are taken before range builds, so few placements are left in state 2 for this scan when a build ends.
            var row = try self.statement("UPDATE placement INDEXED BY placement_work SET state=3,confirmed_us=coalesce(confirmed_us,?2) " ++
                "WHERE state<>3 AND state=2 AND id<=?1 AND promoted_us IS NULL AND scope>=?3 AND scope<?4;");
            defer row.deinit();
            try row.int(1, through);
            try row.int(2, now_us);
            try row.blob(3, &low);
            try row.blob(4, &high);
            try row.done();
            self.ban_delta.pending -= @intCast(self.api.changes(self.db));
        }

        // Does:  The highest placement id written so far, 0 with none: a build publishes the ranges placed up to it.
        pub fn standingPlacedThrough(self: *Store) Error!i64 {
            return self.integer("SELECT coalesce(max(id),0) FROM placement;");
        }

        // Does:  Tells whether an in-force membership still holds the scope, so its element belongs in its host set.
        pub fn standingInForce(self: *Store, scope: Scope) Error!bool {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("SELECT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.state IN (2,3));");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            if (!try row.row()) return error.DatabaseFailure;
            const held = try row.signed(0) != 0;
            try row.done();
            return held;
        }
    };
}
