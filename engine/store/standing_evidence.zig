// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads and writes the standing_evidence rows: each content set's generations, live slot, probe and times, and row 7's token.
// Holds: A stored row decodes to its own family's probe, a slot of 0 or 1 and a non-zero token epoch, or is refused as InvalidEffect.

const std = @import("std");
const store = @import("store.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const marker = @import("../ban/marker.zig");
const Error = store.Error;
const Scope = ban_scope.Scope;
const StandingSet = placement.StandingSet;

// Does:  One content set family's row: the generations of a range or ignore family, its live slot, probe and times.
pub const Evidence = struct {
    wanted_gen: i64,
    built_gen: i64,
    live_slot: u1,
    probe: ?Scope,
    loaded_us: ?i64,
    confirmed_us: ?i64,
};

// Does:  The six content set families in set_id order, rows 1 to 6.
pub const families = [_]StandingSet{ .hosts4, .hosts6, .ranges4, .ranges6, .ignore4, .ignore6 };

// Does:  Tells whether a stored probe can be an element of the family: its address family, and a host for a host set.
fn probeFits(tag: StandingSet, scope: Scope) bool {
    const v6 = scope.set == .ipv6_host or scope.set == .ipv6_range;
    return switch (tag) {
        .hosts4 => scope.set == .ipv4_host,
        .hosts6 => scope.set == .ipv6_host,
        .ranges4 => scope.set == .ipv4_range,
        .ranges6 => scope.set == .ipv6_range,
        .ignore4 => !v6,
        .ignore6 => v6,
        .marker => false,
    };
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Reads the stored marker token, the token of the last standing batch this state file made durable.
        pub fn readStandingToken(self: *Store) Error!marker.Token {
            var row = try self.statement("SELECT probe FROM standing_evidence WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(StandingSet.marker));
            if (!try row.row()) return error.InvalidEffect;
            const scope = Scope.decode(try row.bytes(0)) catch return error.InvalidEffect;
            if (scope.set != .ipv6_host or std.mem.allEqual(u8, scope.addr[0..8], 0)) return error.InvalidEffect;
            try row.done();
            return scope.addr;
        }

        // Does:  Stores the token a standing batch left in the marker set.
        // Holds: Runs inside the caller's write transaction, so the token commits with what its batch made durable or not at all.
        pub fn storeStandingToken(self: *Store, token: marker.Token) Error!void {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE standing_evidence SET probe=?2 WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(StandingSet.marker));
            try row.blob(2, (Scope{ .set = .ipv6_host, .addr = token, .prefix = 128 }).encode(&encoded));
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
        }

        // Does:  Stores a token the kernel already holds in its own transaction: a successor found at start or a repaired marker.
        pub fn storeStandingTokenNow(self: *Store, token: marker.Token) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            try storeStandingToken(self, token);
            try self.commitTransaction();
        }

        // Does:  Reads rows 1 to 6 in set_id order.
        pub fn readStandingEvidence(self: *Store) Error![families.len]Evidence {
            var row = try self.statement("SELECT set_id,wanted_gen,built_gen,live_slot,probe,loaded_us,confirmed_us FROM standing_evidence WHERE set_id BETWEEN 1 AND 6 ORDER BY set_id;");
            defer row.deinit();
            var out: [families.len]Evidence = undefined;
            for (&out, families) |*item, tag| {
                if (!try row.row() or try row.signed(0) != @backingInt(tag)) return error.InvalidEffect;
                const slot = try row.signed(3);
                if (slot != 0 and slot != 1) return error.InvalidEffect;
                const raw = try row.boundedBytes(4, 18);
                const probe = if (raw.len == 0) null else Scope.decode(raw) catch return error.InvalidEffect;
                if (probe) |scope| if (!probeFits(tag, scope)) return error.InvalidEffect;
                item.* = .{
                    .wanted_gen = try row.signed(1),
                    .built_gen = try row.signed(2),
                    .live_slot = @intCast(slot),
                    .probe = probe,
                    .loaded_us = try row.optionalSigned(5),
                    .confirmed_us = try row.optionalSigned(6),
                };
            }
            try row.done();
            return out;
        }

        // Does:  Stale evidence: every content set unconfirmed and a new token stored, before the marker set is given that token.
        pub fn restartStandingEpoch(self: *Store, token: marker.Token) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            try self.exec("UPDATE standing_evidence SET confirmed_us=NULL WHERE set_id BETWEEN 1 AND 6;");
            try storeStandingToken(self, token);
            try self.commitTransaction();
        }

        // Does:  Marks one content set unconfirmed in its own transaction, the first step of its reload.
        pub fn unconfirmStanding(self: *Store, tag: StandingSet) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            var row = try self.statement("UPDATE standing_evidence SET confirmed_us=NULL WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(tag));
            try row.done();
            try self.commitTransaction();
        }

        // Does:  Gives a set the scope of an acknowledged add as its probe when it has none.
        // Holds: Runs inside the caller's write transaction, the one after the batch that added the scope.
        pub fn noteStandingProbe(self: *Store, tag: StandingSet, scope: Scope) Error!void {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE standing_evidence SET probe=?2 WHERE set_id=?1 AND probe IS NULL;");
            defer row.deinit();
            try row.int(1, @backingInt(tag));
            try row.blob(2, scope.encode(&encoded));
            try row.done();
        }

        // Does:  Clears a host set's probe after the batch that flushed the set; it is not confirmed until its fill ends.
        // Holds: Runs inside the caller's write transaction.
        pub fn standingFlushed(self: *Store, tag: StandingSet) Error!void {
            var row = try self.statement("UPDATE standing_evidence SET probe=NULL,confirmed_us=NULL WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(tag));
            try row.done();
        }

        // Does:  Records a host set's fill as finished: loaded and confirmed now.
        // Holds: Runs inside the caller's write transaction.
        pub fn standingLoaded(self: *Store, tag: StandingSet, now_us: i64) Error!void {
            var row = try self.statement("UPDATE standing_evidence SET loaded_us=?2,confirmed_us=?2 WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(tag));
            try row.int(2, now_us);
            try row.done();
        }

        // Does:  Records a finished build: the generation it was built from, its slot now live, its first range as probe, now.
        // Holds: Runs inside the caller's write transaction, after every add of the build was acknowledged.
        pub fn standingBuilt(self: *Store, tag: StandingSet, gen: i64, slot: u1, probe: ?Scope, now_us: i64) Error!void {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE standing_evidence SET built_gen=?2,live_slot=?3,probe=?4,loaded_us=?5,confirmed_us=?5 WHERE set_id=?1;");
            defer row.deinit();
            try row.int(1, @backingInt(tag));
            try row.int(2, gen);
            try row.int(3, slot);
            if (probe) |scope| try row.blob(4, scope.encode(&encoded));
            try row.int(5, now_us);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
        }
    };
}
