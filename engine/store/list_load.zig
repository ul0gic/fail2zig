// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes a list load's durable steps: the loading edition at begin, one chunk's rows, the commit's switch, an abandon, a removal.
// Holds: A loading edition's rows are in force nowhere; an edition comes into force only in the commit, which retires the one it replaces.

const std = @import("std");
const store = @import("store.zig");
const budget = @import("budget.zig");
const ban_records = @import("ban_records.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;
const Scope = ban_records.Scope;
const SetKind = @import("../ban/scope.zig").SetKind;

// Does:  The bit of a content set in an edition's content_sets mask: a scope's set byte is its standing set id, bit 0 for set 1.
pub fn setBit(kind: SetKind) u4 {
    return @as(u4, 1) << @intCast(@backingInt(kind) - 1);
}

// Does:  One open edition of a list as the load and removal rules weigh it.
pub const Edition = struct { id: i64, state: placement.State, entries: u64, placed_us: i64 };

// Does:  A begun load: the loading edition's placement id, which is the load_id, and its list's placer.
pub const Begun = struct { load_id: i64, placer: i64 };

// Does:  What a commit replaced: the editions it retired and their entries.
pub const Commit = struct { replaced: u64 = 0, replaced_entries: u64 = 0 };

// Does:  A loading edition found at start, with what its journal line and audit record name.
pub const Loading = struct {
    id: i64,
    placer: i64,
    entries: u64,
    placed_us: i64,
    uid: ?i64,
    digest: ?[32]u8,
    name: [limits.list_name_bytes]u8 = undefined,
    name_len: u8 = 0,

    pub fn listName(self: *const Loading) []const u8 {
        return self.name[0..self.name_len];
    }
};

fn entriesOf(value: i64) Error!u64 {
    return std.math.cast(u64, value) orelse error.InvalidEffect;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  The placer id of a list name; null when no list of that name was ever loaded.
        pub fn listPlacer(self: *Store, name: []const u8) Error!?i64 {
            var row = try self.statement("SELECT id FROM placer WHERE kind=?1 AND name=?2;");
            defer row.deinit();
            try row.int(1, @backingInt(placement.PlacerKind.list));
            try row.text(2, name);
            if (!try row.row()) return null;
            const id = try row.signed(0);
            try row.done();
            return id;
        }

        // Does:  How many lists other than the name hold an edition in force: the lists the list limit counts against a new one.
        pub fn otherListsHeld(self: *Store, name: []const u8) Error!u64 {
            var row = try self.statement("SELECT count(DISTINCT p.placer) FROM placement p INDEXED BY placement_list JOIN placer c ON c.id=p.placer " ++
                "WHERE p.origin=4 AND p.state IN (2,3) AND c.name<>?1;");
            defer row.deinit();
            try row.text(1, name);
            if (!try row.row()) return error.DatabaseFailure;
            const held = try entriesOf(try row.signed(0));
            try row.done();
            return held;
        }

        // Does:  The list's edition in force, published or still publishing; null when it has none.
        pub fn listInForce(self: *Store, placer: i64) Error!?Edition {
            var row = try self.statement("SELECT id,state,entries,placed_us FROM placement INDEXED BY placement_list " ++
                "WHERE origin=4 AND placer=?1 AND state IN (2,3) ORDER BY id DESC LIMIT 1;");
            defer row.deinit();
            try row.int(1, placer);
            if (!try row.row()) return null;
            const edition = Edition{
                .id = try row.signed(0),
                .state = try ban_records.decodeEnum(placement.State, try row.signed(1)),
                .entries = try entriesOf(try row.signed(2)),
                .placed_us = try row.signed(3),
            };
            try row.done();
            return edition;
        }

        // Does:  Writes the loading edition of a begin, an intake write sized for every row it declares; its declared entries count held.
        // Holds: The write is refused with StorageCapacity before any row is written when the declared rows do not fit as intake.
        pub fn beginListLoad(self: *Store, name: []const u8, declared: u64, digest: [32]u8, uid: u32, now_us: i64) Error!Begun {
            if (declared == 0 or now_us < 0) return error.InvalidEffect;
            try self.beginIntakeWrite(budget.listPages(declared));
            errdefer self.rollback();
            const placer = try self.placerId(.list, name);
            var row = try self.statement("INSERT INTO placement(state,origin,placer,scope,entries,strike,flags,placed_us,uid,digest) " ++
                "VALUES(4,4,?1,NULL,?2,0,0,?3,?4,?5) RETURNING id;");
            defer row.deinit();
            try row.int(1, placer);
            try row.int(2, std.math.cast(i64, declared) orelse return error.InvalidEffect);
            try row.int(3, now_us);
            try row.int(4, uid);
            try row.blob(5, &digest);
            if (!try row.row()) return error.DatabaseFailure;
            const id = try row.signed(0);
            try row.done();
            self.ban_delta.standing += @intCast(declared);
            try self.commitTransaction();
            return .{ .load_id = id, .placer = placer };
        }

        // Does:  Stages one chunk's scopes as membership rows of the loading edition in one intake write; returns the rows it added.
        // Holds: An entry already staged by this edition adds no row, so the edition's rows are its distinct entries.
        pub fn stageListChunk(self: *Store, edition: i64, scopes: []const Scope) Error!u64 {
            if (scopes.len == 0) return 0;
            try self.beginIntakeWrite(budget.listPages(scopes.len));
            errdefer self.rollback();
            var added: u64 = 0;
            var row = try self.statement("INSERT INTO membership(scope,placement) VALUES(?1,?2) ON CONFLICT DO NOTHING;");
            defer row.deinit();
            for (scopes) |scope| {
                var encoded: [18]u8 = undefined;
                try row.blob(1, scope.encode(&encoded));
                try row.int(2, edition);
                try row.done();
                added += @intCast(self.api.changes(self.db));
                try row.reset();
            }
            try self.commitTransaction();
            return added;
        }

        // Does:  Commits a load: the edition it replaces retires as replaced, the loading edition comes into force with entries and sets.
        // Holds: One transaction; each range family the new edition touches, and both when one is replaced, gains a wanted_gen.
        pub fn commitListLoad(self: *Store, edition: i64, placer: i64, staged: u64, sets: u4, now_us: i64) Error!Commit {
            if (staged == 0 or sets == 0) return error.InvalidEffect;
            const records = ban_records.Methods(Store);
            var ids = try records.coveredRows(self, .{ .loading = .{ .edition = edition, .sets = sets } });
            defer ids.deinit(self.allocator);
            try self.beginWrite();
            errdefer self.rollback();
            var commit = Commit{};
            while (try listInForce(self, placer)) |prior| {
                try retireEdition(self, prior, .replaced, now_us);
                commit.replaced += 1;
                commit.replaced_entries += prior.entries;
            }
            const declared = declared: {
                var row = try self.statement("SELECT entries FROM placement WHERE id=?1 AND placer=?2 AND origin=4 AND state=4;");
                defer row.deinit();
                try row.int(1, edition);
                try row.int(2, placer);
                if (!try row.row()) return error.InvalidEffect;
                const value = try entriesOf(try row.signed(0));
                try row.done();
                break :declared value;
            };
            {
                var row = try self.statement("UPDATE placement SET state=2,entries=?2,placed_us=?3,content_sets=?4 WHERE id=?1;");
                defer row.deinit();
                try row.int(1, edition);
                try row.int(2, @intCast(staged));
                try row.int(3, now_us);
                try row.int(4, sets);
                try row.done();
            }
            try records.clearCoveredRows(self, ids.items);
            self.ban_delta.standing += @as(i64, @intCast(staged)) - @as(i64, @intCast(declared));
            self.ban_delta.pending += 1;
            // Why: Replacing an edition rebuilds both range families, so what the kernel holds never rests on a stored content_sets mask.
            if (sets & setBit(.ipv4_range) != 0 or commit.replaced != 0) try self.raiseWantedGen(.ranges4);
            if (sets & setBit(.ipv6_range) != 0 or commit.replaced != 0) try self.raiseWantedGen(.ranges6);
            try self.commitTransaction();
            return commit;
        }

        // Does:  Retires a loading edition as abandoned, its declared entries no longer held; false when it was not loading.
        pub fn abandonListLoad(self: *Store, edition: i64, now_us: i64) Error!bool {
            try self.beginWrite();
            errdefer self.rollback();
            var row = try self.statement("UPDATE placement SET state=5,ended_us=?2,end_reason=?3 WHERE id=?1 AND state=4 RETURNING entries;");
            defer row.deinit();
            try row.int(1, edition);
            try row.int(2, now_us);
            try row.int(3, @backingInt(placement.EndReason.abandoned));
            if (!try row.row()) {
                self.rollback();
                return false;
            }
            const declared = try entriesOf(try row.signed(0));
            try row.done();
            self.ban_delta.standing -= @intCast(declared);
            try self.commitTransaction();
            return true;
        }

        // Does:  Retires the list's edition in force as removed; null when the list has none.
        // Holds: One transaction, which raises both range families whatever the edition's stored content_sets mask says.
        pub fn removeList(self: *Store, placer: i64, now_us: i64) Error!?Edition {
            try self.beginWrite();
            errdefer self.rollback();
            const edition = try listInForce(self, placer) orelse {
                self.rollback();
                return null;
            };
            try retireEdition(self, edition, .removed, now_us);
            try self.raiseWantedGen(.ranges4);
            try self.raiseWantedGen(.ranges6);
            try self.commitTransaction();
            return edition;
        }

        // Does:  Moves an edition in force to retiring with its end, taking its entries from those held.
        fn retireEdition(self: *Store, edition: Edition, reason: placement.EndReason, now_us: i64) Error!void {
            var row = try self.statement("UPDATE placement SET state=5,ended_us=?2,end_reason=?3 WHERE id=?1 AND state IN (2,3);");
            defer row.deinit();
            try row.int(1, edition.id);
            try row.int(2, now_us);
            try row.int(3, @backingInt(reason));
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            self.ban_delta.standing -= @intCast(edition.entries);
            if (edition.state == .standing_pending) self.ban_delta.pending -= 1;
        }

        // Does:  Reads the loading editions a start finds, at most out.len of them, with their list names.
        pub fn loadingEditions(self: *Store, out: []Loading) Error!usize {
            var row = try self.statement("SELECT p.id,p.placer,p.entries,p.placed_us,p.uid,p.digest,c.name FROM placement p INDEXED BY placement_list " ++
                "JOIN placer c ON c.id=p.placer WHERE p.origin=4 AND p.state=4 ORDER BY p.id LIMIT ?1;");
            defer row.deinit();
            try row.int(1, @intCast(out.len));
            var count: usize = 0;
            while (try row.row()) {
                var item = Loading{
                    .id = try row.signed(0),
                    .placer = try row.signed(1),
                    .entries = try entriesOf(try row.signed(2)),
                    .placed_us = try row.signed(3),
                    .uid = try row.optionalSigned(4),
                    .digest = null,
                };
                const digest = try row.boundedBytes(5, 32);
                if (digest.len != 0) {
                    if (digest.len != 32) return error.InvalidEffect;
                    item.digest = digest[0..32].*;
                }
                const name = try row.boundedBytes(6, item.name.len);
                @memcpy(item.name[0..name.len], name);
                item.name_len = @intCast(name.len);
                out[count] = item;
                count += 1;
            }
            return count;
        }
    };
}
