// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Walks a list edition's membership rows set by set for its publish and its retire, marks it published, and closes it.
// Holds: A page reads at most examine_rows membership rows and hands each to the walk, keeping only the edition's own rows.

const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const standing_work = @import("standing_work.zig");
const walk = @import("standing_build_walk.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;
const Scope = ban_scope.Scope;
const SetKind = ban_scope.SetKind;
const Single = standing_work.Single;
const Key = walk.Key;
const us_per_s: i64 = 1_000_000;

// Does:  What a page kept, the key the next page reads after, and whether no row of the set is left past it.
pub const Page = struct { kept: usize = 0, next: Key, done: bool = false };

// Does:  A list edition as its publish or retire step finds it: state, end reason, entries and its list's name.
pub const Edition = struct {
    id: i64,
    state: placement.State,
    end_reason: ?placement.EndReason,
    entries: u64,
    placed_us: i64,
    name: [limits.list_name_bytes]u8 = undefined,
    name_len: u8 = 0,

    pub fn listName(self: *const Edition) []const u8 {
        return self.name[0..self.name_len];
    }
};

pub fn Methods(comptime Store: type) type {
    return struct {
        const Walk = walk.Methods(Store);

        // Does:  The first list edition in the state, in id order; null when none is.
        pub fn firstEdition(self: *Store, state: placement.State) Error!?Edition {
            var row = try self.statement("SELECT p.id,p.state,p.end_reason,p.entries,p.placed_us,c.name FROM placement p INDEXED BY placement_list " ++
                "JOIN placer c ON c.id=p.placer WHERE p.origin=4 AND p.state=?1 ORDER BY p.id LIMIT 1;");
            defer row.deinit();
            try row.int(1, @backingInt(state));
            if (!try row.row()) return null;
            const edition = try readEdition(&row);
            try row.done();
            return edition;
        }

        // Does:  Reads the list editions publishing or retiring after the id, in id order, at most out.len of them.
        pub fn kernelEditionsAfter(self: *Store, after: i64, out: []Edition) Error!usize {
            var row = try self.statement("SELECT p.id,p.state,p.end_reason,p.entries,p.placed_us,c.name FROM placement p INDEXED BY placement_list " ++
                "JOIN placer c ON c.id=p.placer WHERE p.origin=4 AND p.state IN (2,5) AND p.id>?1 ORDER BY p.id LIMIT ?2;");
            defer row.deinit();
            try row.int(1, after);
            try row.int(2, @intCast(out.len));
            var count: usize = 0;
            while (try row.row()) {
                out[count] = try readEdition(&row);
                count += 1;
            }
            return count;
        }

        fn readEdition(row: anytype) Error!Edition {
            const entries = try row.signed(3);
            if (entries < 0) return error.InvalidEffect;
            var edition = Edition{
                .id = try row.signed(0),
                .state = try ban_records.decodeEnum(placement.State, try row.signed(1)),
                .end_reason = if (try row.optionalSigned(2)) |value| try ban_records.decodeEnum(placement.EndReason, value) else null,
                .entries = @intCast(entries),
                .placed_us = try row.signed(4),
            };
            const name = try row.boundedBytes(5, edition.name.len);
            @memcpy(edition.name[0..name.len], name);
            edition.name_len = @intCast(name.len);
            return edition;
        }

        // Does:  The state of a placement, null once it has closed.
        pub fn editionState(self: *Store, id: i64) Error!?placement.State {
            var row = try self.statement("SELECT state FROM placement WHERE id=?1;");
            defer row.deinit();
            try row.int(1, id);
            if (!try row.row()) return null;
            const state = try ban_records.decodeEnum(placement.State, try row.signed(0));
            try row.done();
            return state;
        }

        // Does:  Reads one page of a set's key range after the cursor, keeping the edition's rows; delete marks hosts held nowhere else.
        // Holds: A host is marked only when no in-force membership of another placement holds its scope, read in the page's transaction.
        pub fn editionPage(self: *Store, id: i64, set: SetKind, after: Key, out: []Single, deletes: bool) Error!Page {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            var page = Page{ .next = after };
            {
                const end = [_]u8{@backingInt(set) + 1};
                var row = try self.statement("SELECT scope,placement FROM membership WHERE (scope,placement)>(?1,?2) AND scope<?3 ORDER BY scope,placement LIMIT ?4;");
                defer row.deinit();
                try row.blob(1, after.scope());
                try row.int(2, after.placement);
                try row.blob(3, &end);
                try row.int(4, limits.examine_rows);
                var read: usize = 0;
                var full = false;
                while (try row.row()) {
                    read += 1;
                    const raw = try row.boundedBytes(0, 18);
                    page.next.len = @intCast(raw.len);
                    @memcpy(page.next.bytes[0..raw.len], raw);
                    page.next.placement = try row.signed(1);
                    if (page.next.placement != id) continue;
                    const scope = Scope.decode(raw) catch return error.InvalidEffect;
                    if (scope.set != set) return error.InvalidEffect;
                    out[page.kept] = .{ .id = id, .scope = scope };
                    page.kept += 1;
                    if (page.kept == out.len) {
                        full = true;
                        break;
                    }
                }
                page.done = !full and read < limits.examine_rows;
            }
            if (deletes and !scopeRange(set)) for (out[0..page.kept]) |*item| {
                item.delete = !try Walk.standingInForce(self, item.scope);
            };
            try self.commitTransaction();
            return page;
        }

        // Does:  Marks a publishing edition standing with its first confirmation; false when it no longer waits to be published.
        pub fn publishEdition(self: *Store, id: i64, now_us: i64) Error!bool {
            try self.beginWrite();
            errdefer self.rollback();
            var row = try self.statement("UPDATE placement SET state=3,confirmed_us=coalesce(confirmed_us,?2) WHERE id=?1 AND state=2 AND origin=4;");
            defer row.deinit();
            try row.int(1, id);
            try row.int(2, now_us);
            try row.done();
            const published = self.api.changes(self.db) == 1;
            if (published) self.ban_delta.pending -= 1;
            try self.commitTransaction();
            return published;
        }

        // Does:  Deletes a page of a retiring edition's rows; a deleted host that was its set's probe leaves the probe null.
        // Holds: Runs inside the caller's write transaction, the one after the batch that deleted the page's marked hosts.
        pub fn deleteEditionRows(self: *Store, items: []const Single) Error!void {
            var gone = try self.statement("DELETE FROM membership WHERE scope=?1 AND placement=?2;");
            defer gone.deinit();
            var probe = try self.statement("UPDATE standing_evidence SET probe=NULL WHERE set_id=?1 AND probe=?2;");
            defer probe.deinit();
            for (items) |item| {
                var encoded: [18]u8 = undefined;
                const key = item.scope.encode(&encoded);
                try gone.blob(1, key);
                try gone.int(2, item.id);
                try gone.done();
                try gone.reset();
                if (!item.delete) continue;
                const set: placement.StandingSet = if (item.scope.set == .ipv6_host) .hosts6 else .hosts4;
                try probe.int(1, @backingInt(set));
                try probe.blob(2, key);
                try probe.done();
                try probe.reset();
            }
        }

        // Does:  Deletes a page of a retiring edition's rows that needs no kernel call, in its own commit.
        pub fn deleteEditionRowsNow(self: *Store, items: []const Single) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            try deleteEditionRows(self, items);
            try self.commitTransaction();
        }

        // Does:  Closes a retired edition whose rows are gone: its record, then its placement; its list retires when no edition is left.
        // Holds: One transaction; the record keeps the list, the distinct count, the label, who loaded it and when and why it ended.
        pub fn closeEdition(self: *Store, id: i64, now_us: i64) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            var row = try self.statement("SELECT placer,entries,uid,digest,placed_us,confirmed_us,ended_us,end_reason FROM placement WHERE id=?1 AND state=5 AND origin=4;");
            defer row.deinit();
            try row.int(1, id);
            if (!try row.row()) return error.InvalidEffect;
            const placer = try row.optionalSigned(0) orelse return error.InvalidEffect;
            const entries = try row.signed(1);
            const uid = try row.optionalSigned(2);
            var digest: ?[32]u8 = null;
            const label = try row.boundedBytes(3, 32);
            if (label.len == 32) digest = label[0..32].* else if (label.len != 0) return error.InvalidEffect;
            const placed_us = try row.signed(4);
            const confirmed_us = try row.optionalSigned(5);
            const ended_us = try row.optionalSigned(6) orelse return error.InvalidEffect;
            const reason = try ban_records.decodeEnum(placement.EndReason, try row.optionalSigned(7) orelse return error.InvalidEffect);
            try row.done();
            if (entries < 0 or placed_us < 0 or ended_us < placed_us) return error.InvalidEffect;
            if (confirmed_us) |at| if (at < placed_us) return error.InvalidEffect;
            const published = confirmed_us != null;
            const seq = seq: {
                var record = try self.statement("INSERT INTO record(id,scope,origin,placer,strike,flags,entries,uid,digest,placed_us,confirm_ms,end_s,release_s,end_reason) " ++
                    "VALUES(?1,NULL,4,?2,0,?3,?4,?5,?6,?7,?8,?9,?10,?11) RETURNING seq;");
                defer record.deinit();
                try record.int(1, id);
                try record.int(2, placer);
                try record.int(3, @as(u8, @bitCast(placement.Flags{ .was_standing = published })));
                try record.int(4, entries);
                if (uid) |value| try record.int(5, value);
                if (digest) |value| try record.blob(6, &value);
                try record.int(7, placed_us);
                if (confirmed_us) |at| try record.int(8, @divFloor(at - placed_us, 1_000));
                try record.int(9, @divFloor(ended_us - placed_us, us_per_s));
                // Why: The wall clock may step back between an end and its close; a release time is never before the placement.
                if (published) try record.int(10, @divFloor(@max(now_us, placed_us) - placed_us, us_per_s));
                try record.int(11, @backingInt(reason));
                if (!try record.row()) return error.DatabaseFailure;
                const seq = try record.signed(0);
                try record.done();
                break :seq seq;
            };
            try self.noteRecordHour(seq, now_us);
            {
                var gone = try self.statement("DELETE FROM placement WHERE id=?1;");
                defer gone.deinit();
                try gone.int(1, id);
                try gone.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            {
                var retired = try self.statement("UPDATE placer SET retired_us=?2 WHERE id=?1 AND NOT EXISTS(SELECT 1 FROM placement INDEXED BY placement_list WHERE origin=4 AND placer=?1);");
                defer retired.deinit();
                try retired.int(1, placer);
                try retired.int(2, now_us);
                try retired.done();
            }
            try self.commitTransaction();
        }
    };
}

fn scopeRange(set: SetKind) bool {
    return set == .ipv4_range or set == .ipv6_range;
}
