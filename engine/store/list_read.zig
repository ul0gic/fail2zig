// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads the list editions in force and one edition's entries a page at a time in key order, for the list queries.
// Holds: Each read runs in one read transaction, and an entries page reads at most examine_rows membership rows of any placement.

const std = @import("std");
const store = @import("store.zig");
const record_reads = @import("record_reads.zig");
const walk = @import("standing_build_walk.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const detection = @import("../detect/detection_record.zig");
const Error = store.Error;
const Scope = ban_scope.Scope;
pub const Key = walk.Key;

// Does:  A list's edition in force: its placement id, which is the load_id, the list, its stored count and label, and its set.
pub const Edition = struct {
    id: i64,
    name: detection.Name,
    entries: i64,
    digest: ?[32]u8,
    uid: ?i64,
    // Does:  When the edition was published to the kernel sets; null while it is recorded and not yet published.
    loaded_us: ?i64,
    set: record_reads.SetState,
};

pub const EntriesPage = struct { edition: Edition, count: usize, next: ?Key };
// Does:  What an entries read found: no edition of the name, an edition other than the cursor's, or a page of the edition.
pub const EntriesRead = union(enum) { no_list, replaced, page: EntriesPage };

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Reads the editions in force, one per list, in name order; a state holding more than out can take is malformed.
        pub fn listEditions(self: *Store, out: []Edition) Error!usize {
            try self.beginRead();
            errdefer self.rollback();
            const count = try readEditions(self, null, out);
            try self.commitTransaction();
            return count;
        }

        // Does:  Reads the name's edition in force; null when the name has none.
        pub fn listEdition(self: *Store, name: []const u8) Error!?Edition {
            try self.beginRead();
            errdefer self.rollback();
            var found: [1]Edition = undefined;
            const count = try readEditions(self, name, &found);
            try self.commitTransaction();
            return if (count == 0) null else found[0];
        }

        // Does:  Reads the name's edition in force and, unless the cursor named another edition, up to out.len entries after the key.
        // Holds: The edition and its page are read in one transaction, so a page never mixes two editions' entries.
        pub fn listEntriesPage(self: *Store, name: []const u8, edition: ?i64, after: Key, out: []Scope) Error!EntriesRead {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            var found: [1]Edition = undefined;
            const read: EntriesRead = read: {
                if (try readEditions(self, name, &found) == 0) break :read if (edition == null) .no_list else .replaced;
                if (edition) |id| if (id != found[0].id) break :read .replaced;
                break :read .{ .page = try entriesPage(self, found[0], after, out) };
            };
            try self.commitTransaction();
            return read;
        }

        fn readEditions(self: *Store, name: ?[]const u8, out: []Edition) Error!usize {
            var count: usize = 0;
            {
                var row = try self.statement(if (name != null)
                    "SELECT p.id,p.confirmed_us FROM placer c JOIN placement p INDEXED BY placement_list ON p.placer=c.id " ++
                        "WHERE c.kind=2 AND c.name=?1 AND p.origin=4 AND p.state IN (2,3) ORDER BY p.id LIMIT ?2;"
                else
                    "SELECT p.id,p.confirmed_us FROM placement p INDEXED BY placement_list JOIN placer c ON c.id=p.placer " ++
                        "WHERE p.origin=4 AND p.state IN (2,3) ORDER BY c.name,p.id LIMIT ?2;");
                defer row.deinit();
                if (name) |text| try row.text(1, text);
                // Why: One row more than out holds shows a state that breaks the one-edition or the list-count rule.
                try row.int(2, @intCast(out.len + 1));
                while (try row.row()) {
                    if (count == out.len) return error.InvalidEffect;
                    out[count] = .{ .id = try row.signed(0), .name = undefined, .entries = 0, .digest = null, .uid = null, .loaded_us = try row.optionalSigned(1), .set = undefined };
                    count += 1;
                }
            }
            for (out[0..count], 0..) |*edition, index| {
                const record = try self.placementRecord(edition.id) orelse return error.InvalidEffect;
                if (record.origin != .list or record.placer_kind != placement.PlacerKind.list) return error.InvalidEffect;
                edition.name = record.placer orelse return error.InvalidEffect;
                edition.entries = record.entries;
                edition.digest = record.digest;
                edition.uid = record.uid;
                edition.set = record.set orelse return error.InvalidEffect;
                // Why: A list holds one edition in force, so a name read twice is a malformed state.
                if (index > 0 and std.mem.eql(u8, out[index - 1].name.slice(), edition.name.slice())) return error.InvalidEffect;
            }
            return count;
        }

        // Holds: The statement filters nothing, so every row it reads counts toward examine_rows whichever placement it belongs to.
        fn entriesPage(self: *Store, edition: Edition, after: Key, out: []Scope) Error!EntriesPage {
            var page = EntriesPage{ .edition = edition, .count = 0, .next = after };
            // Why: Scopes sort by their set byte, so the four content sets are one key range from IPv4 hosts to IPv6 ranges.
            const end = [_]u8{@backingInt(ban_scope.SetKind.ipv6_range) + 1};
            var row = try self.statement("SELECT scope,placement FROM membership WHERE (scope,placement)>(?1,?2) AND scope<?3 ORDER BY scope,placement LIMIT ?4;");
            defer row.deinit();
            try row.blob(1, after.scope());
            try row.int(2, after.placement);
            try row.blob(3, &end);
            try row.int(4, limits.examine_rows);
            var read: usize = 0;
            var full = false;
            var next = after;
            while (try row.row()) {
                read += 1;
                const raw = try row.boundedBytes(0, next.bytes.len);
                next.len = @intCast(raw.len);
                @memcpy(next.bytes[0..raw.len], raw);
                next.placement = try row.signed(1);
                if (next.placement != edition.id) continue;
                out[page.count] = Scope.decode(raw) catch return error.InvalidEffect;
                page.count += 1;
                if (page.count == out.len) {
                    full = true;
                    break;
                }
            }
            page.next = if (full or read == limits.examine_rows) next else null;
            return page;
        }
    };
}
