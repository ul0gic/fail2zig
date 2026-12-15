// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads single placements for standing publication, standing closure and jail retirement.
// Holds: A promotion's active claim ends only in the transaction that marks it standing, after the batch that published it.

const build_options = @import("build_options");
const diag = @import("../diag/diag.zig");
const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const placement = @import("../ban/placement.zig");
const ban_scope = @import("../ban/scope.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;
const Scope = ban_records.Scope;
const us_per_s: i64 = 1_000_000;

// Does:  What a page kept, and the id the next page starts after; null when no row after this page is left to read.
pub const Page = struct { kept: usize = 0, next: ?i64 = null, active: bool = false };

// Does:  One placement a page kept: promoted marks a promotion on a publish page, delete a host leaving its set on a retire page.
pub const Single = struct { id: i64, scope: Scope, promoted: bool = false, delete: bool = false };

// Does:  Which kernel set a single scope's claim lives in: a host set by family, or the range build of either family.
const Class = enum { hosts4, hosts6, ranges, active };

fn classOf(scope: Scope) Class {
    return switch (scope.set) {
        .ipv4_host => .hosts4,
        .ipv6_host => .hosts6,
        .ipv4_range, .ipv6_range => .ranges,
    };
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Reads pending single host placements after the id, promotions among them, keeping a run of one host family.
        pub fn standingPublishPage(self: *Store, after: i64, out: []Single) Error!Page {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            var page = Page{};
            {
                var row = try self.statement("SELECT id,scope,promoted_us FROM placement INDEXED BY placement_work WHERE state<>3 AND state=2 AND id>?1 ORDER BY id LIMIT ?2;");
                defer row.deinit();
                try row.int(1, after);
                try row.int(2, limits.examine_rows);
                var read: usize = 0;
                var more = false;
                var family: ?Class = null;
                while (try row.row()) {
                    read += 1;
                    const id = try row.signed(0);
                    const raw = try row.boundedBytes(1, 18);
                    // Why: A list edition has no scope of its own and a range is published by its family's build.
                    const scope = if (raw.len == 0) null else Scope.decode(raw) catch return error.InvalidEffect;
                    const class = if (scope) |value| classOf(value) else Class.ranges;
                    if (class == .ranges) {
                        page.next = id;
                        continue;
                    }
                    if (family) |first| if (first != class) {
                        more = true;
                        break;
                    };
                    family = class;
                    out[page.kept] = .{ .id = id, .scope = scope.?, .promoted = try row.optionalSigned(2) != null };
                    page.kept += 1;
                    page.next = id;
                    if (page.kept == out.len) {
                        more = true;
                        break;
                    }
                }
                if (!more and read < limits.examine_rows) page.next = null;
            }
            try self.commitTransaction();
            return page;
        }

        // Does:  Marks published single hosts standing with confirmed_us; a host set without a probe takes the first as its probe.
        // Holds: Runs in the write transaction after the batch that published items, so a promotion's active claim ends with its publish.
        pub fn publishStanding(self: *Store, items: []const Single, now_us: i64) Error!void {
            if (items.len == 0) return error.InvalidEffect;
            if (comptime build_options.diag) for (items) |item| if (item.promoted) {
                diag.stopPoint(.promote_published);
                break;
            };
            {
                var row = try self.statement("UPDATE placement SET state=3,confirmed_us=coalesce(confirmed_us,?2) WHERE id=?1 AND state=2 RETURNING promoted_us;");
                defer row.deinit();
                for (items) |item| {
                    try row.int(1, item.id);
                    try row.int(2, now_us);
                    const promoted = promoted: {
                        if (!try row.row()) break :promoted false;
                        const at = try row.optionalSigned(0);
                        try row.done();
                        self.ban_delta.pending -= 1;
                        break :promoted at != null;
                    };
                    try row.reset();
                    if (promoted) try endPromotedClaim(self, item.scope);
                }
            }
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE standing_evidence SET probe=?2 WHERE set_id=?1 AND probe IS NULL;");
            defer row.deinit();
            try row.int(1, @backingInt(hostSet(items[0].scope)));
            try row.blob(2, items[0].scope.encode(&encoded));
            try row.done();
        }

        // Does:  Marks promoted pending ranges of the set standing after a build that started after them; true when it ended a claim.
        // Holds: Runs inside the transaction of that build's last step, which commits as an effect change when this returns true.
        pub fn publishPromotedRanges(self: *Store, set: ban_scope.SetKind, through: i64, now_us: i64) Error!bool {
            if (set != .ipv4_range and set != .ipv6_range) return error.InvalidEffect;
            const low = [_]u8{@backingInt(set)};
            const high = [_]u8{@backingInt(set) + 1};
            var row = try self.statement("UPDATE placement INDEXED BY placement_work SET state=3,confirmed_us=coalesce(confirmed_us,?2) " ++
                "WHERE state<>3 AND state=2 AND id<=?1 AND promoted_us IS NOT NULL AND scope>=?3 AND scope<?4 RETURNING scope;");
            defer row.deinit();
            try row.int(1, through);
            try row.int(2, now_us);
            try row.blob(3, &low);
            try row.blob(4, &high);
            var ended = false;
            // Why: SQLite makes every change of an UPDATE with RETURNING on its first step, so other statements may run between its rows.
            while (try row.row()) {
                if (comptime build_options.diag) if (!ended) diag.stopPoint(.promote_published);
                ended = true;
                const scope = Scope.decode(try row.boundedBytes(0, 18)) catch return error.InvalidEffect;
                self.ban_delta.pending -= 1;
                try endPromotedClaim(self, scope);
            }
            return ended;
        }

        // Does:  Ends a published promotion's active claim: its scope's evidence gets a new revision and the active count drops.
        fn endPromotedClaim(self: *Store, scope: Scope) Error!void {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("UPDATE active_evidence SET wanted_rev=wanted_rev+1 WHERE scope=?1;");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            try row.done();
            // Why: A claim keeps its scope's evidence row until its absence is confirmed, so a promotion without one is malformed.
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            self.ban_delta.active -= 1;
            self.noteScope(scope);
        }

        // Does:  Reads a run of one host family, ranges or active claims, bounded even when skipping unrelated retirements.
        // Holds: A host is marked for deletion only when no in-force membership of another placement still holds its scope.
        pub fn retirementPage(self: *Store, after: i64, out: []Single, selection: enum { standing, jail }) Error!Page {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            var page = Page{};
            {
                var row = try self.statement("SELECT id,scope,deadline_us,promoted_us,end_reason FROM placement INDEXED BY placement_work WHERE state<>3 AND state=5 AND id>?1 ORDER BY id LIMIT ?2;");
                defer row.deinit();
                try row.int(1, after);
                try row.int(2, limits.examine_rows);
                var read: usize = 0;
                var more = false;
                var class: ?Class = null;
                while (try row.row()) {
                    read += 1;
                    const id = try row.signed(0);
                    const raw = try row.boundedBytes(1, 18);
                    const active = try row.optionalSigned(2) != null and try row.optionalSigned(3) == null;
                    if (selection == .jail) {
                        const reason = try ban_records.decodeEnum(placement.EndReason, try row.signed(4));
                        if (reason != .jail_retired and reason != .jail_disabled) {
                            page.next = id;
                            continue;
                        }
                    } else if (raw.len == 0 or active) {
                        page.next = id;
                        continue;
                    }
                    const scope = Scope.decode(raw) catch return error.InvalidEffect;
                    const kind = if (active) Class.active else classOf(scope);
                    if (class) |first| if (first != kind) {
                        more = true;
                        break;
                    };
                    if (kind == .ranges and page.kept != 0 and out[0].scope.set != scope.set) {
                        more = true;
                        break;
                    }
                    class = kind;
                    page.active = active;
                    out[page.kept] = .{ .id = id, .scope = scope };
                    page.kept += 1;
                    page.next = id;
                    if (page.kept == out.len) {
                        more = true;
                        break;
                    }
                }
                if (!more and read < limits.examine_rows) page.next = null;
            }
            if (!page.active and page.kept != 0 and classOf(out[0].scope) != .ranges) {
                var held = try self.statement("SELECT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.state IN (2,3));");
                defer held.deinit();
                for (out[0..page.kept]) |*item| {
                    var encoded: [18]u8 = undefined;
                    try held.blob(1, item.scope.encode(&encoded));
                    if (!try held.row()) return error.DatabaseFailure;
                    item.delete = try held.signed(0) == 0;
                    try held.reset();
                }
            }
            try self.commitTransaction();
            return page;
        }

        // Does:  Closes retired standing singles: a record each with was_standing set, then their placement and membership rows go.
        // Holds: Runs inside the caller's write transaction; a deleted element that was its set's probe leaves the probe null.
        pub fn closeStanding(self: *Store, items: []const Single, now_us: i64) Error!void {
            for (items) |item| {
                var encoded: [18]u8 = undefined;
                const key = item.scope.encode(&encoded);
                var row = try self.statement("SELECT origin,placer,strike,flags,placed_us,confirmed_us,uid,ended_us,end_reason,promoted_us FROM placement WHERE id=?1 AND state=5;");
                defer row.deinit();
                try row.int(1, item.id);
                if (!try row.row()) return error.InvalidEffect;
                const origin = try ban_records.decodeEnum(placement.Origin, try row.signed(0));
                const placer = try row.optionalSigned(1);
                const strike = try ban_records.decodeStrike(try row.signed(2), origin);
                var flags = try ban_records.decodeFlags(try row.signed(3), false);
                const placed_us = try row.signed(4);
                const confirmed_us = try row.optionalSigned(5);
                const uid = try row.optionalSigned(6);
                const ended_us = try row.optionalSigned(7) orelse return error.InvalidEffect;
                const reason = try ban_records.decodeEnum(placement.EndReason, try row.optionalSigned(8) orelse return error.InvalidEffect);
                const promoted_us = try row.optionalSigned(9);
                try row.done();
                if (placed_us < 0 or ended_us < placed_us) return error.InvalidEffect;
                if (confirmed_us) |at| if (at < placed_us) return error.InvalidEffect;
                if (promoted_us) |at| if (at < placed_us) return error.InvalidEffect;
                flags.was_standing = true;
                const seq = seq: {
                    var record = try self.statement("INSERT INTO record(id,scope,origin,placer,strike,flags,entries,uid,placed_us,confirm_ms,promoted_s,end_s,release_s,end_reason) " ++
                        "VALUES(?1,?2,?3,?4,?5,?6,1,?7,?8,?9,?10,?11,?12,?13) RETURNING seq;");
                    defer record.deinit();
                    try record.int(1, item.id);
                    try record.blob(2, key);
                    try record.int(3, @backingInt(origin));
                    if (placer) |value| try record.int(4, value);
                    try record.int(5, strike);
                    try record.int(6, @as(u8, @bitCast(flags)));
                    if (uid) |value| try record.int(7, value);
                    try record.int(8, placed_us);
                    if (confirmed_us) |at| try record.int(9, @divFloor(at - placed_us, 1_000));
                    if (promoted_us) |at| try record.int(10, @divFloor(at - placed_us, us_per_s));
                    try record.int(11, @divFloor(ended_us - placed_us, us_per_s));
                    // Why: The wall clock may step back between a release and its close; a release time is never before the placement.
                    if (item.delete) try record.int(12, @divFloor(@max(now_us, placed_us) - placed_us, us_per_s));
                    try record.int(13, @backingInt(reason));
                    if (!try record.row()) return error.DatabaseFailure;
                    const seq = try record.signed(0);
                    try record.done();
                    break :seq seq;
                };
                try self.noteRecordHour(seq, now_us);
                try self.noteRecordPlacer(placer, seq);
                {
                    var gone = try self.statement("DELETE FROM membership WHERE scope=?1 AND placement=?2;");
                    defer gone.deinit();
                    try gone.blob(1, key);
                    try gone.int(2, item.id);
                    try gone.done();
                    if (self.api.changes(self.db) != 1) return error.InvalidEffect;
                }
                {
                    var gone = try self.statement("DELETE FROM placement WHERE id=?1;");
                    defer gone.deinit();
                    try gone.int(1, item.id);
                    try gone.done();
                    if (self.api.changes(self.db) != 1) return error.InvalidEffect;
                }
                if (!item.delete) continue;
                var probe = try self.statement("UPDATE standing_evidence SET probe=NULL WHERE set_id=?1 AND probe=?2;");
                defer probe.deinit();
                try probe.int(1, @backingInt(hostSet(item.scope)));
                try probe.blob(2, key);
                try probe.done();
            }
        }

        // Does:  Closes retired standing singles that need no kernel call, ranges and hosts still held by another placement, in one commit.
        pub fn closeStandingNow(self: *Store, items: []const Single, now_us: i64) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            try closeStanding(self, items, now_us);
            try self.commitTransaction();
        }

        // Does:  Tells whether a standing placement is published; false while it is pending and once it has closed.
        pub fn standingPublished(self: *Store, id: i64) Error!bool {
            var row = try self.statement("SELECT state FROM placement WHERE id=?1;");
            defer row.deinit();
            try row.int(1, id);
            if (!try row.row()) return false;
            const state = try ban_records.decodeEnum(placement.State, try row.signed(0));
            try row.done();
            return state == .standing;
        }

        // Does:  Tells whether a standing single released on exactly the scope is still retiring.
        pub fn standingRetiring(self: *Store, scope: Scope) Error!bool {
            var encoded: [18]u8 = undefined;
            var row = try self.statement("SELECT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement " ++
                "WHERE m.scope=?1 AND p.state=5 AND p.scope IS NOT NULL AND (p.deadline_us IS NULL OR p.promoted_us IS NOT NULL));");
            defer row.deinit();
            try row.blob(1, scope.encode(&encoded));
            if (!try row.row()) return error.DatabaseFailure;
            const retiring = try row.signed(0) != 0;
            try row.done();
            return retiring;
        }
    };
}

fn hostSet(scope: Scope) placement.StandingSet {
    return if (scope.set == .ipv6_host) .hosts6 else .hosts4;
}
