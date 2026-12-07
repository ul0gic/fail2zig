// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Writes an operator's single bans: a jail's ban of a scope, an unban of an address, and the clearing of an address's strikes.
// Holds: Each is one commit, and an unban or a reset clears the address's strikes whatever jail the request names.

const store = @import("store.zig");
const budget = @import("budget.zig");
const ban_records = @import("ban_records.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const Error = store.Error;
const Scope = ban_records.Scope;
const us_per_s: i64 = 1_000_000;

// Does:  Why an unban retired nothing although the address holds a ban: a configured ban, or standing claims only.
pub const UnbanRefusal = enum { config_owned, standing_only };

// Does:  What an unban did: the placements it retired and whether a strike count above 0 was cleared, or why it retired none.
pub const Unban = struct {
    retired: u32 = 0,
    strikes_cleared: bool = false,
    refusal: ?UnbanRefusal = null,
};

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Places an operator's active ban of the scope for a jail, ending term_s seconds from now; no strike.
        // Holds: Refused with RetryCapacity while the active cap is held, so the active claims never pass active_cap.
        pub fn banOperator(self: *Store, jail: []const u8, scope: Scope, term_s: u32, uid: ?i64, now_us: i64) Error!void {
            if (term_s == 0 or term_s > limits.max_active_term_s) return error.InvalidEffect;
            try self.beginIntakeWrite(budget.ban_pages);
            errdefer self.rollback();
            if (self.currentBanCounts().active >= limits.active_cap) return error.RetryCapacity;
            const placer = try self.placerId(.jail, jail);
            _ = try self.placeActive(.{
                .origin = .operator,
                .placer = placer,
                .scope = scope,
                .deadline_us = now_us + @as(i64, term_s) * us_per_s,
                .uid = uid,
            }, now_us);
            try self.commitEffectTransaction(true);
        }

        // Does:  Retires the active detection and operator placements on exactly the target, those of the jail when one is named.
        // Holds: The host's strikes, when given, clear in the same commit and never narrow by the jail; none retired writes nothing.
        pub fn unbanAddress(self: *Store, target: Scope, host: ?Scope, jail: ?[]const u8, now_us: i64) Error!Unban {
            var encoded: [18]u8 = undefined;
            const key = target.encode(&encoded);
            try self.beginWrite();
            errdefer self.rollback();
            const retired: u32 = retired: {
                var row = try self.statement("UPDATE placement SET state=5,ended_us=?3,end_reason=?4 WHERE id IN (SELECT placement FROM membership WHERE scope=?1) " ++
                    "AND state=1 AND origin IN (1,2) AND (?2 IS NULL OR placer=(SELECT id FROM placer WHERE kind=1 AND name=?2));");
                defer row.deinit();
                try row.blob(1, key);
                if (jail) |name| try row.text(2, name);
                try row.int(3, now_us);
                try row.int(4, @backingInt(placement.EndReason.unban));
                try row.done();
                break :retired @intCast(self.api.changes(self.db));
            };
            if (retired == 0) {
                const refusal: ?UnbanRefusal = if (try holds(self, key, "p.state=1 AND p.origin=3"))
                    .config_owned
                else if (try holds(self, key, "p.state IN (2,3)")) .standing_only else null;
                self.rollback();
                return .{ .refusal = refusal };
            }
            {
                var row = try self.statement("UPDATE active_evidence SET wanted_rev=wanted_rev+1 WHERE scope=?1;");
                defer row.deinit();
                try row.blob(1, key);
                try row.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            self.ban_delta.active -= retired;
            self.noteScope(target);
            const cleared = if (host) |address| try clearStrikesTx(self, address, now_us) else false;
            try self.commitEffectTransaction(true);
            return .{ .retired = retired, .strikes_cleared = cleared };
        }

        // Does:  Clears an address's strikes in one commit and nothing else; true when a strike count above 0 was cleared.
        pub fn clearStrikes(self: *Store, host: Scope, now_us: i64) Error!bool {
            try self.beginWrite();
            errdefer self.rollback();
            const cleared = try clearStrikesTx(self, host, now_us);
            try self.commitTransaction();
            return cleared;
        }

        // Does:  Counts the live placements on the target's scope or a range containing it; an active one counts only before its deadline.
        pub fn coveringCount(self: *Store, target: Scope, now_us: i64) Error!u64 {
            var row = try self.statement("SELECT count(*) FROM membership m JOIN placement p ON p.id=m.placement " ++
                "WHERE m.scope=?1 AND (p.state IN (2,3) OR (p.state=1 AND p.deadline_us>?2));");
            defer row.deinit();
            var total: u64 = 0;
            var prefix = target.prefix;
            while (true) : (prefix -= 1) {
                var encoded: [18]u8 = undefined;
                try row.blob(1, target.containing(prefix).encode(&encoded));
                try row.int(2, now_us);
                if (!try row.row()) return error.DatabaseFailure;
                const count = try row.signed(0);
                if (count < 0) return error.DatabaseFailure;
                total += @intCast(count);
                try row.reset();
                if (prefix == 0) return total;
            }
        }

        fn holds(self: *Store, key: []const u8, comptime where: []const u8) Error!bool {
            var row = try self.statement("SELECT EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND " ++ where ++ ");");
            defer row.deinit();
            try row.blob(1, key);
            if (!try row.row()) return error.DatabaseFailure;
            return try row.signed(0) != 0;
        }

        // Does:  Sets forgiven on the address's open detection placements and on its last record with a strike: what the strike rule reads.
        fn clearStrikesTx(self: *Store, host: Scope, now_us: i64) Error!bool {
            const had = try self.strikeCount(host, now_us) > 0;
            var encoded: [18]u8 = undefined;
            const key = host.encode(&encoded);
            {
                var row = try self.statement("UPDATE placement SET flags=flags|1 WHERE origin=1 AND flags&1=0 AND id IN (SELECT placement FROM membership WHERE scope=?1);");
                defer row.deinit();
                try row.blob(1, key);
                try row.done();
            }
            var row = try self.statement("UPDATE record SET flags=flags|1 WHERE flags&1=0 AND seq=(SELECT seq FROM record WHERE scope=?1 AND end_reason<>11 AND strike>0 ORDER BY seq DESC LIMIT 1);");
            defer row.deinit();
            try row.blob(1, key);
            try row.done();
            return had;
        }
    };
}
