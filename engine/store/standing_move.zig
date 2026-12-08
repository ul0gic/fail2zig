// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Moves an operator's chosen active ban to standing, and keeps what the writer knows of standing's room beyond its rows.
// Holds: A promotion keeps its active claim until its standing entry is published, and is refused before any write when standing is full.

const std = @import("std");
const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const ban_operator = @import("ban_operator.zig");
const placement = @import("../ban/placement.zig");
const strike = @import("../ban/strike.zig");
const Error = store.Error;
const Scope = ban_records.Scope;

const us_per_s: i64 = 1_000_000;
// Why: The held line is written at most once a minute, with a count of the fourth strikes held since the last one.
const held_line_interval_us: i64 = 60 * us_per_s;

// Does:  What the writer knows of standing beyond its rows: availability and ceiling, owed publish and build work, the held line's pace.
pub const Standing = struct {
    available: bool = false,
    ceiling: u64 = 0,
    // Does:  Set when a detection placed a standing entry, so the publish walk starts over at its next turn.
    owed: bool = false,
    // Does:  Set when a write raised a range or ignore family's wanted_gen, so the next standing step reads the rows for a build to queue.
    raised: bool = false,
    held_unreported: u64 = 0,
    held_warned_us: ?i64 = null,

    // Does:  Says whether standing can take one more entry beside the entries held now.
    pub fn room(self: Standing, held: u64) strike.Room {
        if (!self.available) return .unavailable;
        if (held >= self.ceiling) return .ceiling;
        return .available;
    }

    // Does:  Writes the line for committed fourth strikes held as 7-day bans, at most once a minute with the count of the others since.
    pub fn noteHeld(self: *Standing, held: ban_records.Held) void {
        if (self.held_warned_us) |last| if (held.at_us >= last and held.at_us - last < held_line_interval_us) {
            self.held_unreported +|= held.others +| 1;
            return;
        };
        const others = self.held_unreported +| held.others;
        const reason = if (held.cause == .ceiling) "standing ceiling reached" else "standing unavailable";
        if (others == 0) {
            std.log.warn("fourth strike for {f} held as a 7-day ban: {s}", .{ held.address, reason });
        } else std.log.warn("fourth strike for {f} held as a 7-day ban: {s}; {d} others held since the last line", .{ held.address, reason, others });
        self.held_unreported = 0;
        self.held_warned_us = held.at_us;
    }
};

// Does:  Why a promote moved nothing: no live active ban of detection or an operator on the scope, or a configured ban holds it.
pub const PromoteRefusal = enum { no_active_ban, config_owned };

// Does:  What a promote did, in the words of a permanent ban, or why it refused.
pub const Promote = union(enum) { done: ban_operator.PlaceStanding, refused: PromoteRefusal };

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Moves the live active detection or operator placement on exactly the scope to standing_pending, promoted by uid.
        // Holds: The strike is kept and the active claim stays until publish settles it; a refusal or the ceiling writes nothing.
        pub fn promote(self: *Store, target: Scope, uid: i64, ceiling: u64, now_us: i64) Error!Promote {
            var encoded: [18]u8 = undefined;
            const key = target.encode(&encoded);
            try self.beginWrite();
            errdefer self.rollback();
            var standing: ?i64 = null;
            var active: ?i64 = null;
            var configured = false;
            {
                // Why: Detection sorts before an operator's ban, so a scope both hold promotes the one that carries the strike.
                var row = try self.statement("SELECT p.id,p.state,p.origin,p.deadline_us FROM membership m JOIN placement p ON p.id=m.placement " ++
                    "WHERE m.scope=?1 AND p.scope IS NOT NULL ORDER BY p.origin,p.id DESC;");
                defer row.deinit();
                try row.blob(1, key);
                while (try row.row()) {
                    const id = try row.signed(0);
                    const state = try ban_records.decodeEnum(placement.State, try row.signed(1));
                    const origin = try ban_records.decodeEnum(placement.Origin, try row.signed(2));
                    const live = switch (state) {
                        .standing_pending, .standing => true,
                        .active => (try row.optionalSigned(3) orelse return error.InvalidEffect) > now_us,
                        .loading, .retiring => false,
                    };
                    if (!live) continue;
                    switch (origin) {
                        .detection, .operator => if (state == .active) {
                            if (active == null) active = id;
                        } else if (standing == null) {
                            standing = id;
                        },
                        .import => if (state != .active and standing == null) {
                            standing = id;
                        },
                        .config => configured = true,
                        .list => {},
                    }
                }
            }
            if (standing) |id| {
                self.rollback();
                return .{ .done = .{ .unchanged = id } };
            }
            const id = active orelse {
                self.rollback();
                return .{ .refused = if (configured) .config_owned else .no_active_ban };
            };
            const held = std.math.cast(u64, self.currentBanCounts().standing) orelse return error.InvalidEffect;
            if (held >= ceiling) {
                self.rollback();
                return .{ .done = .{ .ceiling = @intCast(held) } };
            }
            {
                // Why: A promoted ban is no longer held from standing, so its held flags clear as the promoted flag is set.
                var row = try self.statement("UPDATE placement SET state=2,promoted_us=?2,flags=(flags|8)&~6,uid=?3 WHERE id=?1 AND state=1;");
                defer row.deinit();
                try row.int(1, id);
                try row.int(2, now_us);
                try row.int(3, uid);
                try row.done();
                if (self.api.changes(self.db) != 1) return error.InvalidEffect;
            }
            if (ban_records.rangeSet(target)) |set| try self.raiseWantedGen(set);
            self.ban_delta.addSingles(target, 1, 1);
            // Why: A promoted claim no longer expires on its deadline, so the effect view reads the scope again.
            self.noteScope(target);
            try self.commitEffectTransaction(true);
            return .{ .done = .{ .placed = id } };
        }
    };
}
