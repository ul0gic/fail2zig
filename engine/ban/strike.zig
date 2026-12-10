// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Decides what a detection places from the address's strike count, whether it is covered, and the room standing has.
// Holds: decide is pure and total: a covered address gets nothing, and a fourth strike is held active only when standing has no room.

const limits = @import("limits.zig");

pub const Room = enum { available, ceiling, unavailable };

pub const Decision = union(enum) {
    none,
    active: struct { strike: u8, term_s: u32, held: ?Room },
    standing: struct { strike: u8 },
};

pub fn decide(count: u8, covered: bool, room: Room) Decision {
    if (covered) return .none;
    if (count < limits.strike_terms_s.len) return .{ .active = .{ .strike = count + 1, .term_s = limits.strike_terms_s[count], .held = null } };
    if (room == .available) return .{ .standing = .{ .strike = 4 } };
    return .{ .active = .{ .strike = 4, .term_s = limits.max_active_term_s, .held = room } };
}
