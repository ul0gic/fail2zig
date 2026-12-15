// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Chooses a detection ban from the address's strike count and the room standing has.
// Holds: A fourth strike stays active only when standing has no room.

const limits = @import("limits.zig");

pub const Room = enum { available, ceiling, unavailable };

pub const Decision = union(enum) {
    active: struct { strike: u8, term_s: u32, held: ?Room },
    standing: struct { strike: u8 },
};

pub fn decide(count: u8, room: Room) Decision {
    if (count < limits.strike_terms_s.len) return .{ .active = .{ .strike = count + 1, .term_s = limits.strike_terms_s[count], .held = null } };
    if (room == .available) return .{ .standing = .{ .strike = 4 } };
    return .{ .active = .{ .strike = 4, .term_s = limits.max_active_term_s, .held = room } };
}
