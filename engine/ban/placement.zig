// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the stored codes of placements and records: state, origin, placer kind, end reason, flags and standing set id.
// Holds: Each case's value is the integer stored in the state file, so a value is never renumbered or reused.

pub const State = enum(u8) { active = 1, standing_pending = 2, standing = 3, loading = 4, retiring = 5 };

pub const Origin = enum(u8) { detection = 1, operator = 2, config = 3, list = 4, import = 5 };

pub const PlacerKind = enum(u8) { jail = 1, list = 2, import_run = 3 };

pub const EndReason = enum(u8) {
    expired = 1,
    unban = 2,
    release = 3,
    replaced = 4,
    removed = 5,
    abandoned = 6,
    config_removed = 7,
    jail_retired = 8,
    jail_disabled = 9,
    import_rollback = 10,
    log_only = 11,
    before_upgrade = 12,
};

// Does:  The flags column: the first five bits are a placement's, a record adds was_standing and log_only, and unused set is malformed.
pub const Flags = packed struct(u8) {
    forgiven: bool = false,
    held_ceiling: bool = false,
    held_unavailable: bool = false,
    promoted_by_operator: bool = false,
    cut: bool = false,
    was_standing: bool = false,
    log_only: bool = false,
    unused: u1 = 0,
};

pub const StandingSet = enum(u8) { hosts4 = 1, hosts6 = 2, ranges4 = 3, ranges6 = 4, ignore4 = 5, ignore6 = 6, marker = 7 };
