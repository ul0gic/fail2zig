// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Names one configured banip entry of a jail, with its decision id, and the reply to a change of a configured ban.
// Holds: A decision id depends only on the jail and the entry's canonical text, so it is stable across reloads.

const shared = @import("shared");
const effect = @import("effect.zig");

pub const BanListEntry = struct {
    entry: shared.types.IgnoreEntry,
    jail: []const u8,
    duration_s: ?u64,

    pub fn decisionId(self: BanListEntry) effect.Hash {
        var buffer: [shared.types.IgnoreEntry.max_text_bytes]u8 = undefined;
        return effect.hashParts("fail2zig-banip-v1", &.{ self.jail, self.entry.canonical(&buffer) });
    }
};

pub const refused_config_text = "banned by config: edit banip";
