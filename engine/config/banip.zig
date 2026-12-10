// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Turns a jail's banip literals into ban-list entries, counts permanent ones, and finds an entry that overlaps the jail's ignoreip.
// Holds: A banip list longer than max_banip_entries or the output buffer is refused whole, never truncated.

const shared = @import("shared");
const native = @import("config.zig");
const ban_origin = @import("../effect/ban_origin.zig");

const IgnoreEntry = shared.types.IgnoreEntry;
const TimedEntry = shared.types.TimedEntry;
const BanListEntry = ban_origin.BanListEntry;

pub const max_banip_entries = 1024;

pub const BanListConflict = struct {
    jail: []const u8,
    address: [64]u8,
    address_len: u8,
};

pub fn effectiveBanList(cfg: *const native.Config, jail: *const native.JailConfig, out: []BanListEntry) error{ InvalidBanListEntry, BanListLimit }!usize {
    const literals = jail.banip orelse cfg.defaults.banip;
    if (literals.len > max_banip_entries or literals.len > out.len) return error.BanListLimit;
    for (literals, 0..) |literal, index| {
        const parsed = TimedEntry.parse(literal, null) catch return error.InvalidBanListEntry;
        out[index] = .{ .entry = parsed.entry, .jail = jail.name, .duration_s = parsed.duration_s };
    }
    return literals.len;
}

// Does:  Counts the permanent entries, those with no duration, in the banip lists of the configuration's enabled jails.
pub fn permanentCount(cfg: *const native.Config) usize {
    var count: usize = 0;
    for (cfg.jails) |*jail| {
        if (!jail.enabled) continue;
        for (jail.banip orelse cfg.defaults.banip) |literal| {
            const parsed = TimedEntry.parse(literal, null) catch continue;
            count += @intFromBool(parsed.duration_s == null);
        }
    }
    return count;
}

pub fn findConflict(cfg: *const native.Config, out: *BanListConflict) bool {
    for (cfg.jails) |*jail| {
        const banned = jail.banip orelse cfg.defaults.banip;
        const ignored = jail.ignoreip orelse cfg.defaults.ignoreip;
        for (banned) |ban_literal| {
            const ban = IgnoreEntry.parse(TimedEntry.addressText(ban_literal)) catch continue;
            for (ignored) |ignore_literal| {
                const ignore = IgnoreEntry.parse(TimedEntry.addressText(ignore_literal)) catch continue;
                if (!overlaps(ban, ignore)) continue;
                var buffer: [IgnoreEntry.max_text_bytes]u8 = undefined;
                const text = ban.canonical(&buffer);
                out.* = .{ .jail = jail.name, .address = buffer, .address_len = @intCast(text.len) };
                return true;
            }
        }
    }
    return false;
}

fn overlaps(a: IgnoreEntry, b: IgnoreEntry) bool {
    if (a.family != b.family) return false;
    return (a.prefix <= b.prefix and a.contains(b.network())) or (b.prefix <= a.prefix and b.contains(a.network()));
}
