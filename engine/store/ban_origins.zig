// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Places a jail's timed banip entries as config placements, and retires a jail's placements when it is removed or disabled.
// Holds: An unexpired listed entry has one config placement ending at its first-applied deadline, cut to the longest an active ban lasts.

const std = @import("std");
const shared = @import("shared");
const store = @import("store.zig");
const detection = @import("../detect/detection_record.zig");
const ban_origin = @import("../effect/ban_origin.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const budget = @import("budget.zig");
const Error = store.Error;
const Scope = ban_scope.Scope;
const us_per_s: i64 = 1_000_000;

pub const BanListError = Error || error{InvalidBanListEntry};

pub const BanListChange = struct {
    added: u32 = 0,
    lifted: u32 = 0,
    unchanged: u32 = 0,
    expired: u32 = 0,
    pending: u32 = 0,
};

// Does:  How far a page of a jail's retirement got: the last placement id read, what it retired, config standing too, and whether done.
pub const JailPlacementPage = struct { after: i64, retired: u16 = 0, done: bool, standing_retired: u32 = 0 };

const current_jail_placer = "SELECT id FROM placer WHERE kind=1 AND name=?1 AND retired_seq IS NULL";

pub fn currentJailPlacer(self: *store.Store, jail: []const u8) Error!?i64 {
    var row = try self.statement(current_jail_placer ++ ";");
    defer row.deinit();
    try row.text(1, jail);
    if (!try row.row()) return null;
    return try row.signed(0);
}

const Listed = struct { scope: Scope, index: usize };

fn listedLess(_: void, a: Listed, b: Listed) bool {
    return switch (scopeOrder(a.scope, b.scope)) {
        .lt => true,
        .gt => false,
        .eq => a.index < b.index,
    };
}

// Why: The encoded scope's byte order is the order the scope key sorts in, so a sorted list can be searched by the same bytes.
fn scopeOrder(a: Scope, b: Scope) std.math.Order {
    var left: [18]u8 = undefined;
    var right: [18]u8 = undefined;
    return std.mem.order(u8, a.encode(&left), b.encode(&right));
}

fn find(listed: []const Listed, scope: Scope) ?usize {
    var low: usize = 0;
    var high = listed.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        switch (scopeOrder(listed[mid].scope, scope)) {
            .lt => low = mid + 1,
            .gt, .eq => high = mid,
        }
    }
    return if (low < listed.len and scopeOrder(listed[low].scope, scope) == .eq) low else null;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  Makes the jail's config placements match its banip list: places listed entries, retires unlisted or changed ones.
        // Holds: A listed entry whose placement cannot be made now (the active cap, the capacity line) is counted pending, never dropped.
        pub fn applyBanList(self: *Store, jail: []const u8, entries: []const ban_origin.BanListEntry, now_us: i64) BanListError!BanListChange {
            _ = detection.Name.init(jail) catch return error.InvalidBanListEntry;
            const timed = try self.allocator.alloc(shared.types.TimedEntry, entries.len);
            defer self.allocator.free(timed);
            const deadlines = try self.allocator.alloc(?i64, entries.len);
            defer self.allocator.free(deadlines);
            const listed = try self.allocator.alloc(Listed, entries.len);
            defer self.allocator.free(listed);
            for (entries, 0..) |item, index| {
                if (!std.mem.eql(u8, item.jail, jail)) return error.InvalidBanListEntry;
                // Why: Configuration validation refuses a permanent banip entry, so one reaching the store is a broken caller.
                const seconds = item.duration_s orelse return error.InvalidBanListEntry;
                if (seconds < 1 or seconds > shared.types.TimedEntry.max_duration_s) return error.InvalidBanListEntry;
                timed[index] = .{ .entry = item.entry, .duration_s = seconds };
                listed[index] = .{ .scope = Scope.fromEntry(item.entry).containing(item.entry.prefix), .index = index };
            }
            std.mem.sort(Listed, listed, {}, listedLess);
            // Why: Only the first entry naming a scope is applied; a later one with the same scope is skipped.
            var distinct: usize = 0;
            for (listed) |item| {
                if (distinct != 0 and scopeOrder(listed[distinct - 1].scope, item.scope) == .eq) continue;
                listed[distinct] = item;
                distinct += 1;
            }
            const wanted = listed[0..distinct];
            const held = try self.allocator.alloc(bool, distinct);
            defer self.allocator.free(held);
            @memset(held, false);

            try self.beginWrite();
            errdefer self.rollback();
            try self.applyConfigDeadlines(.banip, jail, timed, now_us, deadlines);
            const placer = try self.placerId(.jail, jail);
            var change = BanListChange{};
            {
                // Why: The jail's config placements are found among the active ones, at most active_cap rows, which is examine_rows.
                var row = try self.statement("SELECT id,scope,deadline_us FROM placement INDEXED BY placement_work WHERE state<>3 AND state=1 AND origin=3 AND placer=?1 ORDER BY id;");
                defer row.deinit();
                try row.int(1, placer);
                var retire = std.ArrayListUnmanaged(struct { id: i64, scope: Scope }).empty;
                defer retire.deinit(self.allocator);
                while (try row.row()) {
                    const id = try row.signed(0);
                    const scope = Scope.decode(try row.bytes(1)) catch return error.InvalidEffect;
                    const deadline_us = try row.optionalSigned(2) orelse return error.InvalidEffect;
                    if (find(wanted, scope)) |slot| if (!held[slot] and deadlineFor(deadlines[wanted[slot].index].?, timed[wanted[slot].index].duration_s.?).deadline_us == deadline_us) {
                        held[slot] = true;
                        change.unchanged += 1;
                        continue;
                    };
                    try retire.append(self.allocator, .{ .id = id, .scope = scope });
                }
                for (retire.items) |item| try self.retireActive(item.id, item.scope, .config_removed, now_us);
                change.lifted = @intCast(retire.items.len);
            }
            for (wanted, held) |item, kept| {
                if (kept) continue;
                const end = deadlineFor(deadlines[item.index].?, timed[item.index].duration_s.?);
                if (end.deadline_us <= now_us) {
                    change.expired += 1;
                    continue;
                }
                if (self.currentBanCounts().active >= limits.active_cap) {
                    change.pending += 1;
                    continue;
                }
                self.admitIntake(budget.ban_pages) catch |failure| switch (failure) {
                    error.StorageCapacity => {
                        change.pending += 1;
                        continue;
                    },
                    else => return failure,
                };
                _ = try self.placeActive(.{
                    .origin = .config,
                    .placer = placer,
                    .scope = item.scope,
                    .flags = .{ .cut = end.cut_from_us != null },
                    .deadline_us = end.deadline_us,
                    .cut_from_us = end.cut_from_us,
                }, now_us);
                change.added += 1;
            }
            try self.commitEffectTransaction(change.added != 0 or change.lifted != 0);
            return change;
        }

        const End = struct { deadline_us: i64, cut_from_us: ?i64 };

        // Why: An entry keeps the deadline it was first applied with, or that time plus the longest active term when it asks for more.
        fn deadlineFor(expires_us: i64, duration_s: u64) End {
            if (duration_s <= limits.max_active_term_s) return .{ .deadline_us = expires_us, .cut_from_us = null };
            const over: i64 = @intCast(duration_s - limits.max_active_term_s);
            return .{ .deadline_us = expires_us - over * us_per_s, .cut_from_us = expires_us };
        }

        // Does:  Retires one page of the jail's active placements after the given id; done when the page read fewer than max_rows.
        // Holds: Runs in the caller's transaction and leaves standing placements and active claims of an already retired placer.
        pub fn retireJailPlacementsTx(self: *Store, jail: []const u8, reason: placement.EndReason, after: i64, max_rows: u8, now_us: i64) Error!JailPlacementPage {
            const placer = try currentJailPlacer(self, jail) orelse return .{ .after = after, .done = true };
            const Held = struct { id: i64, scope: Scope };
            var held: [64]Held = undefined;
            var count: usize = 0;
            {
                var row = try self.statement("SELECT id,scope FROM placement INDEXED BY placement_work WHERE state<>3 AND state=1 AND placer=?1 AND id>?2 ORDER BY id LIMIT ?3;");
                defer row.deinit();
                try row.int(1, placer);
                try row.int(2, after);
                try row.int(3, @min(max_rows, held.len));
                while (try row.row()) {
                    held[count] = .{ .id = try row.signed(0), .scope = Scope.decode(try row.bytes(1)) catch return error.InvalidEffect };
                    count += 1;
                }
            }
            for (held[0..count]) |item| try self.retireActive(item.id, item.scope, reason, now_us);
            return .{ .after = if (count == 0) after else held[count - 1].id, .retired = @intCast(count), .done = count < max_rows };
        }

        // Does:  Retires one page of a disabled jail's active, then config standing placements, while its disable is the jail's state.
        pub fn retireDisabledJailPage(self: *Store, jail: []const u8, request_id: [32]u8, after: i64, now_us: i64) Error!JailPlacementPage {
            _ = detection.Name.init(jail) catch return error.InvalidEffect;
            if (std.mem.allEqual(u8, &request_id, 0)) return error.InvalidAdminRequest;
            try self.beginWrite();
            errdefer self.rollback();
            var state: Store.JailAdminState = undefined;
            if (!try self.jailAdminState(jail, &state) or state.enabled or !std.mem.eql(u8, &state.request_id, &request_id)) return error.StaleAdminRevision;
            var page = try retireJailPlacementsTx(self, jail, .jail_disabled, after, 64, now_us);
            if (page.done) {
                const room: u8 = @intCast(64 - page.retired);
                page.standing_retired = try self.retireJailConfigStandingTx(jail, .jail_disabled, room, now_us);
                page.done = page.standing_retired < room;
            }
            try self.commitEffectTransaction(page.retired != 0);
            return page;
        }

        // Holds: Carried bans outlive a retired placer, but pending jail withdrawals still block completion.
        pub fn jailHoldsPlacements(self: *Store, jail: []const u8) Error!bool {
            var row = try self.statement("SELECT EXISTS(SELECT 1 FROM placement INDEXED BY placement_work WHERE state<>3 AND state=1 " ++
                "AND placer=(" ++ current_jail_placer ++ ")) OR " ++
                "EXISTS(SELECT 1 FROM placement INDEXED BY placement_work WHERE state<>3 AND state=5 AND end_reason IN (8,9) " ++
                "AND placer=(SELECT id FROM placer WHERE kind=1 AND name=?1)) OR " ++
                "EXISTS(SELECT 1 FROM placement INDEXED BY placement_config WHERE origin=3 AND state IN (2,3) AND scope IS NOT NULL " ++
                "AND placer=(" ++ current_jail_placer ++ "));");
            defer row.deinit();
            try row.text(1, jail);
            if (!try row.row()) return error.DatabaseFailure;
            return try row.signed(0) != 0;
        }
    };
}
