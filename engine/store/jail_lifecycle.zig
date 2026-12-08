// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Retires a removed jail in pages: its active and config standing placements, its rows table by table, then its parent rows.
// Holds: A page touches at most 64 rows, config standing placements included; parent rows go only after every child table is empty.

const std = @import("std");
const effects = @import("../effect/effect.zig");
const detection = @import("../detect/detection_record.zig");
const store = @import("store.zig");
const placement = @import("../ban/placement.zig");
const Error = store.Error;

pub fn Methods(comptime Store: type) type {
    return struct {
        pub const JailRetirementIntent = struct { jail: detection.Name, keep_ignore_deadlines: bool };
        pub const JailRetirementPhase = enum {
            owners,
            detection_evidence,
            source_cursors,
            pending_receipts,
            manifests,
            timed_entries,
            record_groups,
            maintenance_headers,
            finish,
            done,
        };
        // Does:  Where a retirement resumes: its phase, the last placement id the placements phase read, and which timed list it is on.
        pub const JailRetirementCursor = struct { phase: JailRetirementPhase = .owners, placement_after: i64 = 0, timed_list: u8 = 1 };
        pub const JailRetirementFinishProof = struct {
            intent: JailRetirementIntent,
            verification: union(enum) {
                no_installation,
                observed: struct { installation: [16]u8, effect_revision: u64, publication_epoch: u64, fingerprint: effects.Hash, observed_us: i64 },
            },
        };
        pub const JailRetirementPage = struct {
            next: JailRetirementCursor,
            examined: u16 = 0,
            bans_lifted: u16 = 0,
            deleted_rows: u16 = 0,
            done: bool = false,
            yielded: bool = false,
            withdrawal_required: bool = false,
            // Does:  Config standing placements retired with the jail, whose host elements the standing retire walk removes.
            standing_retired: u32 = 0,
        };

        fn retirementIntent(row: *store.Stmt) Error!JailRetirementIntent {
            if (row.store.api.column_type(row.ptr, 0) != 3 or row.store.api.column_type(row.ptr, 1) != 1) return error.InvalidRecord;
            const name = detection.Name.init(try row.boundedBytes(0, 64)) catch return error.InvalidRecord;
            const keep = try row.signed(1);
            if (keep != 0 and keep != 1) return error.InvalidRecord;
            return .{ .jail = name, .keep_ignore_deadlines = keep == 1 };
        }
        pub fn jailRetirement(self: *Store, jail: []const u8) Error!?JailRetirementIntent {
            _ = detection.Name.init(jail) catch return error.InvalidRecord;
            var row = try self.statement("SELECT jail,keep_ignore_deadlines FROM jail_retirements WHERE jail=?1;");
            defer row.deinit();
            try row.text(1, jail);
            return if (try row.row()) try retirementIntent(&row) else null;
        }
        pub fn jailRetirements(self: *Store, out: []JailRetirementIntent) Error!usize {
            var rows = try self.statement("SELECT jail,keep_ignore_deadlines FROM jail_retirements ORDER BY jail LIMIT 65;");
            defer rows.deinit();
            var count: usize = 0;
            while (try rows.row()) {
                if (count == out.len or count == 64) return error.StorageLimit;
                out[count] = try retirementIntent(&rows);
                count += 1;
            }
            return count;
        }
        // Does:  Tells whether a retiring jail still holds an active placement, read in its own transaction against the current intent.
        pub fn jailRetirementHoldsActive(self: *Store, intent: JailRetirementIntent) Error!bool {
            try self.beginRead();
            errdefer self.rollback();
            const current = try self.jailRetirement(intent.jail.slice()) orelse return error.StaleEffect;
            if (current.keep_ignore_deadlines != intent.keep_ignore_deadlines) return error.StaleEffect;
            const held = try self.jailHoldsActive(intent.jail.slice());
            try self.commitTransaction();
            return held;
        }
        pub fn beginJailRetirementTx(self: *Store, jail: []const u8, keep_ignore_deadlines: bool) Error!void {
            if (self.api.get_autocommit(self.db) != 0) return error.DatabaseFailure;
            _ = detection.Name.init(jail) catch return error.InvalidRecord;
            if (try self.jailRetirement(jail) != null) return;
            // Why: At most 64 retirements are open at once, however many jail names the configuration has held.
            var intents: [64]JailRetirementIntent = undefined;
            if (try self.jailRetirements(&intents) == intents.len) return error.StorageLimit;
            var row = try self.statement("INSERT INTO jail_retirements VALUES(?1,?2);");
            defer row.deinit();
            try row.text(1, jail);
            try row.int(2, @intFromBool(keep_ignore_deadlines));
            try row.done();
        }
        pub fn beginJailRetirement(self: *Store, jail: []const u8, keep_ignore_deadlines: bool) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            try self.beginJailRetirementTx(jail, keep_ignore_deadlines);
            try self.commitTransaction();
        }
        pub fn retireJailPage(self: *Store, jail: []const u8, cursor: JailRetirementCursor, max_rows: u8, now_us: i64, clock: effects.Clock) Error!JailRetirementPage {
            _ = detection.Name.init(jail) catch return error.InvalidEffect;
            if (max_rows == 0 or max_rows > 64) return error.InvalidEffect;
            try self.beginWrite();
            errdefer self.rollback();
            return retireJailPageTx(self, jail, cursor, max_rows, now_us, clock) catch |failure| {
                if (failure != error.Interrupted) return failure;
                const prior_rollback = self.rollback_error_code;
                self.rollback_error_code = null;
                self.rollback();
                const clean = !self.reopen_required and self.rollback_error_code == null and self.api.get_autocommit(self.db) != 0;
                if (self.rollback_error_code == null) self.rollback_error_code = prior_rollback;
                if (!clean) return error.Interrupted;
                if (max_rows == 1) return error.MaintenanceWorkExhausted;
                return .{ .next = cursor, .yielded = true };
            };
        }
        fn retireJailPageTx(self: *Store, jail: []const u8, cursor: JailRetirementCursor, max_rows: u8, now_us: i64, clock: effects.Clock) Error!JailRetirementPage {
            const intent = try self.jailRetirement(jail) orelse return error.InvalidRecord;
            try self.effectSchema();
            const now = try self.effectClock(clock);
            if (now_us > now) return error.InvalidEffect;
            var page: JailRetirementPage = .{ .next = cursor };
            while (true) switch (page.next.phase) {
                .owners => {
                    const reason: placement.EndReason = if (intent.keep_ignore_deadlines) .jail_disabled else .jail_retired;
                    const placements = try self.retireJailPlacementsTx(jail, reason, page.next.placement_after, max_rows, now_us);
                    page.next.placement_after = placements.after;
                    page.bans_lifted = placements.retired;
                    if (placements.done) {
                        // Why: Config standing placements spend what the active ones left of the page, so the page stays within max_rows.
                        const budget: u8 = @intCast(max_rows - placements.retired);
                        page.standing_retired = try self.retireJailConfigStandingTx(jail, reason, budget, now_us);
                        if (page.standing_retired < budget) page.next.phase = .detection_evidence;
                    }
                    page.examined = @intCast(placements.retired + page.standing_retired);
                    if (page.examined != 0) break;
                },
                .detection_evidence => {
                    const Child = struct { subject: detection.Subject };
                    var children: [64]Child = undefined;
                    var count: usize = 0;
                    {
                        var rows = try self.statement("SELECT family,subject FROM detection_evidence WHERE jail=?1 ORDER BY family,subject LIMIT ?2;");
                        defer rows.deinit();
                        try rows.text(1, jail);
                        try rows.int(2, max_rows);
                        while (try rows.row()) {
                            children[count] = .{ .subject = try self.decodeRetrySubject(&rows, 0, 1) };
                            count += 1;
                        }
                    }
                    for (children[0..count]) |child| {
                        var row = try self.statement("DELETE FROM detection_evidence WHERE jail=?1 AND family=?2 AND subject=?3;");
                        defer row.deinit();
                        try row.text(1, jail);
                        try Store.bindSubject(&row, &child.subject);
                        try row.done();
                        if (self.api.changes(self.db) != 1) return error.InvalidRetryState;
                        page.deleted_rows += 1;
                        self.ban_delta.tracked -= 1;
                    }
                    if (count < max_rows) page.next.phase = .source_cursors;
                    page.examined = @intCast(count);
                    if (count != 0) break;
                },
                .source_cursors, .pending_receipts => {
                    const phase = page.next.phase;
                    // Why: Text binds are SQLITE_STATIC and column bytes die at the next step, so each key is copied before it is bound.
                    var arena = std.heap.ArenaAllocator.init(self.allocator);
                    defer arena.deinit();
                    var sources: [64][]const u8 = undefined;
                    var count: usize = 0;
                    {
                        var rows = try self.statement(if (phase == .source_cursors) "SELECT source FROM source_cursors WHERE jail=?1 ORDER BY source LIMIT ?2;" else "SELECT source FROM pending_receipts WHERE jail=?1 ORDER BY source LIMIT ?2;");
                        defer rows.deinit();
                        try rows.text(1, jail);
                        try rows.int(2, max_rows);
                        while (try rows.row()) {
                            sources[count] = try arena.allocator().dupe(u8, try rows.boundedBytes(0, store.Limits.source_bytes));
                            count += 1;
                        }
                    }
                    for (sources[0..count]) |source| {
                        var row = try self.statement(if (phase == .source_cursors) "DELETE FROM source_cursors WHERE jail=?1 AND source=?2;" else "DELETE FROM pending_receipts WHERE jail=?1 AND source=?2;");
                        defer row.deinit();
                        try row.text(1, jail);
                        try row.text(2, source);
                        try row.done();
                        if (self.api.changes(self.db) != 1) return error.InvalidRecord;
                        page.deleted_rows += 1;
                    }
                    if (count < max_rows) page.next.phase = if (phase == .source_cursors) .pending_receipts else .manifests;
                    page.examined = @intCast(count);
                    if (count != 0) break;
                },
                .manifests => {
                    const deleted = try self.retireJailManifestTx(jail);
                    if (deleted == 0) {
                        page.next.phase = .timed_entries;
                        continue;
                    }
                    page.examined = 1;
                    page.deleted_rows = deleted;
                    break;
                },
                .timed_entries => {
                    if (intent.keep_ignore_deadlines) page.next.timed_list = 2;
                    if (page.next.timed_list != 1 and page.next.timed_list != 2) return error.InvalidRecord;
                    const Key = struct { address: [64]u8, len: usize, duration: i64 };
                    var keys: [64]Key = undefined;
                    var count: usize = 0;
                    {
                        var rows = try self.statement("SELECT address,duration_s FROM config_timed_entries WHERE list=?1 AND jail=?2 ORDER BY address,duration_s LIMIT ?3;");
                        defer rows.deinit();
                        try rows.int(1, page.next.timed_list);
                        try rows.text(2, jail);
                        try rows.int(3, max_rows);
                        while (try rows.row()) {
                            const address = try rows.boundedBytes(0, 64);
                            keys[count] = .{ .address = undefined, .len = address.len, .duration = try rows.signed(1) };
                            @memcpy(keys[count].address[0..address.len], address);
                            count += 1;
                        }
                    }
                    for (keys[0..count]) |*key| {
                        var row = try self.statement("DELETE FROM config_timed_entries WHERE list=?1 AND jail=?2 AND address=?3 AND duration_s=?4;");
                        defer row.deinit();
                        try row.int(1, page.next.timed_list);
                        try row.text(2, jail);
                        try row.text(3, key.address[0..key.len]);
                        try row.int(4, key.duration);
                        try row.done();
                        if (self.api.changes(self.db) != 1) return error.InvalidRecord;
                        page.deleted_rows += 1;
                    }
                    if (count < max_rows) {
                        if (page.next.timed_list == 1) page.next.timed_list = 2 else page.next.phase = .record_groups;
                    }
                    page.examined = @intCast(count);
                    if (count != 0) break;
                },
                .record_groups => {
                    const progress = try self.retireRecordGroupsTx(intent, max_rows, clock);
                    page.examined = progress.examined;
                    page.deleted_rows = progress.deleted_rows;
                    if (progress.done) page.next.phase = .maintenance_headers;
                    break;
                },
                .maintenance_headers => {
                    const deleted = try self.retireMaintenanceHeadersTx(jail, max_rows, clock);
                    page.examined = deleted;
                    page.deleted_rows = deleted;
                    if (deleted < max_rows) page.next.phase = .finish;
                    break;
                },
                .finish => {
                    page.withdrawal_required = true;
                    break;
                },
                .done => return error.InvalidRecord,
            };
            _ = try self.commitEffectClock(clock);
            try self.commitEffectTransaction(page.bans_lifted != 0);
            return page;
        }
        pub fn finishJailRetirement(self: *Store, proof: JailRetirementFinishProof, clock: effects.Clock) Error!JailRetirementPage {
            try self.beginWrite();
            errdefer self.rollback();
            const jail = proof.intent.jail.slice();
            const intent = try self.jailRetirement(jail) orelse return error.StaleEffect;
            if (intent.keep_ignore_deadlines != proof.intent.keep_ignore_deadlines) return error.StaleEffect;
            const installation = try self.readInstallation();
            const now = try self.effectClock(clock);
            switch (proof.verification) {
                .no_installation => {
                    if (installation != null) return error.StaleEffect;
                },
                .observed => |verified| {
                    const saved = installation orelse return error.InstallationRequired;
                    if (!std.mem.eql(u8, &saved.id, &verified.installation) or verified.publication_epoch != self.effect_publication_epoch) return error.StaleEffect;
                    const revision = try self.integer("SELECT revision FROM effect_clock WHERE singleton=1;");
                    if (revision < 0) return error.InvalidEffect;
                    if (@as(u64, @intCast(revision)) != verified.effect_revision) return error.StaleEffect;
                    if (verified.observed_us > now) return error.InvalidEffect;
                },
            }
            inline for (.{ "detection_evidence", "source_cursors", "pending_receipts", "consumer_manifests", "records", "source_maintenance" }) |table| {
                var row = try self.statement("SELECT 1 FROM " ++ table ++ " WHERE jail=?1 LIMIT 1;");
                defer row.deinit();
                try row.text(1, jail);
                if (try row.row()) return error.StaleEffect;
            }
            {
                var row = try self.statement("SELECT 1 FROM consumer_requirements WHERE manifest_jail=?1 LIMIT 1;");
                defer row.deinit();
                try row.text(1, jail);
                if (try row.row()) return error.StaleEffect;
            }
            for ([_]u8{ 1, 2 }) |list| {
                if (list == 1 and intent.keep_ignore_deadlines) continue;
                var row = try self.statement("SELECT 1 FROM config_timed_entries WHERE list=?1 AND jail=?2 LIMIT 1;");
                defer row.deinit();
                try row.int(1, list);
                try row.text(2, jail);
                if (try row.row()) return error.StaleEffect;
            }
            var page: JailRetirementPage = .{ .next = .{ .phase = .done }, .done = true };
            inline for (.{ "DELETE FROM retry_policies WHERE jail=?1;", "DELETE FROM checkpoints WHERE jail=?1;" }) |sql| {
                try deleteRetirementParent(self, sql, jail);
                page.deleted_rows += @intCast(self.api.changes(self.db));
            }
            {
                // Why: The jail's placer row stays while a record or a standing placement names it; the retention pass reclaims it later.
                var row = try self.statement("UPDATE placer SET retired_seq=(SELECT coalesce(max(seq),0) FROM record) WHERE kind=1 AND name=?1;");
                defer row.deinit();
                try row.text(1, jail);
                try row.done();
            }
            try deleteRetirementParent(self, "DELETE FROM jail_retirements WHERE jail=?1;", jail);
            if (self.api.changes(self.db) != 1) return error.InvalidRecord;
            page.deleted_rows += 1;
            _ = try self.commitEffectClock(clock);
            try self.commitEffectTransaction(false);
            self.source_header_cursor = 0;
            self.source_header_sweep_done = false;
            return page;
        }
        fn deleteRetirementParent(self: *Store, sql: [:0]const u8, jail: []const u8) Error!void {
            var row = try self.statement(sql);
            defer row.deinit();
            try row.text(1, jail);
            try row.done();
        }
        // Why: Text binds are SQLITE_STATIC and column bytes die at the next step, so each name is copied before it is bound.
        const DiscoveryJail = struct { bytes: [64]u8 = @splat(0), len: usize = 0 };

        fn nextPolicyJail(self: *Store, after: ?*const DiscoveryJail) Error!?DiscoveryJail {
            try self.beginRead();
            errdefer self.rollback();
            var found: ?DiscoveryJail = null;
            {
                var row = try self.statement(if (after != null)
                    "SELECT jail FROM retry_policies WHERE jail>?1 ORDER BY jail LIMIT 1;"
                else
                    "SELECT jail FROM retry_policies ORDER BY jail LIMIT 1;");
                defer row.deinit();
                if (after) |key| try row.text(1, key.bytes[0..key.len]);
                if (try row.row()) {
                    const name = try row.boundedBytes(0, 64);
                    var jail = DiscoveryJail{ .len = name.len };
                    @memcpy(jail.bytes[0..name.len], name);
                    found = jail;
                }
            }
            try self.commitTransaction();
            return found;
        }

        pub fn unconfiguredJails(self: *Store, configured: []const []const u8, out: [][64]u8) Error!usize {
            var count: usize = 0;
            var after: ?DiscoveryJail = null;
            while (try nextPolicyJail(self, if (after) |*key| key else null)) |jail| {
                after = jail;
                for (configured) |name| {
                    if (std.mem.eql(u8, name, jail.bytes[0..jail.len])) break;
                } else {
                    if (count == out.len) return error.StorageLimit;
                    out[count] = jail.bytes;
                    count += 1;
                }
            }
            return count;
        }
    };
}
