// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds each jail's ignore list and the global one from literals, runtime entries, deadlines and host addresses; retries host read.
// Holds: Every jail, built-in or custom, excludes the host addresses exactly when it resolves ignoreself; lists swap under the mutex.

const std = @import("std");
const shared = @import("shared");
const config = @import("../config/config.zig");
const consumer_plan = @import("../config/consumer_plan.zig");
const resource = @import("../runtime/resource_budget.zig");
const durable = @import("../store/store.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const ban_scope = @import("../ban/scope.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const build_options = @import("build_options");
const diag_mod = @import("../diag/diag.zig");
const custom_ignore = @import("../detect/ignore.zig");
const RuntimeIgnoreEntry = @import("../store/ignore_entries.zig").RuntimeIgnoreEntry;
const daemon = @import("daemon.zig");
const Jail = daemon.Jail;
const SelfAddresses = shared.self_addresses.SelfAddresses;

// Does:  Tracks the retry of a failed start read of this host's addresses: last cause, current delay, next due time.
pub const SelfAddressRetry = struct {
    cause: anyerror,
    delay_ms: u64,
    due_ms: u64,
};
const self_address_retry_first_ms: u64 = 1000;
const self_address_retry_max_ms: u64 = 60 * 1000;

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const PreparedCustomPolicy = Coordinator.PreparedCustomPolicy;
        const DeadlineMode = Coordinator.DeadlineMode;
        const PreparedIgnoreDeadlines = Coordinator.PreparedIgnoreDeadlines;
        const quiet_interval_ms = Coordinator.quiet_interval_ms;
        const findConfigJail = Coordinator.findConfigJail;

        pub fn ignoreCell(jail: *const Jail) ?**ignore_set.EffectiveIgnore {
            return switch (jail.plan) {
                .file => |plan| plan.ignore_cell,
                .journal => |plan| plan.ignore_cell,
                .internal => null,
            };
        }

        pub fn prepareCustomPolicy(self: *Coordinator, jail: *Jail, cfg: *const config.Config, now_us: i64, initial: bool) !?PreparedCustomPolicy {
            const runtime = jail.consumer orelse return null;
            const assets = jail.custom_plan orelse return error.ConsumerRuntimeNotReady;
            const configured = findConfigJail(cfg, jail.name) orelse return error.UnknownJail;
            const cost = resource.Cost{
                .bytes = @sizeOf(custom_ignore.Snapshot) + custom_ignore.max_entries * @sizeOf(custom_ignore.Entry) + 2 * custom_ignore.max_checkpoint_bytes + custom_ignore.max_file_bytes,
                .allocations = 4,
                .fds = @intFromBool(!initial and configured.ignore_file != null),
            };
            const token = try self.resources.reserve(.configuration, cost);
            var held = false;
            defer if (!held) self.resources.release(token) catch |failure| std.log.err("native: custom policy reservation release failed: {s}", .{@errorName(failure)});
            const next = if (initial)
                try custom_ignore.Snapshot.restore(self.allocator, assets.ignore_options, assets.initial_ignore.payload)
            else
                try consumer_plan.Prepared.buildIgnore(self.allocator, runtime.ignores.live.options, configured.ignoreip orelse cfg.defaults.ignoreip, configured.ignore_file);
            const policy = try runtime.preparePolicy(next, now_us) orelse return null;
            held = true;
            return .{ .policy = policy, .reservation = token };
        }

        fn ignoreLiterals(cfg: *const config.Config, jail_cfg: ?*const config.JailConfig) []const []const u8 {
            const value = jail_cfg orelse return &.{};
            return value.ignoreip orelse cfg.defaults.ignoreip;
        }

        pub fn configuredIgnoreDeadlines(allocator: std.mem.Allocator, store: *durable.Store, name: []const u8, literals: []const []const u8, ignoretime_s: ?u64, mode: DeadlineMode, now_us: i64) ![]?i64 {
            const prepared = try prepareIgnoreDeadlines(allocator, store, name, literals, ignoretime_s, mode, now_us);
            allocator.free(prepared.entries);
            allocator.free(prepared.stored);
            return prepared.literals;
        }

        pub fn prepareIgnoreDeadlines(allocator: std.mem.Allocator, store: *durable.Store, name: []const u8, literals: []const []const u8, ignoretime_s: ?u64, mode: DeadlineMode, now_us: i64) !PreparedIgnoreDeadlines {
            var timed = try allocator.alloc(shared.types.TimedEntry, literals.len);
            errdefer allocator.free(timed);
            const count = try ignore_set.configuredEntries(literals, ignoretime_s, timed);
            timed = try allocator.realloc(timed, count);
            const stored = try allocator.alloc(?i64, count);
            errdefer allocator.free(stored);
            switch (mode) {
                .apply => try store.applyConfigDeadlines(.ignoreip, name, timed, now_us, stored),
                .read => try store.configEntryDeadlines(.ignoreip, name, timed, stored),
                .preview => try store.previewConfigDeadlines(.ignoreip, name, timed, now_us, stored),
            }
            const deadlines = try allocator.alloc(?i64, literals.len);
            var next: usize = 0;
            for (literals, deadlines) |literal, *slot| {
                slot.* = null;
                _ = shared.types.TimedEntry.parse(literal, ignoretime_s) catch continue;
                slot.* = stored[next];
                next += 1;
            }
            return .{ .entries = timed, .stored = stored, .literals = deadlines };
        }

        // Does:  Returns the host addresses a jail excludes: all of own when the jail resolves ignoreself, none otherwise.
        pub fn hostExclusion(cfg: *const config.Config, name: []const u8, own: []const shared.IpAddress) []const shared.IpAddress {
            const jail_cfg = findConfigJail(cfg, name) orelse return &.{};
            return if (config.resolveJailFromConfig(jail_cfg, cfg.defaults).ignoreself) own else &.{};
        }

        // Does:  Points every custom-rule jail at its host exclusion from the live configuration and the current host addresses.
        // Holds: Runs on the worker, or before it starts, with the coordinator mutex held wherever readers can run.
        pub fn publishHostExclusions(self: *Coordinator) void {
            for (self.jails) |*jail| if (jail.custom_plan) |assets| {
                assets.host_addresses = hostExclusion(self.live_cfg, jail.name, self.selfAddressList());
            };
        }

        // Does:  Replaces the host addresses, ends a start-read retry and republishes custom-rule exclusions; the caller holds the mutex.
        pub fn installSelfAddresses(self: *Coordinator, list: SelfAddresses) void {
            if (self.self_addresses) |*old| old.deinit(self.allocator);
            self.self_addresses = list;
            if (self.self_address_retry != null) {
                self.self_address_retry = null;
                std.log.info("native: this host's addresses were read after a failed start read: count={d} addresses={f}; ignoreself jails exclude them", .{ list.addresses.len, HostList{ .items = list.addresses } });
            }
            publishHostExclusions(self);
        }

        // Does:  Rebuilds each ignore list whose host exclusion changes with fresh, then installs fresh and swaps those lists in.
        // Holds: On an error fresh is freed and the current host addresses and ignore lists stay in place.
        pub fn publishSelfAddresses(self: *Coordinator, fresh: SelfAddresses) !void {
            var list = fresh;
            errdefer list.deinit(self.allocator);
            var next_lists: [daemon.max_jails]?*ignore_set.EffectiveIgnore = @as([daemon.max_jails]?*ignore_set.EffectiveIgnore, @splat(null));
            defer for (next_lists) |pending| if (pending) |next| next.deinit(self.allocator);
            const now = self.clock.wallUs();
            for (self.jails, 0..) |*jail, i| {
                if (jail.retiring or ignoreCell(jail) == null) continue;
                if (hostExclusion(self.live_cfg, jail.name, list.addresses).len == 0 and hostExclusion(self.live_cfg, jail.name, self.selfAddressList()).len == 0) continue;
                next_lists[i] = try self.effectiveIgnore(self.live_cfg, jail.name, list.addresses, .read, now);
            }
            self.mutex.lockUncancelable(shared.runtime.io());
            installSelfAddresses(self, list);
            self.mutex.unlock(shared.runtime.io());
            for (self.jails, 0..) |*jail, i| if (next_lists[i]) |next| {
                next_lists[i] = null;
                self.replaceIgnoreList(jail, next);
            };
        }

        // Does:  Retries a failed start read of this host's addresses when due and publishes a success the way a reload does.
        // Holds: The delay doubles from 1 s to a 60 s cap; a failed attempt only updates the cause status reports, and logs nothing.
        pub fn retrySelfAddresses(self: *Coordinator, now_ms: u64) !void {
            const retry = if (self.self_address_retry) |*value| value else return;
            if (now_ms < retry.due_ms) return;
            const failure: anyerror = attempt: {
                const fresh = shared.self_addresses.read(self.allocator) catch |err| break :attempt err;
                publishSelfAddresses(self, fresh) catch |err| break :attempt err;
                return publishGlobalIgnore(self, self.clock.wallUs());
            };
            self.mutex.lockUncancelable(shared.runtime.io());
            retry.cause = failure;
            self.mutex.unlock(shared.runtime.io());
            retry.delay_ms = @min(retry.delay_ms * 2, self_address_retry_max_ms);
            retry.due_ms = now_ms + retry.delay_ms;
        }

        // Does:  Formats a host address list as comma-separated addresses for one log line.
        pub const HostList = struct {
            items: []const shared.IpAddress,
            pub fn format(self: HostList, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                for (self.items, 0..) |address, i| {
                    if (i != 0) try writer.writeByte(',');
                    try address.format(writer);
                }
            }
        };

        pub fn selfAddressList(self: *const Coordinator) []const shared.IpAddress {
            return if (self.self_addresses) |list| list.addresses else &.{};
        }

        // Does:  Reads this host's addresses at start; on failure logs it once and schedules the worker's retry.
        pub fn readSelfAddresses(self: *Coordinator) ?SelfAddresses {
            return shared.self_addresses.read(self.allocator) catch |failure| {
                std.log.warn("native: this host's addresses could not be read: {s}; ignoreself covers no address; retrying every 1 s to 60 s until a read succeeds", .{@errorName(failure)});
                self.self_address_retry = .{ .cause = failure, .delay_ms = self_address_retry_first_ms, .due_ms = self.clock.monotonicMs() + self_address_retry_first_ms };
                return null;
            };
        }

        pub fn effectiveIgnore(self: *Coordinator, cfg: *const config.Config, name: []const u8, own: []const shared.IpAddress, mode: DeadlineMode, now_us: i64) !*ignore_set.EffectiveIgnore {
            const jail_cfg = findConfigJail(cfg, name);
            const literals = ignoreLiterals(cfg, jail_cfg);
            const resolved: ?config.ResolvedJailConfig = if (jail_cfg) |value| config.resolveJailFromConfig(value, cfg.defaults) else null;
            const deadlines = try configuredIgnoreDeadlines(self.allocator, &self.store, name, literals, if (resolved) |value| value.ignoretime_s else null, mode, now_us);
            defer self.allocator.free(deadlines);
            return self.effectiveIgnoreWithDeadlines(cfg, name, own, deadlines, now_us);
        }

        pub fn effectiveIgnoreWithDeadlines(self: *Coordinator, cfg: *const config.Config, name: []const u8, own: []const shared.IpAddress, deadlines: []const ?i64, now_us: i64) !*ignore_set.EffectiveIgnore {
            var runtime: [ignore_set.max_entries_per_part]RuntimeIgnoreEntry = undefined;
            const count = try self.store.ignoreEntries(name, &runtime);
            const jail_cfg = findConfigJail(cfg, name);
            const literals = ignoreLiterals(cfg, jail_cfg);
            return ignore_set.EffectiveIgnore.build(self.allocator, literals, deadlines, runtime[0..count], hostExclusion(cfg, name, own), now_us);
        }

        pub fn previewIgnoreDeadlines(self: *Coordinator, cfg: *const config.Config, name: []const u8, now_us: i64) !PreparedIgnoreDeadlines {
            const jail_cfg = findConfigJail(cfg, name);
            const ignoretime_s = if (jail_cfg) |value| config.resolveJailFromConfig(value, cfg.defaults).ignoretime_s else null;
            return prepareIgnoreDeadlines(self.allocator, &self.store, name, ignoreLiterals(cfg, jail_cfg), ignoretime_s, .preview, now_us);
        }

        pub fn replaceIgnoreList(self: *Coordinator, jail: *Jail, next: *ignore_set.EffectiveIgnore) void {
            const cell = ignoreCell(jail) orelse return next.deinit(self.allocator);
            var runtime_only: u16 = 0;
            for (next.entries) |item| runtime_only += @intFromBool(item.source == .runtime);
            self.mutex.lockUncancelable(shared.runtime.io());
            const previous = cell.*;
            cell.* = next;
            jail.ignore_runtime_only = runtime_only;
            self.mutex.unlock(shared.runtime.io());
            previous.deinit(self.allocator);
        }

        pub fn applyIgnoreDeadlines(self: *Coordinator, cfg: *const config.Config, name: []const u8, now_us: i64) !void {
            const jail_cfg = findConfigJail(cfg, name);
            const ignoretime_s = if (jail_cfg) |value| config.resolveJailFromConfig(value, cfg.defaults).ignoretime_s else null;
            self.allocator.free(try configuredIgnoreDeadlines(self.allocator, &self.store, name, ignoreLiterals(cfg, jail_cfg), ignoretime_s, .apply, now_us));
        }

        fn rebuildIgnoreList(self: *Coordinator, jail: *Jail, now_us: i64) !void {
            if (ignoreCell(jail) == null) return;
            self.replaceIgnoreList(jail, try self.effectiveIgnore(self.live_cfg, jail.name, self.selfAddressList(), .read, now_us));
        }

        pub fn rebuildIgnoreLists(self: *Coordinator) !void {
            publishHostExclusions(self);
            if (self.self_addresses) |list| std.log.info("native: host addresses read: count={d} addresses={f}; ignoreself jails exclude them", .{ list.addresses.len, HostList{ .items = list.addresses } });
            const now = self.clock.wallUs();
            for (self.jails) |*jail| {
                if (ignoreCell(jail) == null) {
                    try self.applyIgnoreDeadlines(self.live_cfg, jail.name, now);
                    continue;
                }
                const next = try self.effectiveIgnore(self.live_cfg, jail.name, self.selfAddressList(), .apply, now);
                if (next.over_bound) std.log.warn(
                    "native: jail={f} has {d} ignore entries ({d} configured, {d} runtime-only), above the {d}-entry limit; all apply; fail2zig ignore add is refused until the count is {d} or less",
                    .{ shared.types.fmtEscapes(jail.name), next.entries.len, next.configured_count, next.entries.len - next.configured_count, ignore_set.distinct_bound, ignore_set.distinct_bound },
                );
                self.replaceIgnoreList(jail, next);
            }
            try publishGlobalIgnore(self, now);
            var stored: [256]durable.Store.IgnoreJailCount = undefined;
            const stored_count = try self.store.ignoreEntryJails(&stored);
            for (stored[0..stored_count]) |item| {
                const name = item.jail[0..item.jail_len];
                if (findConfigJail(self.live_cfg, name) != null) continue;
                std.log.warn("native: {d} runtime ignore entries are stored for jail {f}, which is not configured; they are not effective", .{ item.count, shared.types.fmtEscapes(name) });
            }
        }

        pub fn publishGlobalIgnore(self: *Coordinator, now_us: i64) !void {
            return publishGlobalIgnoreTo(self, self.effects orelse return, now_us);
        }

        // Does:  Hands every jail's effective ignore list, or the [defaults] list when no jail holds one, to the manager's global list.
        // Holds: The global list is replaced under the mutex, so globalIgnored never reads one being freed.
        pub fn publishGlobalIgnoreTo(self: *Coordinator, manager: *effect_runtime.Manager, now_us: i64) !void {
            var lists: [daemon.max_jails][]const ignore_set.Item = undefined;
            var count: usize = 0;
            for (self.jails) |*jail| {
                if (jail.retiring) continue;
                const cell = ignoreCell(jail) orelse continue;
                lists[count] = cell.*.entries;
                count += 1;
            }
            var defaults: ?*ignore_set.EffectiveIgnore = null;
            defer if (defaults) |list| list.deinit(self.allocator);
            if (count == 0) {
                const cfg = self.live_cfg;
                const own: []const shared.IpAddress = if (cfg.defaults.ignoreself) self.selfAddressList() else &.{};
                defaults = try ignore_set.EffectiveIgnore.build(self.allocator, cfg.defaults.ignoreip, &.{}, &.{}, own, now_us);
                lists[0] = defaults.?.entries;
                count = 1;
            }
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            const diag_span = if (comptime build_options.diag) diag_mod.enter(.ignore_rebuild) else {};
            defer if (comptime build_options.diag) diag_mod.leave(diag_span);
            try manager.publishIgnore(lists[0..count], now_us);
        }

        // Does:  The source of the global ignore entry covering the scope; null when none does or no firewall manager runs.
        // Holds: The manager and its list are read under the mutex, so the worker and the query thread may both call it.
        pub fn globalIgnored(self: *Coordinator, scope: ban_scope.Scope) ?ignore_set.Source {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            const manager = self.effects orelse return null;
            return manager.ignoreCovering(scope);
        }

        pub fn ignoreSourceText(source: ?ignore_set.Source) ?[]const u8 {
            return switch (source orelse return null) {
                .config => "config",
                .runtime => "runtime",
                .both => "config+runtime",
                .self => "self",
            };
        }

        pub fn expireIgnoreEntries(self: *Coordinator, now_ms: u64) !void {
            if (self.last_ignore_expiry_ms) |last| if (now_ms -| last < quiet_interval_ms) return;
            self.last_ignore_expiry_ms = now_ms;
            const now = self.clock.wallUs();
            var changed: [256]durable.Store.IgnoreJailCount = undefined;
            const count = try self.store.expireIgnoreEntries(now, &changed);
            for (changed[0..count]) |item| std.log.info("native: jail={f} {d} runtime ignore entries expired", .{ shared.types.fmtEscapes(item.jail[0..item.jail_len]), item.count });
            var rebuilt = false;
            for (self.jails) |*jail| {
                const cell = ignoreCell(jail) orelse continue;
                var due = if (cell.*.next_deadline_us) |deadline| deadline <= now else false;
                for (changed[0..count]) |item| due = due or std.mem.eql(u8, item.jail[0..item.jail_len], jail.name);
                if (!due) continue;
                try rebuildIgnoreList(self, jail, now);
                rebuilt = true;
            }
            if (rebuilt) try publishGlobalIgnore(self, now);
        }
    };
}
