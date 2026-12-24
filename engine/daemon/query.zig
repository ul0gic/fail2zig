// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds the status, ban list, metrics, health and version 1 query pages from published daemon state and the read-only store.
// Holds: Published state is copied while the coordinator mutex is held; rendering and store reads run only after it is released.

const std = @import("std");
const shared = @import("shared");
const config = @import("../config/config.zig");
const detection = @import("../detect/detection_record.zig");
const effect_runtime = @import("../runtime/effect_runtime.zig");
const firewall_observation = effect_runtime.observation;
const retry = @import("../detect/retry.zig");
const ban_scope = @import("../ban/scope.zig");
const durable = @import("../store/store.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const custom_ignore = @import("../detect/ignore.zig");
const dns = @import("../detect/dns.zig");
const native_banip = @import("../config/banip.zig");
const query_v1 = @import("../net/query_v1.zig");
const metrics_mod = @import("../diag/metrics.zig");
const readiness = @import("../platform/readiness.zig");
const resource = @import("../runtime/resource_budget.zig");
const ban_origin = @import("../effect/ban_origin.zig");
const daemon = @import("daemon.zig");
const max_jails = daemon.max_jails;

pub const LossJson = struct { sequence: u64, wall_us: i64, reason: []const u8, inode: u64, committed_offset: u64, observed_size: ?u64 };
pub const SourceJson = struct {
    jail: []const u8,
    kind: []const u8,
    path: ?[]const u8,
    on_truncation: ?[]const u8,
    state: []const u8,
    cause: ?[]const u8,
    loss_reason: ?[]const u8,
    inode: ?u64,
    committed_offset: ?u64,
    observed_size: ?u64,
    repair: ?[]const u8,
    loss_events: u16,
    last_loss: ?LossJson,
    oversized_rejections: ?u64 = null,
    unread_files: ?u64 = null,
};

pub const legacy_allowance = shared.protocol.max_payload_size - 16;
pub const BanCapture = struct { name: []const u8, entries: []const shared.types.TimedEntry };
const capture_padding = capturePadding(max_jails);
pub const status_capture_bytes = query_v1.max_response_bytes + max_jails * daemon.max_source_status_per_jail * @sizeOf(SourceJson) + capture_padding;
// Why: Every JSON string costs at least two quote bytes, so a config view that fits the response bound has at most half as many strings.
const config_capture_bytes = query_v1.max_response_bytes + (query_v1.max_response_bytes / 2) * @sizeOf([]const u8) + max_jails * @sizeOf(query_v1.JailConfig) + capture_padding;
const match_capture_bytes = query_v1.max_items_per_page * retry.max_evidence_text_bytes;
// Why: A records page holds its decoded rows in the query's arena, so the query's cost counts the largest page.
const records_capture_bytes = query_v1.max_records_per_page * @sizeOf(durable.Store.record_reads.Record) + capture_padding;
const scopes_capture_bytes = query_v1.max_items_per_page * (64 + @sizeOf(query_v1.ScopesView.Group) + @sizeOf(query_v1.ScopeItem)) + native_banip.max_banip_entries * @sizeOf(shared.types.TimedEntry) + capture_padding;
const scopes_detail_capture_bytes = scopes_capture_bytes + match_capture_bytes;
// Why: One retry absorbs a publication that lands mid-copy, and a third attempt covers a settlement followed by its readback publication.
const scopes_page_attempts: usize = 3;
// Does:  The text of one running jail's row: its name, its ignore_file path and, with rule files, its configured hostnames.
const ignore_jail_text: usize = 64 + std.fs.max_path_bytes + custom_ignore.max_hostnames * 254;
// Does:  What the row of one running jail takes at its largest.
const ignore_jail_bytes: usize = ignore_jail_text + custom_ignore.max_hostnames * @sizeOf([]const u8) + @sizeOf(IgnoreProjection) +
    (custom_ignore.max_entries + @as(usize, shared.self_addresses.max_self_addresses)) * @sizeOf(ignore_set.Item);
// Why: A name's row holds at least its address field, so a page that fits the response bound has no more names than this.
pub const max_ignore_names: usize = query_v1.max_response_bytes / "{\"address\":\"\"},".len;
// Does:  What building the list of a built-in jail that is not running takes at its largest, without the text of its entries.
pub const ignore_list_bytes: usize = 2 * (2 * ignore_set.max_entries_per_part + shared.self_addresses.max_self_addresses) * @sizeOf(ignore_set.Item) +
    @sizeOf(ignore_set.EffectiveIgnore) + ignore_set.max_entries_per_part * (@sizeOf([]const u8) + @sizeOf(shared.types.TimedEntry) + 2 * @sizeOf(?i64));
const ignore_names_bytes: usize = query_v1.max_response_bytes + max_ignore_names * @sizeOf([]const u8) + ignore_list_bytes + @sizeOf(IgnoreProjection) +
    ignore_set.max_entries_per_part * (shared.types.IgnoreEntry.max_text_bytes + 1 + shared.duration.max_text_bytes);
// Why: A page shows every running jail or one that is not running, and one with rule files needs less than either.
pub const ignore_capture_bytes = @max(max_jails * ignore_jail_bytes, ignore_names_bytes) +
    shared.self_addresses.max_self_addresses * @sizeOf(shared.IpAddress) + capture_padding;
comptime {
    // Why: The capture's text limit is the response bound, so the text of a page of running jails has to stay under it.
    std.debug.assert(max_jails * ignore_jail_text <= query_v1.max_response_bytes);
}
const lists_capture_bytes = @import("query_lists.zig").capture_bytes + capture_padding;
const loop_capture_bytes = @max(status_capture_bytes, config_capture_bytes);
const reader_capture_bytes = @max(@max(records_capture_bytes, lists_capture_bytes), @max(scopes_detail_capture_bytes, ignore_capture_bytes));

// Does:  The most that alignment can add to the copies of this many jails.
pub fn capturePadding(jails: usize) usize {
    return (jails * 12 + 4) * (@alignOf(u128) - 1);
}

pub fn queryCaptureCost() resource.Cost {
    // Why: The event loop and the reader can each hold one capture, one rendered response and its final owned copy at the same time.
    const expiry_scratch = native_banip.max_banip_entries * (@sizeOf(ExpiredBan) + @sizeOf(?i64));
    const capture_stack = @sizeOf(custom_ignore.Entry) + @sizeOf(dns.Name) + expiry_scratch + config.max_configured_jails * @sizeOf(detection.Name) + max_jails * @sizeOf(BanCapture) + (max_jails + 1) * @sizeOf(IgnoreJail) + @sizeOf(metrics_mod.Snapshot);
    return .{ .bytes = loop_capture_bytes + reader_capture_bytes + 2 * 2 * query_v1.max_response_bytes + capture_stack, .allocations = 2 * 6, .fds = 0 };
}
pub const ExpiredBan = struct { entry: shared.types.IgnoreEntry, decision_id: [32]u8, expires_us: i64, config_index: u16 };
pub const IgnoreJail = struct {
    name: []const u8,
    enabled: bool,
    ignore_file: ?[]const u8,
    items: ?[]ignore_set.Item,
    hostnames: [][]const u8 = &.{},
    custom: bool = false,
    literals: []const []const u8 = &.{},
    ignoretime_s: ?u64,
    host: []const shared.IpAddress,
};
pub const IgnoreProjection = struct { items: []ignore_set.Item, hostnames: [][]const u8 };
pub const CaptureMemory = struct {
    backing: []u8,
    fixed: std.heap.FixedBufferAllocator,
    // Why: The store reports SQLITE_NOMEM as the same error.OutOfMemory, so only this field tells that the block was too small.
    full: bool = false,
    strings: usize = 0,
    pub fn init(a: std.mem.Allocator, capacity: usize) !CaptureMemory {
        const backing = try a.alloc(u8, capacity);
        return .{ .backing = backing, .fixed = std.heap.FixedBufferAllocator.init(backing) };
    }
    pub fn deinit(self: *CaptureMemory, a: std.mem.Allocator) void {
        a.free(self.backing);
    }
    pub fn reset(self: *CaptureMemory) void {
        self.fixed.reset();
        self.full = false;
        self.strings = 0;
    }
    pub fn allocator(self: *CaptureMemory) std.mem.Allocator {
        const Fixed = std.heap.FixedBufferAllocator;
        return .{ .ptr = &self.fixed, .vtable = &.{ .alloc = alloc, .resize = Fixed.resize, .remap = Fixed.remap, .free = Fixed.free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const fixed: *std.heap.FixedBufferAllocator = @ptrCast(@alignCast(ctx));
        const self: *CaptureMemory = @alignCast(@fieldParentPtr("fixed", fixed));
        return std.heap.FixedBufferAllocator.alloc(ctx, len, alignment, ret_addr) orelse {
            self.full = true;
            return null;
        };
    }
    pub fn text(self: *CaptureMemory, value: []const u8) ![]const u8 {
        if (value.len > query_v1.max_response_bytes - self.strings) return error.ResponseTooLarge;
        self.strings += value.len;
        return self.allocator().dupe(u8, value);
    }
    pub fn texts(self: *CaptureMemory, values: []const []const u8) ![]const []const u8 {
        if (values.len > query_v1.max_response_bytes / 2) return error.ResponseTooLarge;
        const result = try self.allocator().alloc([]const u8, values.len);
        for (values, result) |value, *slot| slot.* = try self.text(value);
        return result;
    }
};

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const CaptureFence = struct {
            generation: [32]u8,
            epoch: ?u64,
            confirmation_revision: ?u64,
            health_generation: @FieldType(@FieldType(Coordinator, "published_health"), "generation"),
            pending: bool,
            names: [max_jails]detection.Name = undefined,
            count: usize,
        };
        fn captureFence(self: *const Coordinator) !CaptureFence {
            var result = CaptureFence{
                .generation = self.published_generation,
                .epoch = self.owner_read_epoch,
                .confirmation_revision = self.owner_confirmation_revision,
                .health_generation = self.published_health.generation,
                .pending = self.owner_publication_pending,
                .count = self.jails.len,
            };
            for (self.jails, 0..) |jail, i| result.names[i] = try detection.Name.init(jail.name);
            return result;
        }
        fn fenceMatches(self: *const Coordinator, fence: *const CaptureFence) bool {
            if (!std.mem.eql(u8, &fence.generation, &self.published_generation) or fence.epoch != self.owner_read_epoch or
                fence.confirmation_revision != self.owner_confirmation_revision or fence.health_generation != self.published_health.generation or
                fence.pending != self.owner_publication_pending or fence.count != self.jails.len) return false;
            for (self.jails, fence.names[0..fence.count]) |jail, name| if (!std.mem.eql(u8, jail.name, name.slice())) return false;
            return true;
        }
        const findConfigJail = Coordinator.findConfigJail;
        const continuityRender = Coordinator.continuityRender;
        const recordsRender = Coordinator.recordsRender;
        const listsRender = Coordinator.listsRender;
        const ignoreRender = Coordinator.ignoreRender;
        const monotonic = Coordinator.monotonic;
        const observationMs = Coordinator.observationMs;
        const statusRender = Coordinator.statusRender;
        pub const redacted_text = "<redacted>";
        pub fn captureBan(self: *const Coordinator, memory: *CaptureMemory, name: []const u8) !BanCapture {
            const jail_cfg = findConfigJail(self.live_cfg, name) orelse return .{ .name = name, .entries = &.{} };
            const literals = jail_cfg.banip orelse self.live_cfg.defaults.banip;
            const entries = try memory.fixed.allocator().alloc(shared.types.TimedEntry, literals.len);
            for (literals, entries) |literal, *entry| entry.* = try shared.types.TimedEntry.parse(literal, null);
            return .{ .name = name, .entries = entries };
        }
        pub fn readExpired(reader: *durable.Store, ban: BanCapture, now_us: i64, output: []ExpiredBan) !usize {
            var deadlines: [native_banip.max_banip_entries]?i64 = undefined;
            try reader.configEntryDeadlines(.banip, ban.name, ban.entries, deadlines[0..ban.entries.len]);
            var count: usize = 0;
            for (ban.entries, deadlines[0..ban.entries.len], 0..) |item, deadline, index| {
                const expires = deadline orelse continue;
                if (expires > now_us) continue;
                const entry = ban_origin.BanListEntry{ .entry = item.entry, .jail = ban.name, .duration_s = item.duration_s };
                output[count] = .{ .entry = item.entry, .decision_id = entry.decisionId(), .expires_us = expires, .config_index = @intCast(index) };
                count += 1;
            }
            return count;
        }
        // Holds: The read transaction stays open only when the store's latest config generation is published and equals the captured one.
        pub fn beginConfigRead(reader: *durable.Store, generation: [32]u8) !void {
            try reader.beginRead();
            errdefer reader.rollback();
            const head = try reader.latestConfigGeneration() orelse return error.InvalidatedCursor;
            if (!head.published or !std.mem.eql(u8, &head.generation, &generation)) return error.InvalidatedCursor;
        }
        pub fn unchanged(self: *Coordinator, generation: [32]u8) bool {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return std.mem.eql(u8, &generation, &self.published_generation);
        }
        fn expiredScopeItem(expired: ExpiredBan) !query_v1.ScopeItem {
            return .{
                .scope = try query_v1.projectScope(ban_scope.Scope.fromEntry(expired.entry)),
                .lease = .finite,
                .deadline_us = expired.expires_us,
                .decision_id = expired.decision_id,
                .confirmed = false,
                .ban_count = 0,
                .origin = .config,
                .expired = true,
            };
        }
        fn jailNameLess(self: *const Coordinator, a: usize, b: usize) bool {
            return std.mem.lessThan(u8, self.jails[a].name, self.jails[b].name);
        }
        fn jailOrder(self: *const Coordinator, order: *[max_jails]usize) void {
            for (self.jails, 0..) |_, i| order[i] = i;
            std.sort.pdq(usize, order[0..self.jails.len], self, jailNameLess);
        }
        fn compareScope(scope: ban_scope.Scope, owner: daemon.OperatorOwner) std.math.Order {
            return effect_runtime.scopeOrder(scope, owner.scope.canonical);
        }
        pub fn firewallOrigin(ctx: ?*anyopaque, scope: ban_scope.Scope) ?shared.types.Origin {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            if (self.startup_installation == null) return null;
            var order: [max_jails]usize = undefined;
            jailOrder(self, &order);
            for (order[0..self.jails.len]) |slot| {
                const range = self.jails[slot].owner_range;
                const owners = self.owner_active[range.start..][0..range.len];
                const first = std.sort.lowerBound(daemon.OperatorOwner, owners, scope, compareScope);
                if (first < owners.len and compareScope(scope, owners[first]) == .eq) return owners[first].origin;
            }
            return null;
        }
        pub fn firewallRead(ctx: ?*anyopaque, request: firewall_observation.PageRequest, out: *firewall_observation.Page) anyerror!void {
            const cache: *firewall_observation.Cache = @ptrCast(@alignCast(ctx.?));
            try cache.readPage(request, out);
        }
        fn copyConfig(self: *Coordinator, memory: *CaptureMemory, redact: bool) !query_v1.ConfigView {
            const cfg = self.live_cfg;
            const jails = try memory.fixed.allocator().alloc(query_v1.JailConfig, self.jails.len);
            var string_slots: usize = 0;
            for (self.jails, jails) |jail, *row| {
                const source = findConfigJail(cfg, jail.name);
                const paths = if (source) |value| value.logpath else &.{};
                const ignores = if (source) |value| value.ignoreip orelse cfg.defaults.ignoreip else &.{};
                string_slots = std.math.add(usize, string_slots, paths.len + ignores.len) catch return error.ResponseTooLarge;
                if (string_slots > query_v1.max_response_bytes / 2) return error.ResponseTooLarge;
                const owned_paths = try memory.fixed.allocator().alloc([]const u8, paths.len);
                for (paths, owned_paths) |value, *owned| owned.* = if (redact) redacted_text else try memory.text(value);
                const owned_ignores = try memory.fixed.allocator().alloc([]const u8, ignores.len);
                for (ignores, owned_ignores) |value, *owned| owned.* = if (redact) redacted_text else try memory.text(value);
                row.* = .{
                    .name = try memory.text(jail.name),
                    .enabled = jail.admin_enabled,
                    .filter = try memory.text(if (source) |value| value.filter else ""),
                    .source = @tagName(jail.plan),
                    .logpath = owned_paths,
                    .maxretry = jail.policy.maxretry,
                    .findtime = @intCast(@divTrunc(jail.policy.window_us, 1_000_000)),
                    .bantime = if (jail.policy.duration == .finite_us) @intCast(@divTrunc(jail.policy.duration.finite_us, 1_000_000)) else 0,
                    .bantime_permanent = jail.policy.duration == .permanent,
                    .banaction = if (self.jailEnforces(&jail)) self.published_backend else "log-only",
                    .ignoreip = owned_ignores,
                    .history_max_matches = @min(
                        cfg.global.history_max_matches,
                        if (source) |value| value.history_max_matches orelse cfg.global.history_max_matches else cfg.global.history_max_matches,
                    ),
                    .history_max_matches_inherited = if (source) |value| value.history_max_matches == null else true,
                };
            }
            return .{
                .jails = jails,
                .global = .{
                    .log_level = @tagName(cfg.global.log_level),
                    .firewall = @tagName(cfg.global.firewall),
                    .metrics_enabled = cfg.global.metrics_enabled,
                    .metrics_bind = try memory.text(cfg.global.metrics_bind),
                    .metrics_port = cfg.global.metrics_port,
                    .socket_path = if (redact) redacted_text else try memory.text(cfg.global.socket_path),
                    .state_file = if (redact) redacted_text else try memory.text(cfg.global.state_file),
                    .dns_server = if (redact) redacted_text else if (cfg.global.dns_server) |value| try memory.text(value) else null,
                    .timezone_root = if (redact) redacted_text else try memory.text(cfg.global.timezone_root),
                    .history_max_matches = cfg.global.history_max_matches,
                },
            };
        }
        const ScopeGroup = struct { name: detection.Name, slot: ?usize, owners: daemon.OwnerRange, enforcing: bool };
        const ScopeGroups = struct {
            order: [max_jails]usize = undefined,
            configured: usize = 0,
            owner: usize = 0,

            fn init(self: *const Coordinator, first: []const u8) ScopeGroups {
                var walk = ScopeGroups{};
                jailOrder(self, &walk.order);
                while (walk.configured < self.jails.len and
                    std.mem.lessThan(u8, self.jails[walk.order[walk.configured]].name, first)) walk.configured += 1;
                walk.owner = std.sort.partitionPoint(daemon.OperatorOwner, self.owner_active[0..self.owner_count], first, daemon.OperatorOwner.beforeJail);
                return walk;
            }

            // Why: Configured jails can have only expired entries, while imports and removed jails have only published owners.
            fn next(walk: *ScopeGroups, self: *const Coordinator, fence: *const CaptureFence) ?ScopeGroup {
                const owners = self.owner_active[walk.owner..self.owner_count];
                if (walk.configured < fence.count) {
                    const slot = walk.order[walk.configured];
                    const name = fence.names[slot];
                    if (owners.len == 0 or !std.mem.lessThan(u8, owners[0].jail.slice(), name.slice())) {
                        walk.configured += 1;
                        const jail = &self.jails[slot];
                        walk.owner += jail.owner_range.len;
                        const enforcing = self.jailEnforces(jail);
                        return .{ .name = name, .slot = slot, .owners = if (enforcing) jail.owner_range else .{}, .enforcing = enforcing };
                    }
                }
                if (owners.len == 0) return null;
                const name = owners[0].jail;
                const len = std.sort.partitionPoint(daemon.OperatorOwner, owners, name.slice(), daemon.OperatorOwner.throughJail);
                const range = daemon.OwnerRange{ .start = walk.owner, .len = len };
                walk.owner += len;
                return .{ .name = name, .slot = null, .owners = range, .enforcing = true };
            }
        };

        // Holds: Every group is copied under the same publication fence, and every stored row comes from one read transaction.
        fn copyScopes(self: *Coordinator, memory: *CaptureMemory, query: query_v1.Query, fence: *const CaptureFence) !query_v1.ScopesView {
            const allocator = memory.fixed.allocator();
            const cursor = if (query.cursor) |text| try query_v1.Cursor.decode(text) else null;
            if (cursor) |position| if (query.jail) |jail| {
                if (!std.mem.eql(u8, jail, position.jail.slice())) return error.InvalidatedCursor;
            };
            const storage = try allocator.alloc(query_v1.ScopeItem, query.limit);
            const groups = try allocator.alloc(query_v1.ScopesView.Group, query.limit);
            const reader = if (self.history_reader) |*value| value else return error.HistoryUnavailable;
            try beginConfigRead(reader, fence.generation);
            errdefer reader.rollback();
            var walk: ScopeGroups = undefined;
            const now, const known = sample: {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (!fenceMatches(self, fence)) return error.InvalidatedCursor;
                walk = ScopeGroups.init(self, if (cursor) |position| position.jail.slice() else query.jail orelse "");
                break :sample .{ self.observationWall() orelse self.start_us, self.confirmationKnown(monotonic(self)) };
            };
            var expired: [native_banip.max_banip_entries]ExpiredBan = undefined;
            var selected = false;
            var filled: usize = 0;
            var grouped: usize = 0;
            var last: ?query_v1.Cursor = null;
            var more = false;
            while (!more) {
                var ban: ?BanCapture = null;
                var after_expired: ?u16 = null;
                const begin = filled;
                const group = capture: {
                    self.mutex.lockUncancelable(shared.runtime.io());
                    defer self.mutex.unlock(shared.runtime.io());
                    if (!fenceMatches(self, fence)) return error.InvalidatedCursor;
                    const group = walk.next(self, fence) orelse break;
                    if (query.jail) |jail| if (!std.mem.eql(u8, jail, group.name.slice())) break;
                    selected = true;
                    if (group.enforcing and fence.pending) return error.HistoryUnavailable;
                    const owners = self.owner_active[group.owners.start..][0..group.owners.len];
                    var start: usize = 0;
                    if (cursor) |position| if (std.mem.eql(u8, position.jail.slice(), group.name.slice())) {
                        switch (position.after) {
                            .live => |key| start = std.sort.upperBound(daemon.OperatorOwner, owners, key, daemon.OperatorOwner.comparePosition),
                            .expired => |index| {
                                if (group.slot == null) return error.InvalidatedCursor;
                                after_expired = index;
                                start = owners.len;
                            },
                        }
                    };
                    const take = @min(storage.len - filled, owners.len - start);
                    for (owners[start..][0..take], group.owners.start + start..) |owner, index| {
                        storage[filled] = .{
                            .scope = try query_v1.projectScope(owner.scope.canonical),
                            .lease = if (owner.lease == .permanent) .permanent else .finite,
                            .deadline_us = if (owner.lease == .finite) owner.lease.finite else null,
                            .decision_id = owner.decision_id,
                            .confirmed = if (known) self.owner_confirmed[index] and owner.lease.live(now) else null,
                            .ban_count = owner.ordinal,
                            .origin = owner.origin,
                            .placement_id = owner.placement_id,
                            .strike = owner.strike,
                            .held = if (owner.held) |held| @tagName(held) else null,
                        };
                        filled += 1;
                    }
                    if (take != 0) last = .{ .jail = group.name, .after = .{ .live = owners[start + take - 1].position() } };
                    more = start + take < owners.len;
                    if (!more) if (group.slot) |slot| {
                        ban = try self.captureBan(memory, fence.names[slot].slice());
                    };
                    break :capture group;
                };
                const live_end = filled;
                if (ban) |value| {
                    defer allocator.free(value.entries);
                    const count = try readExpired(reader, value, now, &expired);
                    var start: usize = 0;
                    if (after_expired) |index| {
                        while (start < count and expired[start].config_index < index) start += 1;
                        if (start == count or expired[start].config_index != index) return error.InvalidatedCursor;
                        start += 1;
                    }
                    const take = @min(storage.len - filled, count - start);
                    for (expired[start..][0..take]) |entry| {
                        storage[filled] = try expiredScopeItem(entry);
                        filled += 1;
                    }
                    if (take != 0) last = .{ .jail = group.name, .after = .{ .expired = expired[start + take - 1].config_index } };
                    more = start + take < count;
                }
                if (query.details) for (storage[begin..live_end]) |*item| {
                    item.match = try reader.recordMatch(allocator, item.placement_id.?);
                };
                if (filled != begin) {
                    groups[grouped] = .{ .jail = if (group.name.len == 0) null else try memory.text(group.name.slice()), .items = storage[begin..filled] };
                    grouped += 1;
                }
                if (query.jail != null) break;
            }
            if (query.jail != null and !selected) return if (cursor != null) error.InvalidatedCursor else error.UnknownJail;
            try reader.commitTransaction();
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            if (!fenceMatches(self, fence)) return error.InvalidatedCursor;
            return .{ .groups = groups[0..grouped], .next = if (more) last else null };
        }
        // Does:  Copies a scopes page; a cursorless request whose publication moved mid-copy is recopied from a fresh fence.
        // Holds: Each attempt starts from an empty capture and a fence taken under the mutex, so a page holds one publication's rows.
        fn copyScopesPage(self: *Coordinator, memory: *CaptureMemory, query: query_v1.Query, fence: *CaptureFence, generation: *[32]u8) !query_v1.ScopesView {
            var attempt: usize = 1;
            while (true) : (attempt += 1) {
                return copyScopes(self, memory, query, fence) catch |err| {
                    if (err != error.InvalidatedCursor or attempt == scopes_page_attempts or query.cursor != null) return err;
                    memory.reset();
                    self.mutex.lockUncancelable(shared.runtime.io());
                    defer self.mutex.unlock(shared.runtime.io());
                    generation.* = self.published_generation;
                    fence.* = try captureFence(self);
                    continue;
                };
            }
        }
        pub fn queryResponse(self: *Coordinator, a: std.mem.Allocator, body: []const u8, peer_class: query_v1.PeerClass) !shared.Response {
            var arena_state = std.heap.ArenaAllocator.init(a);
            defer arena_state.deinit();
            const query = switch (try query_v1.admit(arena_state.allocator(), body, peer_class)) {
                .query => |admitted| admitted,
                .failure => |failure| return .{ .err = .{ .code = failure.code, .message = try a.dupe(u8, failure.message) } },
            };
            return self.queryAnswer(a, query, peer_class);
        }
        // Does:  Answers an admitted query, on the reader's thread when it reads SQLite and on the event loop when it does not.
        pub fn queryAnswer(self: *Coordinator, a: std.mem.Allocator, query: query_v1.Query, peer_class: query_v1.PeerClass) !shared.Response {
            return queryResponseInner(self, a, query, peer_class) catch |failure| switch (failure) {
                error.ResponseTooLarge => .{ .err = .{ .code = 413, .message = try a.dupe(u8, "response exceeds 1 MiB") } },
                error.BadCursor => .{ .err = .{ .code = 400, .message = try a.dupe(u8, "cursor is malformed") } },
                error.UnknownJail => .{ .err = .{ .code = 404, .message = try a.dupe(u8, "unknown jail") } },
                error.InvalidatedCursor => .{ .err = .{ .code = 409, .message = try a.dupe(u8, query_v1.conflictMessage(query.cursor != null)) } },
                error.HistoryUnavailable => .{ .err = .{ .code = 503, .message = try a.dupe(u8, "query source is not available") } },
                else => return failure,
            };
        }
        fn queryResponseInner(self: *Coordinator, a: std.mem.Allocator, query: query_v1.Query, peer_class: query_v1.PeerClass) !shared.Response {
            const requested_kind = query.kind;
            if (requested_kind == .stats) {
                self.mutex.lockUncancelable(shared.runtime.io());
                var snapshot = self.published_stats;
                const generation = if (snapshot.available) self.stats_generation else self.published_generation;
                const now_ms = observationMs();
                const now_wall = self.observationWall();
                const observation = self.worker_observation.read(now_ms, now_wall);
                if (snapshot.available) {
                    const effect_ms = monotonic(self);
                    const known = self.knowledge(effect_ms) orelse .none;
                    snapshot.knowledge = @tagName(known);
                    snapshot.knowledge_age_ms = if (known == .none) null else self.knowledgeAgeMs(effect_ms);
                    if (known == .none) snapshot.last_observed_installed = null;
                    if (!observation.clock_uncertain) {
                        if (now_ms) |now| if (self.stats_published_ms) |then| {
                            if (now >= then) snapshot.snapshot_age_ms = now - then;
                        };
                        if (now_wall) |now| snapshot.uptime_seconds = @intCast(@max(0, @divTrunc(now -| self.start_us, 1_000_000)));
                    }
                } else {
                    snapshot.reason = if (self.backend_failure != null or self.suppress_enforcement) "backend_unavailable" else if (self.startup_backend != null) "not_published" else "log_only";
                    snapshot.backend = if (self.startup_backend) |backend| @tagName(backend) else null;
                }
                self.mutex.unlock(shared.runtime.io());
                const result = try query_v1.handle(a, query, peer_class, generation, .{ .stats = snapshot });
                return switch (result) {
                    .payload => |bytes| .{ .ok = .{ .payload = bytes } },
                    .failure => |failure| .{ .err = .{ .code = failure.code, .message = try a.dupe(u8, failure.message) } },
                };
            }
            const firewall_request = requested_kind == .firewall;
            const requested_details = query.details;
            const capture_needed = requested_kind == .config or requested_kind == .scopes;
            var memory: ?CaptureMemory = if (capture_needed) try CaptureMemory.init(
                a,
                if (requested_kind == .config) config_capture_bytes else if (requested_details) scopes_detail_capture_bytes else scopes_capture_bytes,
            ) else null;
            defer if (memory) |*value| value.deinit(a);
            var generation: [32]u8 = undefined;
            var config_view: ?query_v1.ConfigView = null;
            var scopes_view: ?query_v1.ScopesView = null;
            var firewall_source: ?query_v1.FirewallSource = null;
            var standing_view: @TypeOf(self.published_standing) = null;
            var fence: ?CaptureFence = null;
            var health_report: ?readiness.Report = null;
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                generation = self.published_generation;
                if (requested_kind == .health) health_report = self.readinessLocked();
                if (firewall_request or requested_kind == .scopes) fence = try captureFence(self);
                if (firewall_request) {
                    firewall_source = if (self.firewall_observation_cache) |cache| .{ .cache = .{
                        .ctx = cache,
                        .read = firewallRead,
                        .origin_ctx = self,
                        .origin = firewallOrigin,
                    } } else .{ .unavailable = self.firewall_observation_unavailable };
                    standing_view = self.published_standing;
                } else if (requested_kind == .config) config_view = try copyConfig(self, &memory.?, peer_class == .monitor);
            }
            if (requested_kind == .scopes) scopes_view = try copyScopesPage(self, &memory.?, query, &fence.?, &generation);
            const result = try query_v1.handle(
                a,
                query,
                peer_class,
                generation,
                .{
                    .status = .{ .ctx = self, .render = statusRender },
                    .health = health_report,
                    .config = config_view,
                    .scopes = scopes_view,
                    .records = .{ .ctx = self, .render = recordsRender },
                    .lists = .{ .ctx = self, .render = listsRender },
                    .firewall = firewall_source,
                    .standing = standing_view,
                    .ignore = .{ .ctx = self, .render = ignoreRender },
                    .continuity = .{ .ctx = self, .render = continuityRender },
                },
            );
            if (requested_kind == .ignore and !self.unchanged(generation)) {
                result.deinit(a);
                return error.InvalidatedCursor;
            }
            if (firewall_request) {
                self.mutex.lockUncancelable(shared.runtime.io());
                const coherent = fenceMatches(self, &fence.?);
                self.mutex.unlock(shared.runtime.io());
                if (!coherent) {
                    result.deinit(a);
                    return error.InvalidatedCursor;
                }
            }
            return switch (result) {
                .payload => |bytes| .{ .ok = .{ .payload = bytes } },
                .failure => |failure| .{ .err = .{ .code = failure.code, .message = try a.dupe(u8, failure.message) } },
            };
        }
    };
}
