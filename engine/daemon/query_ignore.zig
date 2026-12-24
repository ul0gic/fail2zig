// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds the ignore page from published daemon state and the read-only store.
// Holds: An ignore page whose store read overlapped a newer published generation is refused, never mixed.

const std = @import("std");
const shared = @import("shared");
const config = @import("../config/config.zig");
const detection = @import("../detect/detection_record.zig");
const durable = @import("../store/store.zig");
const ignore_set = @import("../detect/ignore_set.zig");
const custom_ignore = @import("../detect/ignore.zig");
const dns = @import("../detect/dns.zig");
const Cidr = @import("../detect/cidr.zig").Cidr;
const RuntimeIgnoreEntry = @import("../store/ignore_entries.zig").RuntimeIgnoreEntry;
const query_v1 = @import("../net/query_v1.zig");
const daemon = @import("daemon.zig");
const max_jails = daemon.max_jails;
const Jail = daemon.Jail;
const query_mod = @import("query.zig");
const CaptureMemory = query_mod.CaptureMemory;
const ignore_capture_bytes = query_mod.ignore_capture_bytes;
const ignore_list_bytes = query_mod.ignore_list_bytes;
const max_ignore_names = query_mod.max_ignore_names;
const capturePadding = query_mod.capturePadding;
const IgnoreJail = query_mod.IgnoreJail;
const IgnoreProjection = query_mod.IgnoreProjection;
const IgnoreView = struct { items: []const ignore_set.Item, hostnames: []const []const u8 };
const IgnorePage = struct {
    captures: [max_jails + 1]IgnoreJail = undefined,
    views: []const IgnoreView = &.{},
    configured: [config.max_configured_jails]detection.Name = undefined,
    configured_count: usize = 0,
    stored: [128]durable.Store.IgnoreJailCount = undefined,
    stored_count: usize = 0,
    now: i64 = undefined,
};

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const beginConfigRead = Coordinator.beginConfigRead;
        const configuredIgnoreDeadlines = Coordinator.configuredIgnoreDeadlines;
        const findConfigJail = Coordinator.findConfigJail;
        const hostExclusion = @import("ignore.zig").Methods(Coordinator).hostExclusion;
        const ignoreCell = Coordinator.ignoreCell;
        const ignoreSourceText = Coordinator.ignoreSourceText;
        const redacted_text = Coordinator.redacted_text;
        pub fn writeIgnoreJail(out: *query_v1.JsonStream, name: []const u8, enabled: bool, ignore_file: ?[]const u8, items: []const ignore_set.Item, hostnames: []const []const u8, limit: ?u16, redact: bool, now_us: i64) !void {
            try out.beginObject();
            try out.objectField("jail");
            try out.write(name);
            try out.objectField("enabled");
            try out.write(enabled);
            try out.objectField("count");
            try out.write(items.len + hostnames.len);
            if (limit) |value| {
                try out.objectField("limit");
                try out.write(value);
            }
            try out.objectField("ignore_file");
            try out.write(if (ignore_file != null and redact) @as(?[]const u8, redacted_text) else ignore_file);
            try out.objectField("entries");
            try out.beginArray();
            for (items) |item| {
                var buffer: [64]u8 = undefined;
                try out.beginObject();
                try out.objectField("address");
                try out.write(if (redact) redacted_text else item.entry.canonical(&buffer));
                try out.objectField("source");
                try out.write(ignoreSourceText(item.source).?);
                const expired = if (item.expires_us) |deadline| deadline <= now_us else false;
                try out.objectField("expires_us");
                try out.write(item.expires_us);
                try out.objectField("remaining_s");
                if (item.expires_us) |deadline| try out.write(if (expired) 0 else @as(u64, @intCast(@divFloor(deadline - now_us + std.time.us_per_s - 1, std.time.us_per_s)))) else try out.write(null);
                try out.objectField("expired");
                try out.write(expired);
                try out.endObject();
            }
            for (hostnames) |literal| {
                try out.beginObject();
                try out.objectField("address");
                try out.write(if (redact) redacted_text else literal);
                try out.objectField("source");
                try out.write("config");
                try out.objectField("expires_us");
                try out.write(null);
                try out.objectField("remaining_s");
                try out.write(null);
                try out.objectField("expired");
                try out.write(false);
                try out.endObject();
            }
            try out.endArray();
            try out.endObject();
        }
        fn configuredIgnoreItems(arena: std.mem.Allocator, reader: *durable.Store, jail: IgnoreJail, runtime: []const RuntimeIgnoreEntry, now_us: i64) ![]const ignore_set.Item {
            const deadlines = try configuredIgnoreDeadlines(arena, reader, jail.name, jail.literals, jail.ignoretime_s, .read, now_us);
            std.sort.pdq([]const u8, jail.hostnames, {}, hostnameLess);
            const list = try ignore_set.EffectiveIgnore.build(arena, jail.literals, deadlines, runtime, jail.host, now_us);
            return list.entries;
        }
        pub fn hostnameLess(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
        // Why: buildIgnore puts configured entries before ignore_file values, so the first configured_count entries are configuration.
        fn copyCustomIgnore(memory: *CaptureMemory, snapshot: *const custom_ignore.Snapshot, configured_count: usize, host: []const shared.IpAddress) !IgnoreProjection {
            if (snapshot.entries.len > custom_ignore.max_entries or configured_count > snapshot.entries.len) return error.IgnoreLimit;
            const allocator = memory.allocator();
            const items = try allocator.alloc(ignore_set.Item, snapshot.entries.len + host.len);
            const hostnames = try allocator.alloc([]const u8, custom_ignore.max_hostnames);
            var count: usize = 0;
            var names: usize = 0;
            for (snapshot.entries, 0..) |entry, index| {
                if (index < configured_count) {
                    switch (entry) {
                        .network => |network| {
                            items[count] = .{ .entry = ignore_set.networkEntry(network), .source = .config };
                            count += 1;
                        },
                        .hostname => |name| {
                            if (names == hostnames.len) return error.IgnoreDependencyLimit;
                            hostnames[names] = try memory.text(name.slice());
                            names += 1;
                        },
                        .self => return error.InvalidIgnoreEntry,
                    }
                } else if (entry == .self) {
                    items[count] = .{ .entry = ignore_set.EffectiveIgnore.hostEntry(entry.self), .source = .self };
                    count += 1;
                }
            }
            for (host) |address| {
                items[count] = .{ .entry = ignore_set.EffectiveIgnore.hostEntry(address), .source = .self };
                count += 1;
            }
            return .{ .items = items[0..count], .hostnames = hostnames[0..names] };
        }
        fn configuredCustomIgnore(memory: *CaptureMemory, literals: []const []const u8) !IgnoreProjection {
            if (literals.len > custom_ignore.max_entries) return error.IgnoreLimit;
            const allocator = memory.allocator();
            const items = try allocator.alloc(ignore_set.Item, literals.len);
            const hostnames = try allocator.alloc([]const u8, custom_ignore.max_hostnames);
            var count: usize = 0;
            var names: usize = 0;
            for (literals) |literal| {
                if (literal.len == 0 or literal.len > 254 or std.mem.indexOfAny(u8, literal, " \t\r\n\x00") != null) return error.InvalidIgnoreEntry;
                if (Cidr.parse(literal)) |network| {
                    items[count] = .{ .entry = ignore_set.networkEntry(network), .source = .config };
                    count += 1;
                } else |_| {
                    const name = dns.Name.init(literal) catch return error.InvalidIgnoreEntry;
                    if (names == hostnames.len) return error.IgnoreDependencyLimit;
                    hostnames[names] = try memory.text(name.slice());
                    names += 1;
                }
            }
            return .{ .items = items[0..count], .hostnames = hostnames[0..names] };
        }
        fn normalizeCustomIgnore(projection: IgnoreProjection) IgnoreProjection {
            std.sort.pdq(ignore_set.Item, projection.items, {}, struct {
                fn less(_: void, x: ignore_set.Item, y: ignore_set.Item) bool {
                    const order = x.entry.order(y.entry);
                    return if (order == .eq) @backingInt(x.source) < @backingInt(y.source) else order == .lt;
                }
            }.less);
            var count: usize = 0;
            for (projection.items) |item| {
                if (count != 0 and projection.items[count - 1].entry.order(item.entry) == .eq and projection.items[count - 1].source == item.source) continue;
                projection.items[count] = item;
                count += 1;
            }
            std.sort.pdq([]const u8, projection.hostnames, {}, hostnameLess);
            var names: usize = 0;
            for (projection.hostnames) |name| {
                if (names != 0 and std.mem.eql(u8, projection.hostnames[names - 1], name)) continue;
                projection.hostnames[names] = name;
                names += 1;
            }
            return .{ .items = projection.items[0..count], .hostnames = projection.hostnames[0..names] };
        }
        // Does:  Rules out a literal that is a name by the first byte no address has, so its text is not scanned under the mutex.
        // Holds: True for every literal that TimedEntry.parse accepts.
        fn mayBeAddress(literal: []const u8) bool {
            for (literal, 0..) |byte, index| switch (byte) {
                '0'...'9', 'a'...'f', 'A'...'F', ':', '.' => if (index == shared.types.IgnoreEntry.max_text_bytes) return false,
                else => return byte == '%' or byte == '/' or std.ascii.isWhitespace(byte),
            };
            return true;
        }
        // Does:  Copies the ignoreip of a built-in jail that is not running into the row, its addresses apart from its names.
        // Holds: Runs under the mutex; a name hidden from the caller is counted but never copied.
        fn copyConfiguredIgnore(memory: *CaptureMemory, literals: []const []const u8, redact: bool, row: *IgnoreJail) !void {
            if (literals.len > query_v1.max_response_bytes / 2) return error.ResponseTooLarge;
            const allocator = memory.allocator();
            const addresses = try allocator.alloc([]const u8, @min(literals.len, ignore_set.max_entries_per_part));
            const names = try allocator.alloc([]const u8, @min(literals.len, max_ignore_names));
            var count: usize = 0;
            for (literals, 0..) |literal, index| {
                if (mayBeAddress(literal)) {
                    const address = shared.types.TimedEntry.addressText(literal);
                    if (shared.types.IgnoreEntry.parse(address)) |_| {
                        if (count == addresses.len) return error.IgnoreCapacityExceeded;
                        // Why: A duration is evaluated as an expression, the slowest step here, so only its text is copied now.
                        const period = std.mem.trim(u8, literal[address.len..], &std.ascii.whitespace);
                        addresses[count] = try std.mem.concat(allocator, u8, &.{ address, if (period.len == 0) "" else " ", period });
                        count += 1;
                        continue;
                    } else |_| {}
                }
                if (index - count == names.len) return error.ResponseTooLarge;
                names[index - count] = literal;
            }
            row.literals = addresses[0..count];
            row.hostnames = names[0 .. literals.len - count];
            for (row.hostnames) |*name| name.* = if (redact) redacted_text else try memory.text(name.*);
        }
        // Holds: Runs under the mutex; own is the capture's copy of the host addresses, so host never borrows live state.
        fn copyIgnoreJail(self: *const Coordinator, memory: *CaptureMemory, name: []const u8, runtime: ?*const Jail, own: []const shared.IpAddress, redact: bool) !IgnoreJail {
            const cfg = findConfigJail(self.live_cfg, name);
            const resolved: ?config.ResolvedJailConfig = if (cfg) |value| config.resolveJailFromConfig(value, self.live_cfg.defaults) else null;
            const literals = if (cfg) |value| value.ignoreip orelse self.live_cfg.defaults.ignoreip else &.{};
            const custom = if (runtime) |jail| jail.custom_plan != null else if (cfg) |value| value.rule_files.len != 0 else false;
            const host = hostExclusion(self.live_cfg, name, own);
            var items: ?[]ignore_set.Item = null;
            var hostnames: [][]const u8 = &.{};
            if (runtime) |jail| {
                if (custom) {
                    const consumer = jail.consumer orelse return error.HistoryUnavailable;
                    const view = try copyCustomIgnore(memory, consumer.ignores.live, literals.len, host);
                    items = view.items;
                    hostnames = view.hostnames;
                } else {
                    const cell = ignoreCell(jail) orelse return error.HistoryUnavailable;
                    items = try memory.allocator().dupe(ignore_set.Item, cell.*.entries);
                }
            } else if (custom) {
                if (cfg.?.enabled) return error.HistoryUnavailable;
                if (literals.len > custom_ignore.max_entries) return error.IgnoreLimit;
                for (literals) |literal| if (literal.len > 254) return error.InvalidIgnoreEntry;
            }
            var row = IgnoreJail{
                .name = try memory.text(name),
                .enabled = if (runtime) |jail| jail.admin_enabled else false,
                .ignore_file = if (cfg) |value| (if (value.ignore_file) |path| try memory.text(path) else null) else null,
                .items = items,
                .hostnames = hostnames,
                .custom = custom,
                .ignoretime_s = if (resolved) |value| value.ignoretime_s else null,
                .host = host,
            };
            if (items == null) {
                if (custom) row.literals = try memory.texts(literals) else try copyConfiguredIgnore(memory, literals, redact, &row);
            }
            return row;
        }
        // Does:  Adds up what the selected jails hold, as the size of the block copyIgnore fills; the caller holds the mutex.
        // Holds: The count is only a size: one that is too low costs a second copy into the largest block, never a refusal or a wrong page.
        fn ignoreBytes(self: *const Coordinator, jail_filter: ?[]const u8, redact: bool) usize {
            const own = self.selfAddressList().len;
            var bytes = own * @sizeOf(shared.IpAddress);
            var selected: usize = 0;
            for (self.jails) |*jail| {
                if (jail_filter) |name| if (!std.mem.eql(u8, name, jail.name)) continue;
                selected += 1;
                bytes += jail.name.len;
                if (findConfigJail(self.live_cfg, jail.name)) |cfg| {
                    if (cfg.ignore_file) |path| bytes += path.len;
                }
                if (jail.consumer) |consumer| {
                    bytes += (consumer.ignores.live.entries.len + own) * @sizeOf(ignore_set.Item) + custom_ignore.max_hostnames * (@sizeOf([]const u8) + 254);
                } else if (ignoreCell(jail)) |cell| bytes += cell.*.entries.len * @sizeOf(ignore_set.Item);
            }
            if (selected == 0) if (jail_filter) |name| {
                selected = 1;
                bytes += name.len + ignore_list_bytes;
                if (findConfigJail(self.live_cfg, name)) |cfg| {
                    const literals = cfg.ignoreip orelse self.live_cfg.defaults.ignoreip;
                    if (cfg.ignore_file) |path| bytes += path.len;
                    const custom = cfg.rule_files.len != 0;
                    bytes += literals.len * (@sizeOf([]const u8) + if (custom) @as(usize, @sizeOf(ignore_set.Item)) else 0);
                    // Why: The copy refuses a longer list before it reads further, and it skips a built-in jail's names if they are hidden.
                    for (literals[0..@min(literals.len, max_ignore_names + ignore_set.max_entries_per_part)]) |literal| if (custom or !redact or mayBeAddress(literal)) {
                        bytes += literal.len;
                    };
                }
            };
            return bytes + selected * @sizeOf(IgnoreView) + capturePadding(selected);
        }
        // Holds: Every jail is copied in one mutex hold, so the page shows one instant; memory.full means the block was too small for it.
        fn copyIgnore(self: *Coordinator, reader: *durable.Store, memory: *CaptureMemory, jail_filter: ?[]const u8, redact: bool, page: *IgnorePage) !void {
            const captures = &page.captures;
            var count: usize = 0;
            var generation: [32]u8 = undefined;
            var revision: u64 = undefined;
            var fallback = false;
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                generation = self.published_generation;
                revision = self.published_revision;
                page.now = self.observationWall() orelse self.start_us;
                const own = try memory.allocator().dupe(shared.IpAddress, self.selfAddressList());
                for (self.live_cfg.jails, 0..) |cfg, i| page.configured[i] = try detection.Name.init(cfg.name);
                page.configured_count = self.live_cfg.jails.len;
                for (self.jails) |*jail| {
                    if (jail.retiring and jail.custom_plan != null and findConfigJail(self.live_cfg, jail.name) == null) continue;
                    if (jail_filter) |name| if (!std.mem.eql(u8, name, jail.name)) continue;
                    captures[count] = try copyIgnoreJail(self, memory, jail.name, jail, own, redact);
                    count += 1;
                }
                if (jail_filter) |name| if (count == 0) {
                    captures[0] = try copyIgnoreJail(self, memory, name, null, &.{}, redact);
                    count = 1;
                    fallback = true;
                };
            }
            std.sort.pdq(IgnoreJail, captures[0..count], {}, struct {
                fn less(_: void, x: IgnoreJail, y: IgnoreJail) bool {
                    return std.mem.lessThan(u8, x.name, y.name);
                }
            }.less);
            try beginConfigRead(reader, generation);
            errdefer reader.rollback();
            if (try reader.adminRevision() != revision) return error.InvalidatedCursor;
            page.stored_count = try reader.ignoreEntryJailsTx(&page.stored);
            var filtered: [ignore_set.max_entries_per_part]RuntimeIgnoreEntry = undefined;
            const filtered_count = if (fallback and !captures[0].custom) try reader.ignoreEntriesTx(captures[0].name, &filtered) else 0;
            if (fallback and filtered_count == 0) {
                var found = false;
                for (page.configured[0..page.configured_count]) |name| if (std.mem.eql(u8, name.slice(), captures[0].name)) {
                    found = true;
                    break;
                };
                if (!found) return error.UnknownJail;
            }
            const built = try memory.allocator().alloc(IgnoreView, count);
            for (captures[0..count], built) |jail, *view| {
                if (jail.custom) {
                    const projection = normalizeCustomIgnore(if (jail.items) |items| .{ .items = items, .hostnames = jail.hostnames } else try configuredCustomIgnore(memory, jail.literals));
                    view.* = .{ .items = projection.items, .hostnames = projection.hostnames };
                    continue;
                }
                const items: []const ignore_set.Item = if (jail.items) |values| values else try configuredIgnoreItems(
                    memory.allocator(),
                    reader,
                    jail,
                    if (fallback) filtered[0..filtered_count] else &.{},
                    page.now,
                );
                view.* = .{ .items = items, .hostnames = jail.hostnames };
            }
            try reader.commitTransaction();
            if (!self.unchanged(generation)) return error.InvalidatedCursor;
            page.views = built;
        }
        pub fn ignoreRender(ctx: ?*anyopaque, arena: std.mem.Allocator, jail_filter: ?[]const u8, redact: bool, out: *query_v1.JsonStream) anyerror!void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const reader = if (self.history_reader) |*value| value else return error.HistoryUnavailable;
            _ = arena;
            var page = IgnorePage{};
            self.mutex.lockUncancelable(shared.runtime.io());
            const counted = ignoreBytes(self, jail_filter, redact);
            self.mutex.unlock(shared.runtime.io());
            var memory = try CaptureMemory.init(self.allocator, @min(counted, ignore_capture_bytes));
            defer memory.deinit(self.allocator);
            copyIgnore(self, reader, &memory, jail_filter, redact, &page) catch |failure| {
                if (!memory.full or memory.backing.len == ignore_capture_bytes) return failure;
                // Why: The lists can grow after the count; the largest block holds every supported page, so one more copy settles it.
                memory.deinit(self.allocator);
                memory.backing = &.{};
                memory = try CaptureMemory.init(self.allocator, ignore_capture_bytes);
                try copyIgnore(self, reader, &memory, jail_filter, redact, &page);
            };
            try out.objectField("limit");
            try out.write(ignore_set.distinct_bound);
            try out.objectField("jails");
            try out.beginArray();
            for (page.captures[0..page.views.len], page.views) |jail, view| try writeIgnoreJail(
                out,
                jail.name,
                jail.enabled,
                jail.ignore_file,
                view.items,
                view.hostnames,
                if (jail.custom) custom_ignore.max_entries else null,
                redact,
                page.now,
            );
            try out.endArray();
            try out.objectField("unconfigured");
            try out.beginArray();
            if (jail_filter == null) for (page.stored[0..page.stored_count]) |item| {
                const name = item.jail[0..item.jail_len];
                var found = false;
                for (page.configured[0..page.configured_count]) |cfg| if (std.mem.eql(u8, cfg.slice(), name)) {
                    found = true;
                    break;
                };
                if (found) continue;
                try out.beginObject();
                try out.objectField("jail");
                try out.write(name);
                try out.objectField("runtime_entries");
                try out.write(item.count);
                try out.endObject();
            };
            try out.endArray();
        }
    };
}
