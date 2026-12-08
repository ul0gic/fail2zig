// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Renders the list reads (blocklists, blocklist_plan, blocklist_entries), a list's row and the status load object.
// Holds: The writer's list table is copied while the coordinator mutex is held; store reads and rendering run after it is released.

const std = @import("std");
const shared = @import("shared");
const list_read = @import("../store/list_read.zig");
const list_table = @import("../runtime/list_table.zig");
const ban_scope = @import("../ban/scope.zig");
const limits = @import("../ban/limits.zig");
const effect = @import("../effect/effect.zig");
const query_v1 = @import("../net/query_v1.zig");
const query_history = @import("query_history.zig");
const query_status = @import("query_status.zig");
const Edition = list_read.Edition;
const Load = list_table.Load;
const JsonStream = query_v1.JsonStream;
const Scope = ban_scope.Scope;

const Row = struct {
    name: []const u8,
    edition: ?*const Edition,
    load: ?*const Load,

    fn less(_: void, a: Row, b: Row) bool {
        return std.mem.lessThan(u8, a.name, b.name);
    }
};

// Why: A blocklists read holds its editions and rows in the query's arena, and an entries page its scopes, so the query's cost counts both.
pub const capture_bytes = query_v1.max_entries_per_page * @sizeOf(Scope) + limits.list_limit * (@sizeOf(Edition) + 2 * @sizeOf(Row));

const Estimate = struct { host: u64, range: u64 };
// Why: Above the 89 bytes a host on nftables and 43 on ipset measured at 1,048,576 hosts, slab and vmalloc; a range alone was not isolated.
const nftables_estimate = Estimate{ .host = 96, .range = 144 };
const ipset_estimate = Estimate{ .host = 52, .range = 52 };
// Why: A range set is built into its second slot while the first stays live, so each range is held twice during a build.
const range_copies = 2;
// Why: Measured as 16.5 bytes a membership row, rounded up; an IPv6 entry's key carries 12 more address bytes.
const state_bytes_v4 = 17;
const state_bytes_v6 = state_bytes_v4 + 12;
const entries_cursor_tag = 'L';

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const Published = struct {
            table: list_table.Table,
            available: bool,
            backend: ?effect.Backend,
            entries: ?i64,
            ceiling: u32,
            intake_waiting: bool,
        };

        fn capture(self: *Coordinator) Published {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            return .{
                .table = self.list_table,
                .available = self.startup_standing,
                .backend = self.startup_backend,
                .entries = self.published_pool.standing_entries,
                .ceiling = self.live_cfg.global.standing_ceiling,
                .intake_waiting = self.published_intake_waiting,
            };
        }

        pub fn listsRender(ctx: ?*anyopaque, arena: std.mem.Allocator, query: query_v1.Query, out: *JsonStream) anyerror!void {
            const self: *Coordinator = @ptrCast(@alignCast(ctx.?));
            const reader = if (self.history_reader) |*value| value else return error.HistoryUnavailable;
            switch (query.kind) {
                .blocklists => {
                    var published = capture(self);
                    const table = &published.table;
                    const editions = try arena.alloc(Edition, limits.list_limit);
                    const held = try reader.listEditions(editions);
                    const rows = try arena.alloc(Row, held + table.count);
                    var count: usize = 0;
                    for (editions[0..held]) |*edition| {
                        const load: ?*const Load = if (table.find(edition.name.slice())) |row| &row.load else null;
                        rows[count] = .{ .name = edition.name.slice(), .edition = edition, .load = load };
                        count += 1;
                    }
                    for (table.rows[0..table.count]) |*row| {
                        if (findEdition(editions[0..held], row.name.slice()) != null) continue;
                        rows[count] = .{ .name = row.name.slice(), .edition = null, .load = &row.load };
                        count += 1;
                    }
                    std.sort.pdq(Row, rows[0..count], {}, Row.less);
                    try out.objectField("standing");
                    try out.beginObject();
                    try out.objectField("available");
                    try out.write(published.available);
                    try out.objectField("unavailable_cause");
                    try out.write(query_status.standingUnavailableCause(published.available, published.backend));
                    try out.objectField("entries");
                    try out.write(published.entries);
                    try out.objectField("ceiling");
                    try out.write(published.ceiling);
                    try out.objectField("ceiling_setting");
                    try out.write("standing_ceiling");
                    try out.endObject();
                    try out.objectField("limits");
                    try out.beginObject();
                    try out.objectField("lists");
                    try out.write(limits.list_limit);
                    try out.objectField("name_bytes");
                    try out.write(limits.list_name_bytes);
                    try out.objectField("chunk_entries");
                    try out.write(limits.chunk_entries);
                    try out.objectField("min_prefix_v4");
                    try out.write(limits.list_min_prefix_v4);
                    try out.objectField("min_prefix_v6");
                    try out.write(limits.list_min_prefix_v6);
                    try out.endObject();
                    try out.objectField("items");
                    try out.beginArray();
                    for (rows[0..count]) |row| try writeListRow(out, row.name, row.edition, row.load);
                    try out.endArray();
                },
                .blocklist_plan => {
                    const name = query.name orelse return error.BadCursor;
                    const published = capture(self);
                    const editions = try arena.alloc(Edition, limits.list_limit);
                    const held = try reader.listEditions(editions);
                    const replaced = findEdition(editions[0..held], name);
                    const counts = query.plan;
                    const entries = counts.hosts_v4 +| counts.nets_v4 +| counts.hosts_v6 +| counts.nets_v6;
                    const replaced_entries: u64 = if (replaced) |edition| try nonNegative(edition.entries) else 0;
                    const held_entries: ?u64 = if (published.entries) |value| try nonNegative(value) else null;
                    // Why: The ceiling is judged on the state after the load: the replaced edition counted out and the new one in.
                    const standing_after: ?u64 = if (held_entries) |value| (value -| replaced_entries) +| entries else null;
                    const refusal: ?[]const u8 = refusal: {
                        if (!published.available) break :refusal "standing_unavailable";
                        if (published.table.runningRow() != null) break :refusal "load_running";
                        if (replaced == null and held >= limits.list_limit) break :refusal "list_limit";
                        if (standing_after) |after| if (after > published.ceiling) break :refusal "ceiling";
                        if (published.intake_waiting) break :refusal "storage_capacity";
                        break :refusal null;
                    };
                    const per: ?Estimate = if (published.backend) |backend| switch (backend) {
                        .nftables => nftables_estimate,
                        .iptables, .ipset => ipset_estimate,
                    } else null;
                    try out.objectField("name");
                    try out.write(name);
                    try out.objectField("replaces");
                    if (replaced) |edition| {
                        try out.beginObject();
                        try out.objectField("entries");
                        try out.write(edition.entries);
                        try out.objectField("loaded_us");
                        try out.write(edition.loaded_us);
                        try out.endObject();
                    } else try out.write(null);
                    try out.objectField("entries");
                    try out.write(entries);
                    try out.objectField("standing_entries");
                    try out.write(held_entries);
                    try out.objectField("standing_after");
                    try out.write(standing_after);
                    try out.objectField("ceiling");
                    try out.write(published.ceiling);
                    try out.objectField("ceiling_setting");
                    try out.write("standing_ceiling");
                    try out.objectField("estimate");
                    try out.beginObject();
                    try out.objectField("kernel_bytes");
                    try out.write(if (per) |bytes| (counts.hosts_v4 +| counts.hosts_v6) *| bytes.host +| (counts.nets_v4 +| counts.nets_v6) *| bytes.range *| range_copies else null);
                    try out.objectField("state_bytes");
                    try out.write((counts.hosts_v4 +| counts.nets_v4) *| state_bytes_v4 +| (counts.hosts_v6 +| counts.nets_v6) *| state_bytes_v6);
                    try out.endObject();
                    try out.objectField("refusal");
                    try out.write(refusal);
                },
                .blocklist_entries => {
                    const name = query.name orelse return error.BadCursor;
                    var after = list_read.Key.start(.ipv4_host);
                    var edition: ?i64 = null;
                    if (query.cursor) |text| {
                        edition, after = try decodeEntriesCursor(text);
                    }
                    const scopes = try arena.alloc(Scope, query.limit);
                    const page = switch (try reader.listEntriesPage(name, edition, after, scopes)) {
                        .no_list => return error.NoList,
                        .replaced => return error.ListReplaced,
                        .page => |value| value,
                    };
                    try out.objectField("name");
                    try out.write(name);
                    try out.objectField("sha256");
                    if (page.edition.digest) |digest| try out.write(&std.fmt.bytesToHex(digest, .lower)) else try out.write(null);
                    try out.objectField("entries");
                    try out.write(page.edition.entries);
                    try out.objectField("loaded_us");
                    try out.write(page.edition.loaded_us);
                    try out.objectField("items");
                    try out.beginArray();
                    var entry: [48]u8 = undefined;
                    for (scopes[0..page.count]) |scope| try out.write(try query_history.entryText(scope, &entry));
                    try out.endArray();
                    try out.objectField("next_cursor");
                    var buffer: [query_v1.max_cursor_bytes]u8 = undefined;
                    if (page.next) |next| try out.write(try encodeEntriesCursor(&buffer, page.edition.id, next)) else try out.write(null);
                },
                else => return error.BadCursor,
            }
        }
    };
}

fn nonNegative(value: i64) error{InvalidEffect}!u64 {
    return std.math.cast(u64, value) orelse error.InvalidEffect;
}

fn findEdition(editions: []const Edition, list: []const u8) ?*const Edition {
    for (editions) |*edition| if (std.mem.eql(u8, edition.name.slice(), list)) return edition;
    return null;
}

// Does:  Writes a list's row of a blocklists reply: its edition in force, or state none without one, and its load or null.
pub fn writeListRow(out: *JsonStream, name: []const u8, edition: ?*const Edition, load: ?*const Load) !void {
    try out.beginObject();
    try out.objectField("name");
    try out.write(name);
    try out.objectField("state");
    try out.write(if (edition != null) "loaded" else "none");
    try out.objectField("entries");
    try out.write(if (edition) |value| value.entries else null);
    try out.objectField("loaded_us");
    try out.write(if (edition) |value| value.loaded_us else null);
    try out.objectField("sha256");
    const digest: ?[32]u8 = if (edition) |value| value.digest else null;
    if (digest) |bytes| try out.write(&std.fmt.bytesToHex(bytes, .lower)) else try out.write(null);
    try out.objectField("uid");
    try out.write(if (edition) |value| value.uid else null);
    try out.objectField("set");
    if (edition) |value| {
        try out.beginObject();
        try out.objectField("name");
        try out.write(null);
        try out.objectField("confirmed");
        try out.write(value.set.confirmed);
        try out.objectField("confirmed_us");
        try out.write(value.set.confirmed_us);
        try out.endObject();
    } else try out.write(null);
    try out.objectField("load_id");
    try out.write(if (edition) |value| value.id else null);
    try out.objectField("load");
    if (load) |value| {
        try out.beginObject();
        try out.objectField("request_id");
        if (value.request_id) |id| try out.write(&std.fmt.bytesToHex(id, .lower)) else try out.write(null);
        try out.objectField("state");
        try out.write(@tagName(value.state));
        try out.objectField("phase");
        try out.write(@tagName(value.phase));
        try out.objectField("percent");
        try out.write(value.percent());
        try out.objectField("entries");
        try out.write(value.entries);
        try out.objectField("started_us");
        try out.write(value.started_us);
        try out.objectField("ended_us");
        try out.write(value.ended_us);
        try out.objectField("refusal");
        try out.write(value.refusal);
        // Why: A bad line is found by the client's first read, before anything is sent, so the daemon never knows one.
        try out.objectField("line");
        try out.write(null);
        try out.endObject();
    } else try out.write(null);
    try out.endObject();
}

// Does:  The row status shows: the load in its store phase or the removal running, else a load still publishing its edition.
pub fn statusRow(table: *const list_table.Table) ?*const list_table.Row {
    if (table.runningRow()) |row| return row;
    for (table.rows[0..table.count]) |*row| if (row.load.running()) return row;
    return null;
}

// Does:  Writes the load key of the status standing object from the row statusRow chose, its name redacted for a monitor peer.
pub fn writeStatusLoad(writer: *std.Io.Writer, row: ?list_table.Row, redact: bool) std.Io.Writer.Error!void {
    try writer.writeAll(",\"load\":");
    const shown = row orelse return writer.writeAll("null");
    try writer.writeAll("{\"name\":");
    try std.json.Stringify.encodeJsonString(if (redact) query_v1.redacted else shown.name.slice(), .{}, writer);
    try writer.print(",\"state\":\"{s}\",\"percent\":{d}}}", .{ @tagName(shown.load.state), shown.load.percent() });
}

// Does:  Encodes an entries cursor: the edition read and the membership key last read, its scope as set, four address words and prefix.
fn encodeEntriesCursor(buffer: *[query_v1.max_cursor_bytes]u8, edition: i64, key: list_read.Key) ![]const u8 {
    const scope = Scope.decode(key.scope()) catch return error.InvalidEffect;
    var numbers: [8]i64 = undefined;
    numbers[0] = edition;
    numbers[1] = key.placement;
    numbers[2] = @backingInt(scope.set);
    for (numbers[3..7], 0..) |*word, index| word.* = std.mem.readInt(u32, scope.addr[index * 4 ..][0..4], .big);
    numbers[7] = scope.prefix;
    return query_history.encodeCursor(buffer, entries_cursor_tag, &numbers);
}

// Holds: Only a cursor whose numbers rebuild a scope that encodes back to itself is accepted; anything else is BadCursor.
fn decodeEntriesCursor(text: []const u8) error{BadCursor}!struct { i64, list_read.Key } {
    var numbers: [8]i64 = undefined;
    try query_history.decodeCursor(text, entries_cursor_tag, &numbers);
    if (numbers[0] < 1 or numbers[1] < 1 or numbers[7] < 0 or numbers[7] > 128) return error.BadCursor;
    const set = std.enums.fromInt(ban_scope.SetKind, std.math.cast(u8, numbers[2]) orelse return error.BadCursor) orelse return error.BadCursor;
    var scope = Scope{ .set = set, .addr = undefined, .prefix = @intCast(numbers[7]) };
    for (numbers[3..7], 0..) |word, index| std.mem.writeInt(u32, scope.addr[index * 4 ..][0..4], std.math.cast(u32, word) orelse return error.BadCursor, .big);
    if (!scope.valid()) return error.BadCursor;
    var key = list_read.Key{ .placement = numbers[1] };
    const bytes = scope.encode(&key.bytes);
    key.len = @intCast(bytes.len);
    return .{ numbers[0], key };
}
