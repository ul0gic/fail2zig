// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds schema-30 states of active bans, closed records or standing entries for scale scenarios, and installs their range rules.
// Holds: Generated states and manifests are never overwritten: an existing one is refused, and new ones are created owner-only.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const engine = @import("engine_test");
const durable = engine.core.record_store;
const effect = engine.core.effect;
const effect_runtime = engine.core.effect_runtime;
const firewall = engine.core.firewall;

const usage =
    \\usage: f2z-load-fixture active <out-dir> count=N [kind=host|range list=N list_ranges=N jail=NAME sync=full|off]
    \\       f2z-load-fixture records <out-dir> count=N|fill=1 age=DURATION [step_ms=N match=BYTES jail=NAME sync=full|off]
    \\       f2z-load-fixture standing <out-dir> count=N [family=ipv4|ipv6 kind=host|range origin=manual|config|import|detection sync=full|off]
    \\       f2z-load-fixture rules <state-file>
    \\
;
const second_us: i64 = 1_000_000;
const batch_records = durable.Store.attribution_batch;

const SyncMode = enum { full, off };

// Why: Strike 1's term on the ladder, so every active fixture ban reads as a first detection.
const active_term_s: i64 = 3_600;
const active_ban_tables = [_][]const u8{ "placement", "placement_work", "membership", "active_evidence" };

// Does:  Writes count confirmed bans of one jail, strike-1 hosts or an operator's ranges, and optional lists, into a new schema-30 state.
// Holds: The manifest's written counts are the fixture's own tally, never read back, so a SELECT count(*) of each table checks them.
fn runActive(allocator: std.mem.Allocator, dir: []const u8, arguments: []const []const u8) !u8 {
    var count: u32 = 0;
    var kind: Kind = .host;
    var listed: u32 = 0;
    var listed_ranges: u32 = 0;
    var jail: []const u8 = "sshd";
    var sync_off = false;
    for (arguments) |argument| {
        const split = std.mem.indexOfScalar(u8, argument, '=') orelse return error.InvalidOption;
        const key = argument[0..split];
        const value = argument[split + 1 ..];
        if (std.mem.eql(u8, key, "count")) {
            count = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, key, "kind")) {
            kind = std.meta.stringToEnum(Kind, value) orelse return error.InvalidOption;
        } else if (std.mem.eql(u8, key, "list")) {
            listed = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, key, "list_ranges")) {
            listed_ranges = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, key, "jail")) {
            if (value.len == 0 or value.len > 64) return error.InvalidOption;
            jail = value;
        } else if (std.mem.eql(u8, key, "sync")) {
            sync_off = (std.meta.stringToEnum(SyncMode, value) orelse return error.InvalidOption) == .off;
        } else return error.InvalidOption;
    }
    if (count == 0 or count > engine.core.ban_limits.active_cap) return error.InvalidOption;
    if (@as(u64, listed) + listed_ranges > engine.core.ban_limits.standing_ceiling_max) return error.InvalidOption;
    _ = std.c.umask(0o077);
    const io = shared.runtime.io();
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try sys.fchmodat(std.posix.AT.FDCWD, dir, 0o700, 0);
    const path = try std.fmt.allocPrint(allocator, "{s}/fail2zig.sqlite", .{dir});
    defer allocator.free(path);
    const manifest_path = try std.fmt.allocPrint(allocator, "{s}/manifest.json", .{dir});
    defer allocator.free(manifest_path);
    for ([_][]const u8{ path, manifest_path }) |existing| {
        if (std.Io.Dir.cwd().access(io, existing, .{})) |_| return error.FixtureOutputExists else |failure| if (failure != error.FileNotFound) return failure;
    }
    var timer = try shared.clock.Timer.start();
    const now = shared.clock.microTimestamp();
    var db = try durable.Store.openRuntime(allocator, path);
    defer db.close();
    db.runtime_path = path;
    try db.configureRuntimeLimits();
    if (sync_off) try db.exec("PRAGMA synchronous=OFF;");
    try db.prepareCurrentSchema(.{ .maximum_pending = 64, .migration = .{ .state_path = path, .now_us = now, .history_max_matches = 10 } });
    try db.beginWrite();
    const placer = db.placerId(.jail, jail) catch |failure| {
        db.rollback();
        return failure;
    };
    try db.commitTransaction();
    const deadline = now + active_term_s * second_us;
    var written: u32 = 0;
    while (written < count) {
        const batch: u32 = @min(batch_records, count - written);
        try db.beginWrite();
        for (written..written + batch) |index| {
            placeOne(&db, placer, kind, activeScope(kind, @intCast(index)), deadline, now) catch |failure| {
                db.rollback();
                return failure;
            };
        }
        try db.commitTransaction();
        try db.beginWrite();
        for (written..written + batch) |index| {
            if (!(db.confirmActive(activeScope(kind, @intCast(index)), 1, .{ .present = deadline }, now) catch |failure| {
                db.rollback();
                return failure;
            })) {
                db.rollback();
                return error.FixtureMissingEffect;
            }
        }
        try db.commitTransaction();
        written += batch;
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var ws: std.json.Stringify = .{ .writer = &output.writer, .options = .{ .whitespace = .indent_2 } };
    const exe = try std.process.executablePathAlloc(io, allocator);
    defer allocator.free(exe);
    var exe_hash: [64]u8 = undefined;
    try fileSha256(exe, &exe_hash);
    try ws.beginObject();
    try ws.objectField("shape");
    try ws.write("active");
    try ws.objectField("generator");
    try ws.write("tests/tools/load_fixture/fixture.zig");
    try ws.objectField("generator_sha256");
    try ws.write(exe_hash[0..]);
    try ws.objectField("build_mode");
    try ws.write(@tagName(@import("builtin").mode));
    try ws.objectField("arguments");
    try ws.write(arguments);
    try ws.objectField("construction");
    try ws.write("production Store placement methods: one placer, then per 64 bans one placing transaction and one confirming transaction");
    try ws.objectField("connection_synchronous");
    try ws.write(if (sync_off) "OFF on the generator connection (construction speed only; not a durability or timing result)" else "FULL (runtime default)");
    try ws.objectField("ban");
    try ws.write(.{
        .jail = jail,
        .origin = if (kind == .host) "detection" else "operator",
        .strike = @as(u8, @intFromBool(kind == .host)),
        .term_s = active_term_s,
        .placed_us = now,
        .deadline_us = deadline,
        .first_entry = if (kind == .host) "198.19.0.0" else "198.18.0.0/30",
    });
    try ws.objectField("written");
    try ws.write(.{ .placer = 1, .placement = written, .membership = written, .active_evidence = written });
    try ws.objectField("footprint");
    try ws.beginObject();
    const page_bytes = try db.integer("PRAGMA page_size;");
    const file_bytes = try db.integer("PRAGMA page_count;") * page_bytes;
    try ws.objectField("file_bytes");
    try ws.write(file_bytes);
    var ban_bytes: i64 = 0;
    try ws.objectField("tree_bytes");
    try ws.beginObject();
    for (active_ban_tables) |name| {
        var row = try db.statement("SELECT coalesce(sum(pgsize),0) FROM dbstat WHERE name=?1;");
        defer row.deinit();
        try row.text(1, name);
        if (!try row.row()) return error.FixtureUnexpectedValue;
        const bytes = try row.signed(0);
        ban_bytes += bytes;
        try ws.objectField(name);
        try ws.write(bytes);
    }
    try ws.endObject();
    try ws.objectField("ban_bytes_per_ban");
    try ws.write(@as(f64, @floatFromInt(ban_bytes)) / @as(f64, @floatFromInt(written)));
    try ws.objectField("file_bytes_per_ban");
    try ws.write(@as(f64, @floatFromInt(file_bytes)) / @as(f64, @floatFromInt(written)));
    try ws.objectField("rows_per_ban");
    try ws.write(@as(f64, @floatFromInt(try db.integer("SELECT (SELECT count(*) FROM placement)+(SELECT count(*) FROM membership)+(SELECT count(*) FROM active_evidence);"))) /
        @as(f64, @floatFromInt(written)));
    try ws.endObject();
    if (listed != 0 or listed_ranges != 0) {
        // Why: The table sizes above walk every page of their trees, so the list is written only after they are read.
        const lists = try loadLists(&db, .host, listed, now) + try loadLists(&db, .range, listed_ranges, now);
        try ws.objectField("lists");
        try ws.write(.{
            .count = lists,
            .hosts = listed,
            .ranges = listed_ranges,
            .first_host = "240.0.0.0",
            .first_range = "244.0.0.0/30",
            .file_bytes = try db.integer("PRAGMA page_count;") * page_bytes,
        });
    }
    try ws.objectField("runtime_ms");
    try ws.write(timer.read() / std.time.ns_per_ms);
    try ws.endObject();
    try output.writer.writeByte('\n');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = manifest_path, .data = output.written(), .flags = .{ .permissions = .fromMode(0o600), .exclusive = true } });
    return 0;
}

// Why: A load reserves pages for the widest rows before it writes one, so a single list of 8,388,608 entries is refused.
const list_entries: u32 = 4 * 1024 * 1024;

// Does:  Loads count IPv4 hosts or ranges as lists of at most list_entries through the store's begin, chunk and commit; returns how many.
fn loadLists(db: *durable.Store, kind: Kind, count: u32, now: i64) !u32 {
    const methods = engine.core.list_load.Methods(durable.Store);
    var scopes: [engine.core.ban_limits.chunk_entries]durable.ban_records.Scope = undefined;
    var name: [32]u8 = undefined;
    var lists: u32 = 0;
    var next: u32 = 0;
    while (next < count) {
        const end = next + @min(list_entries, count - next);
        const declared = end - next;
        lists += 1;
        const begun = try methods.beginListLoad(db, try std.fmt.bufPrint(&name, "fixture-{s}-{d}", .{ @tagName(kind), lists }), declared, @splat(0), 0, now);
        var staged: u64 = 0;
        while (next < end) {
            const chunk = scopes[0..@min(scopes.len, end - next)];
            for (chunk, next..) |*scope, index| scope.* = standingScope(.ipv4, kind, @intCast(index));
            staged += try methods.stageListChunk(db, begun.load_id, chunk);
            next += @intCast(chunk.len);
        }
        if (staged != declared) return error.FixtureUnexpectedValue;
        _ = try methods.commitListLoad(db, begun.load_id, begun.placer, staged, engine.core.list_load.setBit(if (kind == .host) .ipv4_host else .ipv4_range), now);
    }
    return lists;
}

// Why: Ends a whole jail ban term after placement, the length of strike 1, so every record reads as a first detection that expired.
const record_term_s: i64 = 3_600;
// Why: Every record of a state carries the same matched line, so its text costs one buffer and its pages are those of real matches.
const match_text: [durable.ban_records.max_match_bytes]u8 = @splat('m');

// Does:  Writes closed strike-1 records ending step_ms apart from age ago, each with match bytes of matched text, through the store.
// Holds: Each record's address is distinct and its end is past; fill=1 stops once a record frame would be refused at the capacity line.
fn runRecords(allocator: std.mem.Allocator, dir: []const u8, arguments: []const []const u8, stderr: *std.Io.Writer) !u8 {
    var count: u64 = 0;
    var fill = false;
    var age_s: u64 = 0;
    var step_ms: u64 = 1_000;
    var jail: []const u8 = "sshd";
    var sync_off = false;
    var match_bytes: usize = 0;
    for (arguments) |argument| {
        const split = std.mem.indexOfScalar(u8, argument, '=') orelse return error.InvalidOption;
        const key = argument[0..split];
        const value = argument[split + 1 ..];
        if (std.mem.eql(u8, key, "count")) {
            count = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, key, "fill")) {
            if (!std.mem.eql(u8, value, "1")) return error.InvalidOption;
            fill = true;
        } else if (std.mem.eql(u8, key, "age")) {
            age_s = try (try shared.duration.parse(value, false)).nativeSeconds();
        } else if (std.mem.eql(u8, key, "step_ms")) {
            step_ms = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, key, "jail")) {
            if (value.len == 0 or value.len > 64) return error.InvalidOption;
            jail = value;
        } else if (std.mem.eql(u8, key, "sync")) {
            sync_off = (std.meta.stringToEnum(SyncMode, value) orelse return error.InvalidOption) == .off;
        } else if (std.mem.eql(u8, key, "match")) {
            match_bytes = try std.fmt.parseInt(usize, value, 10);
            if (match_bytes > durable.ban_records.max_match_bytes) return error.InvalidOption;
        } else return error.InvalidOption;
    }
    // Why: Addresses are drawn from 10.0.0.0/8, so no two records of one state share an address.
    const max_records: u64 = 1 << 24;
    if (fill == (count != 0) or count > max_records or age_s == 0 or age_s > 86_400 * 3650 or step_ms == 0 or step_ms > 86_400_000) return error.InvalidOption;
    const limit = if (fill) max_records else count;
    _ = std.c.umask(0o077);
    const io = shared.runtime.io();
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try sys.fchmodat(std.posix.AT.FDCWD, dir, 0o700, 0);
    const path = try std.fmt.allocPrint(allocator, "{s}/fail2zig.sqlite", .{dir});
    defer allocator.free(path);
    const manifest_path = try std.fmt.allocPrint(allocator, "{s}/manifest.json", .{dir});
    defer allocator.free(manifest_path);
    for ([_][]const u8{ path, manifest_path }) |existing| {
        if (std.Io.Dir.cwd().access(io, existing, .{})) |_| return error.FixtureOutputExists else |failure| if (failure != error.FileNotFound) return failure;
    }
    var timer = try shared.clock.Timer.start();
    const now = shared.clock.microTimestamp();
    const first_end = now - @as(i64, @intCast(age_s)) * second_us;
    const step_us: i64 = @intCast(step_ms * 1_000);
    if (first_end - record_term_s * second_us < 0) return error.InvalidOption;
    var db = try durable.Store.openRuntime(allocator, path);
    defer db.close();
    db.runtime_path = path;
    try db.configureRuntimeLimits();
    if (sync_off) try db.exec("PRAGMA synchronous=OFF;");
    try db.prepareCurrentSchema(.{ .maximum_pending = 64, .migration = .{ .state_path = path, .now_us = now, .history_max_matches = 10 } });
    try db.beginWrite();
    const placer = db.placerId(.jail, jail) catch |failure| {
        db.rollback();
        return failure;
    };
    try db.commitTransaction();
    const budget = engine.core.store_budget;
    var written: u64 = 0;
    var items: [engine.core.ban_limits.expiry_group]durable.ban_records.Expiry = undefined;
    while (written < limit) {
        if (fill and try db.intakeHeld(budget.record_pages)) break;
        const batch: usize = @intCast(@min(items.len, limit - written));
        const last_end = first_end + @as(i64, @intCast(written + batch - 1)) * step_us;
        if (last_end >= now) {
            try stderr.print("records: wrote {d} records. The next batch reaches the present. Increase age or reduce step_ms.\n", .{written});
            return 1;
        }
        try db.beginWrite();
        for (items[0..batch], 0..) |*item, offset| {
            const end = first_end + @as(i64, @intCast(written + offset)) * step_us;
            item.* = .{ .scope = recordScope(written + offset), .gone_us = end };
            const match: ?[]const u8 = if (match_bytes == 0) null else match_text[0..match_bytes];
            _ = db.placeActive(.{ .origin = .detection, .placer = placer, .scope = item.scope, .strike = 1, .deadline_us = end, .match = match }, end - record_term_s * second_us) catch |failure| {
                db.rollback();
                return failure;
            };
        }
        try db.commitTransaction();
        if (try db.closeExpired(items[0..batch], last_end) != batch) return error.FixtureUnexpectedValue;
        written += batch;
    }
    if (fill and !try db.intakeHeld(budget.record_pages)) {
        try stderr.print("records: wrote all {d} distinct addresses before reaching capacity. Increase match bytes.\n", .{written});
        return 1;
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var ws: std.json.Stringify = .{ .writer = &output.writer, .options = .{ .whitespace = .indent_2 } };
    const exe = try std.process.executablePathAlloc(io, allocator);
    defer allocator.free(exe);
    var exe_hash: [64]u8 = undefined;
    try fileSha256(exe, &exe_hash);
    try ws.beginObject();
    try ws.objectField("shape");
    try ws.write("records");
    try ws.objectField("generator");
    try ws.write("tests/tools/load_fixture/fixture.zig");
    try ws.objectField("generator_sha256");
    try ws.write(exe_hash[0..]);
    try ws.objectField("build_mode");
    try ws.write(@tagName(@import("builtin").mode));
    try ws.objectField("arguments");
    try ws.write(arguments);
    try ws.objectField("construction");
    try ws.write("production Store methods: one placer, then per 64 records one placing transaction and one expiring close; never confirmed");
    try ws.objectField("match_bytes");
    try ws.write(match_bytes);
    try ws.objectField("connection_synchronous");
    try ws.write(if (sync_off) "OFF on the generator connection (construction speed only; not a durability or timing result)" else "FULL (runtime default)");
    try ws.objectField("record");
    try ws.write(.{ .jail = jail, .origin = "detection", .strike = 1, .term_s = record_term_s, .end = "expired", .first_address = "10.0.0.0", .step_ms = step_ms });
    try ws.objectField("first_end_us");
    try ws.write(first_end);
    try ws.objectField("last_end_us");
    try ws.write(if (written == 0) null else @as(?i64, first_end + @as(i64, @intCast(written - 1)) * step_us));
    try ws.objectField("written");
    try ws.write(.{ .placer = 1, .record = written, .placement = 0, .membership = 0, .active_evidence = 0 });
    try ws.objectField("capacity");
    try ws.write(.{ .capacity_pages = budget.capacity_pages, .record_pages = budget.record_pages, .used_pages = try db.usedPages(), .owed_pages = try db.owedPages(), .held = try db.intakeHeld(budget.record_pages) });
    try ws.objectField("footprint");
    // Why: A per-table dbstat sum walks every page, which a full file cannot finish inside the store's runtime work budget.
    try ws.write(.{ .file_bytes = try db.integer("PRAGMA page_count;") * try db.integer("PRAGMA page_size;"), .free_pages = try db.integer("PRAGMA freelist_count;") });
    try ws.objectField("runtime_ms");
    try ws.write(timer.read() / std.time.ns_per_ms);
    try ws.endObject();
    try output.writer.writeByte('\n');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = manifest_path, .data = output.written(), .flags = .{ .permissions = .fromMode(0o600), .exclusive = true } });
    return 0;
}

const Family = enum { ipv4, ipv6 };
const Kind = enum { host, range };
// Does:  The origins a standing fixture entry may have, by the words the record shows; manual is an operator's.
const StandingOrigin = enum { manual, config, import, detection };
// Why: The placer name of an import run is its 32-byte run id in hex; the fixture's run is all zeros and has no migration row.
const fixture_run_name: [64]u8 = @splat('0');

// Does:  Writes count in-force standing single placements of one family, kind and origin through the store's placement methods.
// Holds: Hosts are marked published in the transaction that places them; ranges stay pending, since only a range build publishes one.
fn runStanding(allocator: std.mem.Allocator, dir: []const u8, arguments: []const []const u8) !u8 {
    var count: u32 = 0;
    var family: Family = .ipv4;
    var kind: Kind = .host;
    var origin: StandingOrigin = .manual;
    var sync_off = false;
    for (arguments) |argument| {
        const split = std.mem.indexOfScalar(u8, argument, '=') orelse return error.InvalidOption;
        const key = argument[0..split];
        const value = argument[split + 1 ..];
        if (std.mem.eql(u8, key, "count")) {
            count = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, key, "family")) {
            family = std.meta.stringToEnum(Family, value) orelse return error.InvalidOption;
        } else if (std.mem.eql(u8, key, "kind")) {
            kind = std.meta.stringToEnum(Kind, value) orelse return error.InvalidOption;
        } else if (std.mem.eql(u8, key, "origin")) {
            origin = std.meta.stringToEnum(StandingOrigin, value) orelse return error.InvalidOption;
        } else if (std.mem.eql(u8, key, "sync")) {
            sync_off = (std.meta.stringToEnum(SyncMode, value) orelse return error.InvalidOption) == .off;
        } else return error.InvalidOption;
    }
    if (count == 0 or count > engine.core.ban_limits.standing_ceiling_max) return error.InvalidOption;
    _ = std.c.umask(0o077);
    const io = shared.runtime.io();
    try std.Io.Dir.cwd().createDirPath(io, dir);
    try sys.fchmodat(std.posix.AT.FDCWD, dir, 0o700, 0);
    const path = try std.fmt.allocPrint(allocator, "{s}/fail2zig.sqlite", .{dir});
    defer allocator.free(path);
    const manifest_path = try std.fmt.allocPrint(allocator, "{s}/manifest.json", .{dir});
    defer allocator.free(manifest_path);
    for ([_][]const u8{ path, manifest_path }) |existing| {
        if (std.Io.Dir.cwd().access(io, existing, .{})) |_| return error.FixtureOutputExists else |failure| if (failure != error.FileNotFound) return failure;
    }
    var timer = try shared.clock.Timer.start();
    const now = shared.clock.microTimestamp();
    var db = try durable.Store.openRuntime(allocator, path);
    defer db.close();
    db.runtime_path = path;
    try db.configureRuntimeLimits();
    if (sync_off) try db.exec("PRAGMA synchronous=OFF;");
    try db.prepareCurrentSchema(.{ .maximum_pending = 64, .migration = .{ .state_path = path, .now_us = now, .history_max_matches = 10 } });
    const placer: ?i64 = switch (origin) {
        .manual => null,
        .config, .detection, .import => placer: {
            try db.beginWrite();
            const id = db.placerId(if (origin == .import) .import_run else .jail, if (origin == .import) &fixture_run_name else "sshd") catch |failure| {
                db.rollback();
                return failure;
            };
            try db.commitTransaction();
            break :placer id;
        },
    };
    const batch_limit = engine.core.ban_limits.standing_batch_elements;
    var items: [batch_limit]durable.Store.standing_work.Single = undefined;
    const budget = engine.core.store_budget;
    var written: u32 = 0;
    while (written < count) {
        const batch: u32 = @min(batch_limit, count - written);
        try db.beginIntakeWrite(budget.ban_pages);
        for (items[0..batch], written..written + batch) |*item, index| {
            const scope = standingScope(family, kind, @intCast(index));
            const ban: durable.ban_records.StandingBan = .{
                .origin = switch (origin) {
                    .manual => .operator,
                    .config => .config,
                    .import => .import,
                    .detection => .detection,
                },
                .placer = placer,
                .scope = scope,
                .strike = if (origin == .detection) 4 else 0,
            };
            const id = db.placeStanding(ban, now) catch |failure| {
                db.rollback();
                return failure;
            };
            item.* = .{ .id = id, .scope = scope };
        }
        if (kind == .host) db.publishStanding(items[0..batch], now) catch |failure| {
            db.rollback();
            return failure;
        };
        try db.commitTransaction();
        written += batch;
    }

    var output: std.Io.Writer.Allocating = .init(allocator);
    defer output.deinit();
    var ws: std.json.Stringify = .{ .writer = &output.writer, .options = .{ .whitespace = .indent_2 } };
    const exe = try std.process.executablePathAlloc(io, allocator);
    defer allocator.free(exe);
    var exe_hash: [64]u8 = undefined;
    try fileSha256(exe, &exe_hash);
    try ws.beginObject();
    try ws.objectField("shape");
    try ws.write("standing");
    try ws.objectField("generator");
    try ws.write("tests/tools/load_fixture/fixture.zig");
    try ws.objectField("generator_sha256");
    try ws.write(exe_hash[0..]);
    try ws.objectField("build_mode");
    try ws.write(@tagName(@import("builtin").mode));
    try ws.objectField("arguments");
    try ws.write(arguments);
    try ws.objectField("construction");
    try ws.write("production Store methods: placeStanding for every entry, then publishStanding for hosts, 4,096 entries a transaction; no kernel set was written");
    try ws.objectField("connection_synchronous");
    try ws.write(if (sync_off) "OFF on the generator connection (construction speed only; not a durability or timing result)" else "FULL (runtime default)");
    try ws.objectField("entry");
    try ws.write(.{
        .family = @tagName(family),
        .kind = @tagName(kind),
        .origin = @tagName(origin),
        .state = if (kind == .host) "standing" else "standing_pending",
        .placed_us = now,
        .first_entry = switch (family) {
            .ipv4 => if (kind == .host) "240.0.0.0" else "244.0.0.0/30",
            .ipv6 => if (kind == .host) "2001:db8::" else "2001:db8::/64",
        },
    });
    try ws.objectField("written");
    try ws.write(.{ .placer = @as(u8, @intFromBool(placer != null)), .placement = written, .membership = written });
    try ws.objectField("footprint");
    // Why: A per-table dbstat sum walks every page, which a large file cannot finish inside the store's runtime work budget.
    try ws.write(.{ .file_bytes = try db.integer("PRAGMA page_count;") * try db.integer("PRAGMA page_size;"), .free_pages = try db.integer("PRAGMA freelist_count;") });
    try ws.objectField("runtime_ms");
    try ws.write(timer.read() / std.time.ns_per_ms);
    try ws.endObject();
    try output.writer.writeByte('\n');
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = manifest_path, .data = output.written(), .flags = .{ .permissions = .fromMode(0o600), .exclusive = true } });
    return 0;
}

// Why: IPv4 entries are in 240.0.0.0/4 (RFC 6890 section 2.2.2, reserved) and IPv6 in 2001:db8::/32 (RFC 3849), so no peer is ever blocked.
fn standingScope(family: Family, kind: Kind, index: u32) durable.ban_records.Scope {
    var addr: [16]u8 = @splat(0);
    switch (family) {
        .ipv4 => {
            const base: u32 = if (kind == .host) 0xf000_0000 else 0xf400_0000;
            const value = if (kind == .host) base + index else base + index * 4;
            std.mem.writeInt(u32, addr[0..4], value, .big);
            return .{ .set = if (kind == .host) .ipv4_host else .ipv4_range, .addr = addr, .prefix = if (kind == .host) 32 else 30 };
        },
        .ipv6 => {
            addr[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
            if (kind == .host) std.mem.writeInt(u32, addr[12..16], index, .big) else std.mem.writeInt(u32, addr[4..8], index, .big);
            return .{ .set = if (kind == .host) .ipv6_host else .ipv6_range, .addr = addr, .prefix = if (kind == .host) 128 else 64 };
        },
    }
}

fn recordScope(index: u64) durable.ban_records.Scope {
    var addr: [16]u8 = @splat(0);
    addr[0..4].* = .{ 10, @truncate(index >> 16), @truncate(index >> 8), @truncate(index) };
    return .{ .set = .ipv4_host, .addr = addr, .prefix = 32 };
}

// Holds: A ban is placed at strike 1 only after the store reads the address's strike as 0, so the fixture never writes a ladder it skipped.
fn placeFirstStrike(db: *durable.Store, placer: i64, scope: durable.ban_records.Scope, deadline: i64, now: i64) !void {
    if ((try db.strikeCount(scope, now)).count != 0) return error.FixtureUnexpectedValue;
    _ = try db.placeActive(.{ .origin = .detection, .placer = placer, .scope = scope, .strike = 1, .deadline_us = deadline }, now);
}

// Does:  Places one active ban: a host as a jail's first strike, a range as an operator's, since no detection bans a range.
fn placeOne(db: *durable.Store, placer: i64, kind: Kind, scope: durable.ban_records.Scope, deadline: i64, now: i64) !void {
    if (kind == .host) return placeFirstStrike(db, placer, scope, deadline, now);
    _ = try db.placeActive(.{ .origin = .operator, .placer = placer, .scope = scope, .deadline_us = deadline, .uid = 0 }, now);
}

// Why: 198.18.0.0/15 is reserved for benchmarking (RFC 2544), and 16,384 ranges of four addresses fill its first half exactly.
fn activeScope(kind: Kind, index: u32) durable.ban_records.Scope {
    var addr: [16]u8 = @splat(0);
    std.mem.writeInt(u32, addr[0..4], if (kind == .host) 0xc613_0000 + index else 0xc612_0000 + index * 4, .big);
    return .{ .set = if (kind == .host) .ipv4_host else .ipv4_range, .addr = addr, .prefix = if (kind == .host) 32 else 30 };
}

fn fileSha256(path: []const u8, out: *[64]u8) !void {
    var file = try std.Io.Dir.cwd().openFile(shared.runtime.io(), path, .{});
    defer file.close(shared.runtime.io());
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    while (true) {
        const read = file.readStreaming(shared.runtime.io(), &.{&buffer}) catch |failure| switch (failure) {
            error.EndOfStream => break,
            else => return failure,
        };
        if (read == 0) break;
        hash.update(buffer[0..read]);
    }
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    _ = try std.fmt.bufPrint(out, "{x}", .{&digest});
}

// Why: The daemon adds one range at a time and reads every rule before each, so 16,384 ranges would take it hours.
fn runRules(allocator: std.mem.Allocator, path: []const u8) !u8 {
    var db = try durable.Store.openRuntime(allocator, path);
    defer db.close();
    db.runtime_path = path;
    try db.configureRuntimeLimits();
    const installation = try db.readInstallation() orelse created: {
        var id: [16]u8 = undefined;
        shared.runtime.io().random(&id);
        const fresh = try effect.Installation.init(id, .nftables, "/proc/self/ns/net");
        try db.admitInstallation(fresh, .{ .selector = fresh.selector(), .disposition = .verified_absent });
        break :created fresh;
    };
    const manager = try effect_runtime.Manager.create(allocator, &db, installation);
    defer manager.destroy();
    manager.inspector.standing_available = true;
    try manager.admit();
    while (try manager.syncView()) {}
    var found = try manager.inspector.inspect();
    defer found.deinit();
    const held = found.entries;
    defer found.entries = held;
    var ranges: std.ArrayList(firewall.Entry) = .empty;
    defer ranges.deinit(allocator);
    for (manager.rows[0..manager.count]) |row| {
        const scope = row.evidence.scope;
        if (!scope.range()) continue;
        try ranges.append(allocator, .{ .address = scope.address(), .scope = scope, .effect_id = row.key, .deadline_us = row.evidence.wanted.present });
    }
    found.entries = ranges.items;
    var timer = try shared.clock.Timer.start();
    var progress: firewall.MutationProgress = .{};
    try manager.inspector.changeLayoutNft(&found, &timer, &progress);
    return 0;
}
pub fn main(init: std.process.Init) !u8 {
    shared.runtime.set(init.io);
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();
    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    var stderr_writer = std.Io.File.stderr().writerStreaming(init.io, &.{});
    const stderr = &stderr_writer.interface;
    if (argv.len >= 3) {
        if (std.mem.eql(u8, argv[1], "active")) return runActive(allocator, argv[2], argv[3..]);
        if (std.mem.eql(u8, argv[1], "records")) return runRecords(allocator, argv[2], argv[3..], stderr);
        if (std.mem.eql(u8, argv[1], "standing")) return runStanding(allocator, argv[2], argv[3..]);
        if (std.mem.eql(u8, argv[1], "rules")) return runRules(allocator, argv[2]);
    }
    try stderr.writeAll(usage);
    return 2;
}
