// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds a migration plan from an inspected source and its snapshot, stores and reloads it, and checks it for staleness and drift.
// Holds: A plan loads only from a regular file owned by the reader or root and writable by no one else, with a matching digest.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const inspect = @import("inspect.zig");
const registry = @import("../filters/registry.zig");
const fail2ban = @import("../config/fail2ban.zig");
const snapshot = @import("sqlite_snapshot.zig");
const db = @import("fail2ban_db.zig");

pub const schema_version: u32 = 2;
// Why: An older plan still loads so status and rollback can finish its run; validation and staging refuse it.
pub const oldest_readable_schema_version: u32 = 1;
pub const validity_us: i64 = 24 * 60 * 60 * 1_000_000;
pub const max_plan_bytes: usize = 16 * 1024 * 1024;
// Why: fail2ban's default socket path.
pub const default_runtime_socket = "/var/run/fail2ban/fail2ban.sock";

pub const Error = inspect.Error || snapshot.Error || error{
    PlanTooLarge,
    PlanUnreadable,
    PlanInvalid,
    PlanTampered,
    PlanWriteFailed,
    PlanFileUnsafe,
};

pub const Continuity = enum { lossless, reset_replay };

pub const PlanOptions = struct {
    source_dir: []const u8,
    source_db: ?[]const u8 = null,
    snapshot: ?*const snapshot.Snapshot = null,
    continuity: Continuity = .reset_replay,
    replay_window_s: ?u32 = null,
    now_us: i64,
    host_id: [32]u8,
    tool_version: []const u8 = "unknown",
    runtime_socket: ?[]const u8 = null,
    limits: inspect.Limits = .{},
};

pub const SnapshotRecord = struct {
    path: []const u8,
    recorded_sha256: []const u8,
    version: i64,
    captured_us: i64,
    jails: u64,
    logs: u64,
    bans: u64,
    bips: u64,
};

pub const Change = struct { group: []const u8, change: []const u8 };
pub const Blocker = struct { group: []const u8, kind: []const u8, reason: []const u8 };
pub const FileFingerprint = struct { path: []const u8, sha256: []const u8 };
pub const Drift = struct { files: []const FileFingerprint, runtime_socket: []const u8, runtime_state: []const u8 };

pub const Document = struct {
    schema_version: u32 = schema_version,
    tool_version: []const u8,
    host_id_hex: []const u8,
    created_us: i64,
    valid_until_us: i64,
    continuity: []const u8,
    replay_window_s: ?u32,
    source_dir: []const u8,
    source_db: ?[]const u8,
    snapshot: ?SnapshotRecord,
    snapshot_fp: ?[]const u8,
    manifest: std.json.Value,
    assumptions: []const []const u8,
    semantic_changes: []const Change,
    blockers: []const Blocker,
    secret_boundaries: []const []const u8,
    selection: []const []const u8,
    drift: Drift,
    digest: []const u8,
};

pub const Plan = struct {
    arena: std.heap.ArenaAllocator,
    doc: Document,
    plan_fp: ?[32]u8,
    // Why: A mapping can lose support while the saved document and its digest stay the same.
    compatibility_blocker: ?[]const u8 = null,

    pub fn deinit(self: *Plan) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn plan(allocator: std.mem.Allocator, options: PlanOptions) Error!Plan {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    const a = arena_state.allocator();

    var manifest = try inspect.inspect(allocator, .{ .source_dir = options.source_dir, .tool_version = options.tool_version, .limits = options.limits });
    defer manifest.deinit();

    var builder = Builder{ .a = a, .options = options, .manifest = &manifest };
    try builder.collectGroupFindings();
    try builder.collectSecretBoundaries();
    try builder.collectSnapshot();
    try builder.collectContinuity();

    std.mem.sort([]const u8, builder.assumptions.items, {}, stringLessThan);
    std.mem.sort(Change, builder.changes.items, {}, changeLessThan);
    std.mem.sort(Blocker, builder.blockers.items, {}, blockerLessThan);
    std.mem.sort([]const u8, builder.secrets.items, {}, stringLessThan);
    std.mem.sort([]const u8, builder.selection.items, {}, stringLessThan);

    var files = std.ArrayListUnmanaged(FileFingerprint).empty;
    for (manifest.files) |f| try files.append(a, .{ .path = try a.dupe(u8, f.path), .sha256 = try hex(a, f.sha256) });
    const socket_path = options.runtime_socket orelse default_runtime_socket;

    var doc = Document{
        .tool_version = try a.dupe(u8, options.tool_version),
        .host_id_hex = try hex(a, options.host_id),
        .created_us = options.now_us,
        .valid_until_us = options.now_us +| validity_us,
        .continuity = @tagName(options.continuity),
        .replay_window_s = options.replay_window_s,
        .source_dir = try a.dupe(u8, options.source_dir),
        .source_db = if (options.source_db) |p| try a.dupe(u8, p) else null,
        .snapshot = builder.snapshot_record,
        .snapshot_fp = builder.snapshot_fp,
        .manifest = try manifestValue(a, &manifest),
        .assumptions = try builder.assumptions.toOwnedSlice(a),
        .semantic_changes = try builder.changes.toOwnedSlice(a),
        .blockers = try builder.blockers.toOwnedSlice(a),
        .secret_boundaries = try builder.secrets.toOwnedSlice(a),
        .selection = try builder.selection.toOwnedSlice(a),
        .drift = .{
            .files = try files.toOwnedSlice(a),
            .runtime_socket = try a.dupe(u8, socket_path),
            .runtime_state = runtimeState(socket_path),
        },
        .digest = "",
    };
    doc.digest = try computeDigest(a, &doc);
    var counting: std.Io.Writer.Discarding = .init(&.{});
    std.json.Stringify.value(doc, .{}, &counting.writer) catch return error.OutOfMemory;
    if (counting.fullCount() > max_plan_bytes) return error.PlanTooLarge;
    return .{ .arena = arena_state, .doc = doc, .plan_fp = null };
}

const Builder = struct {
    a: std.mem.Allocator,
    options: PlanOptions,
    manifest: *const inspect.Manifest,
    assumptions: std.ArrayListUnmanaged([]const u8) = .empty,
    changes: std.ArrayListUnmanaged(Change) = .empty,
    blockers: std.ArrayListUnmanaged(Blocker) = .empty,
    secrets: std.ArrayListUnmanaged([]const u8) = .empty,
    selection: std.ArrayListUnmanaged([]const u8) = .empty,
    snapshot_record: ?SnapshotRecord = null,
    snapshot_fp: ?[]const u8 = null,
    snapshot_usable: bool = false,

    fn addBlocker(self: *Builder, group: []const u8, kind: []const u8, reason: []const u8) Error!void {
        for (self.blockers.items) |b| if (std.mem.eql(u8, b.group, group) and std.mem.eql(u8, b.reason, reason)) return;
        try self.blockers.append(self.a, .{ .group = try self.a.dupe(u8, group), .kind = kind, .reason = try self.a.dupe(u8, reason) });
    }

    fn addChange(self: *Builder, group: []const u8, change: []const u8) Error!void {
        try self.changes.append(self.a, .{ .group = try self.a.dupe(u8, group), .change = change });
    }

    fn collectGroupFindings(self: *Builder) Error!void {
        for (self.manifest.groups) |g| {
            if (!g.enabled) continue;
            switch (g.disposition.kind) {
                .supported => try self.selection.append(self.a, try self.a.dupe(u8, g.name)),
                .operator_change, .blocker => for (g.disposition.reasons) |r| try self.addBlocker(g.name, @tagName(g.disposition.kind), r),
                .not_enabled => {},
            }
            if (std.mem.eql(u8, g.mapping.scope, "port")) try self.addChange(g.name, "port-scope-widened-to-host");
            if (std.mem.startsWith(u8, g.backend, "systemd")) {
                try self.addChange(g.name, "backend-substitution:systemd->journalctl");
                if (g.journalmatch != null) try self.addChange(g.name, "journalmatch-replacement:native-origin-qualification");
            } else if (!std.mem.eql(u8, g.backend, "auto")) {
                try self.addChange(g.name, try std.fmt.allocPrint(self.a, "backend-substitution:{s}->file", .{g.backend}));
            }
            if (std.mem.eql(u8, g.mapping.duration, "permanent")) try self.addChange(g.name, "permanent-ban-becomes-standing");
            try self.addChange(g.name, "ban-over-7-days-cut-to-7-days");
            try self.addChange(g.name, "ban-length-replaced-by-strike-system");
        }
    }

    fn collectSecretBoundaries(self: *Builder) Error!void {
        const ini = fail2ban.loadJailConfig(self.a, self.options.source_dir) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return,
        };
        for (self.manifest.groups) |g| {
            for ([_][]const u8{ "destemail", "sender", "mta" }) |key| {
                const value = fail2ban.resolve(self.a, &ini, g.name, key) catch null;
                if (value != null) try self.secrets.append(self.a, try std.fmt.allocPrint(self.a, "{s}/{s}", .{ g.name, key }));
            }
            const action = (fail2ban.resolve(self.a, &ini, g.name, "action") catch null) orelse continue;
            const selectors = fail2ban.splitSelectors(self.a, action) catch continue;
            for (selectors) |selector| {
                const sel = fail2ban.parseSelector(self.a, selector) catch continue;
                var it = sel.parameters.iterator();
                while (it.next()) |kv| {
                    if (!isSecretParameter(kv.key_ptr.*)) continue;
                    try self.secrets.append(self.a, try std.fmt.allocPrint(self.a, "{s}/action/{s}/{s}", .{ g.name, sel.name, kv.key_ptr.* }));
                }
            }
        }
    }

    fn collectSnapshot(self: *Builder) Error!void {
        const snap = self.options.snapshot orelse {
            if (self.options.source_db != null) try self.addBlocker("*", "snapshot", "snapshot-missing");
            return;
        };
        const recorded = try hex(self.a, snap.destination_sha256);
        self.snapshot_record = .{
            .path = try self.a.dupe(u8, snap.destination_path),
            .recorded_sha256 = recorded,
            .version = snap.version,
            .captured_us = snap.captured_us,
            .jails = snap.row_counts.jails,
            .logs = snap.row_counts.logs,
            .bans = snap.row_counts.bans,
            .bips = snap.row_counts.bips,
        };
        const actual = snapshot.sha256File(snap.destination_path) catch {
            try self.addBlocker("*", "snapshot", "snapshot-unreadable");
            return;
        };
        self.snapshot_fp = try hex(self.a, actual);
        if (!std.mem.eql(u8, &actual, &snap.destination_sha256)) {
            try self.addBlocker("*", "snapshot", "snapshot-fingerprint-mismatch");
            return;
        }
        if (snap.version != db.expected_version) {
            try self.addBlocker("*", "snapshot", try std.fmt.allocPrint(self.a, "snapshot-version:{d}", .{snap.version}));
            return;
        }
        self.snapshot_usable = true;
    }

    fn collectContinuity(self: *Builder) Error!void {
        switch (self.options.continuity) {
            .reset_replay => {
                try self.assumptions.append(self.a, "non_lossless:true");
                if (self.options.replay_window_s) |w| {
                    try self.assumptions.append(self.a, try std.fmt.allocPrint(self.a, "replay_window_s:{d}", .{w}));
                } else try self.addBlocker("*", "continuity", "replay-window-missing");
            },
            .lossless => {
                var logs = std.ArrayListUnmanaged(LogRow).empty;
                if (self.snapshot_usable) try self.readLogs(&logs);
                for (self.manifest.groups) |g| {
                    if (!g.enabled) continue;
                    const usable = !std.mem.startsWith(u8, g.backend, "systemd") and self.snapshot_usable and hasUsableLog(logs.items, g);
                    if (!usable) try self.addBlocker(g.name, "continuity", try std.fmt.allocPrint(self.a, "continuity-unavailable:{s}", .{g.name}));
                }
            },
        }
    }

    const LogRow = struct { jail: []const u8, path: []const u8 };

    fn readLogs(self: *Builder, out: *std.ArrayListUnmanaged(LogRow)) Error!void {
        const path = self.snapshot_record.?.path;
        var reader = db.Reader.open(self.a, path) catch {
            try self.addBlocker("*", "snapshot", "snapshot-unreadable");
            self.snapshot_usable = false;
            return;
        };
        defer reader.close();
        var it = try reader.logs();
        defer it.deinit();
        while (try it.next()) |row| {
            const p = switch (row.path) {
                .present => |v| v,
                else => continue,
            };
            const md5_present = row.firstlinemd5 == .present;
            if (!md5_present) continue;
            try out.append(self.a, .{ .jail = row.jail, .path = p });
        }
    }

    fn hasUsableLog(logs: []const LogRow, g: inspect.Group) bool {
        for (g.logpaths) |lp| {
            for (logs) |row| if (std.mem.eql(u8, row.jail, g.name) and std.mem.eql(u8, row.path, lp)) return true;
        }
        return false;
    }
};

// Holds: A name too long to lowercase counts as secret, so an unchecked name is withheld.
fn isSecretParameter(name: []const u8) bool {
    var lower_buf: [128]u8 = undefined;
    if (name.len > lower_buf.len) return true;
    const lower = std.ascii.lowerString(&lower_buf, name);
    if (std.mem.startsWith(u8, lower, "smtp")) return true;
    for ([_][]const u8{ "pass", "token", "key", "secret" }) |needle| if (std.mem.indexOf(u8, lower, needle) != null) return true;
    return false;
}

// Does:  Reports absent only when the socket path does not exist; an existing path or any other error is unknown.
fn runtimeState(socket_path: []const u8) []const u8 {
    std.Io.Dir.cwd().access(shared.runtime.io(), socket_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return "absent",
        else => return "unknown",
    };
    return "unknown";
}

fn manifestValue(a: std.mem.Allocator, manifest: *const inspect.Manifest) Error!std.json.Value {
    var buf: std.Io.Writer.Allocating = .init(a);
    inspect.renderJson(manifest, &buf.writer) catch return error.OutOfMemory;
    return std.json.parseFromSliceLeaky(std.json.Value, a, std.mem.trimEnd(u8, buf.written(), "\n"), .{}) catch return error.OutOfMemory;
}

fn computeDigest(a: std.mem.Allocator, doc: *const Document) Error![]const u8 {
    var copy = doc.*;
    // Why: The digest field is blanked so the digest covers every other field and never itself.
    copy.digest = "";
    var hasher = std.crypto.hash.sha2.Sha256.init(.{});
    var buf: std.Io.Writer.Allocating = .init(a);
    std.json.Stringify.value(copy, .{}, &buf.writer) catch return error.OutOfMemory;
    hasher.update(buf.written());
    return try hex(a, hasher.finalResult());
}

fn hex(a: std.mem.Allocator, digest: [32]u8) Error![]const u8 {
    return std.fmt.allocPrint(a, "{x}", .{&digest});
}

fn stringLessThan(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.order(u8, x, y) == .lt;
}
fn changeLessThan(_: void, x: Change, y: Change) bool {
    const g = std.mem.order(u8, x.group, y.group);
    if (g != .eq) return g == .lt;
    return std.mem.order(u8, x.change, y.change) == .lt;
}
fn blockerLessThan(_: void, x: Blocker, y: Blocker) bool {
    const g = std.mem.order(u8, x.group, y.group);
    if (g != .eq) return g == .lt;
    return std.mem.order(u8, x.reason, y.reason) == .lt;
}

pub fn renderJson(p: *const Plan, writer: *std.Io.Writer) !void {
    try std.json.Stringify.value(p.doc, .{}, writer);
    try writer.writeByte('\n');
}

pub fn renderTable(p: *const Plan, writer: *std.Io.Writer) !void {
    const d = &p.doc;
    try writer.print("plan: source {s}, created {d}, valid until {d}, continuity {s}\n", .{ d.source_dir, d.created_us, d.valid_until_us, d.continuity });
    if (d.snapshot) |s| try writer.print("snapshot: {s} (version {d}, {d} bans, {d} logs)\n", .{ s.path, s.version, s.bans, s.logs });
    try writer.print("runtime state: {s} ({s})\n", .{ d.drift.runtime_state, d.drift.runtime_socket });
    try writer.writeAll("selection:");
    for (d.selection) |s| try writer.print(" {s}", .{s});
    try writer.writeAll("\nassumptions:");
    for (d.assumptions) |s| try writer.print(" {s}", .{s});
    try writer.writeAll("\n");
    if (d.semantic_changes.len > 0) {
        try writer.writeAll("semantic changes:\n");
        for (d.semantic_changes) |c| try writer.print("  {s}: {s}\n", .{ c.group, c.change });
    }
    if (d.blockers.len > 0) {
        try writer.writeAll("blockers:\n");
        for (d.blockers) |b| try writer.print("  {s} [{s}] {s}\n", .{ b.group, b.kind, b.reason });
    }
    if (d.secret_boundaries.len > 0) {
        try writer.writeAll("secret boundaries (values withheld):\n");
        for (d.secret_boundaries) |s| try writer.print("  {s}\n", .{s});
    }
    try writer.print("digest: {s}\n", .{d.digest});
}

pub fn writePlanFile(p: *const Plan, path: []const u8) Error!void {
    const io = shared.runtime.io();
    var buf: std.Io.Writer.Allocating = .init(p.arena.child_allocator);
    defer buf.deinit();
    renderJson(p, &buf.writer) catch return error.OutOfMemory;
    if (buf.written().len > max_plan_bytes) return error.PlanTooLarge;
    const dir_path = std.fs.path.dirname(path) orelse ".";
    const base = std.fs.path.basename(path);
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{}) catch return error.PlanWriteFailed;
    defer dir.close(io);
    var tmp_name_buf: [std.fs.max_name_bytes]u8 = undefined;
    // Why: Writing a synced temporary file and renaming it (rename(2)) means the plan path never holds a partial plan.
    const tmp_name = std.fmt.bufPrint(&tmp_name_buf, ".{s}.tmp", .{base}) catch return error.PlanWriteFailed;
    const file = dir.createFile(io, tmp_name, .{ .exclusive = true, .permissions = .fromMode(0o600) }) catch return error.PlanWriteFailed;
    var committed = false;
    defer if (!committed) dir.deleteFile(io, tmp_name) catch {};
    {
        defer file.close(io);
        file.writeStreamingAll(io, buf.written()) catch return error.PlanWriteFailed;
        file.sync(io) catch return error.PlanWriteFailed;
    }
    dir.rename(tmp_name, dir, base, io) catch return error.PlanWriteFailed;
    committed = true;
}

pub fn readPlanFile(allocator: std.mem.Allocator, path: []const u8) Error!Plan {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    const a = arena_state.allocator();
    const io = shared.runtime.io();
    // Why: O_NOFOLLOW refuses a symlink at the final component and O_NONBLOCK keeps a FIFO from blocking the open (open(2)).
    const fd = sys.open(path, .{ .ACCMODE = .RDONLY, .NOFOLLOW = true, .NONBLOCK = true, .CLOEXEC = true }, 0) catch |err| switch (err) {
        error.SymLinkLoop => return error.NotRegularFile,
        else => return error.PlanUnreadable,
    };
    const file = std.Io.File{ .handle = fd, .flags = .{ .nonblocking = true } };
    defer file.close(io);
    // Why: The digest is unkeyed, so the plan is trusted only when no one but its reader or root can have written it.
    const stat = sys.fstat(fd) catch return error.PlanUnreadable;
    if (!std.posix.S.ISREG(stat.mode)) return error.NotRegularFile;
    if (stat.uid != std.os.linux.geteuid() and stat.uid != 0) return error.PlanFileUnsafe;
    if (stat.mode & 0o022 != 0) return error.PlanFileUnsafe;
    var reader = file.reader(io, &.{});
    const bytes = reader.interface.allocRemaining(a, .limited(max_plan_bytes)) catch |err| switch (err) {
        error.StreamTooLong => return error.PlanTooLarge,
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.PlanUnreadable,
    };
    var fp: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &fp, .{});
    // Why: The digest covers only fields Document declares, so an added field would otherwise pass the tamper check.
    const doc = std.json.parseFromSliceLeaky(Document, a, bytes, .{ .ignore_unknown_fields = false }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.PlanInvalid,
    };
    if (doc.schema_version < oldest_readable_schema_version or doc.schema_version > schema_version) return error.PlanInvalid;
    const expected = try computeDigest(a, &doc);
    if (!std.mem.eql(u8, expected, doc.digest)) return error.PlanTampered;
    return .{ .arena = arena_state, .doc = doc, .plan_fp = fp, .compatibility_blocker = try compatibilityBlocker(&doc) };
}

fn compatibilityBlocker(doc: *const Document) Error!?[]const u8 {
    if (doc.schema_version != schema_version or doc.blockers.len != 0) return null;
    if (doc.manifest != .object) return error.PlanInvalid;
    const groups = doc.manifest.object.get("groups") orelse return error.PlanInvalid;
    if (groups != .array) return error.PlanInvalid;
    for (groups.array.items) |group| {
        if (group != .object) return error.PlanInvalid;
        const enabled = group.object.get("enabled") orelse return error.PlanInvalid;
        if (enabled != .bool) return error.PlanInvalid;
        if (!enabled.bool) continue;
        const mapping = group.object.get("mapping") orelse return error.PlanInvalid;
        if (mapping != .object) return error.PlanInvalid;
        const name = jsonString(mapping.object, "builtin_filter") orelse continue;
        if (registry.isRetired(name)) return registry.retired_blocker;
    }
    return null;
}

// Does:  Lists each classified filter or action, found or absent at planning, whose files no longer match its digest; empty means none.
pub fn assetDrift(a: std.mem.Allocator, p: *const Plan, source_dir: []const u8) Error![]const []const u8 {
    var reasons = std.ArrayListUnmanaged([]const u8).empty;
    // Why: An older plan recorded no digest for a filter or action without files, so it cannot show that none appeared since.
    if (p.doc.schema_version != schema_version) {
        try reasons.append(a, try std.fmt.allocPrint(a, "plan-schema-outdated:{d}", .{p.doc.schema_version}));
        return reasons.toOwnedSlice(a);
    }
    const manifest = p.doc.manifest;
    if (manifest != .object) return error.PlanInvalid;
    const assets = manifest.object.get("assets") orelse return error.PlanInvalid;
    if (assets != .array) return error.PlanInvalid;
    for (assets.array.items) |item| {
        if (item != .object) return error.PlanInvalid;
        const name = jsonString(item.object, "name") orelse return error.PlanInvalid;
        const kind_text = jsonString(item.object, "kind") orelse return error.PlanInvalid;
        const recorded = jsonString(item.object, "sha256") orelse return error.PlanInvalid;
        const kind = std.meta.stringToEnum(inspect.AssetKind, kind_text) orelse return error.PlanInvalid;
        const loaded = inspect.loadAsset(a, source_dir, kind, name) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try reasons.append(a, try std.fmt.allocPrint(a, "{s}-unreadable:{s}:{s}", .{ kind_text, name, @errorName(err) }));
                continue;
            },
        };
        if (std.mem.eql(u8, try hex(a, inspect.assetDigest(&loaded)), recorded)) continue;
        const change: []const u8 = if (loaded.sources.items.len == 0) "removed" else "changed";
        try reasons.append(a, try std.fmt.allocPrint(a, "{s}-{s}:{s}", .{ kind_text, change, name }));
    }
    return reasons.toOwnedSlice(a);
}

fn jsonString(object: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const value = object.get(name) orelse return null;
    return switch (value) {
        .string => |s| s,
        else => null,
    };
}

pub const Outcome = enum { valid, stale, drifted, blocked };

pub const ValidateOptions = struct {
    now_us: i64,
    source_dir: ?[]const u8 = null,
    snapshot_path: ?[]const u8 = null,
    runtime_socket: ?[]const u8 = null,
};

pub const Validation = struct {
    outcome: Outcome,
    reasons: []const []const u8,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(self: *Validation) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

pub fn validate(allocator: std.mem.Allocator, p: *const Plan, options: ValidateOptions) Error!Validation {
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    errdefer arena_state.deinit();
    const a = arena_state.allocator();
    const d = &p.doc;
    var reasons = std.ArrayListUnmanaged([]const u8).empty;
    var stale = false;
    var drifted = false;

    if (options.now_us > d.valid_until_us) {
        stale = true;
        try reasons.append(a, "stale:valid_until_exceeded");
    }

    const source_dir = options.source_dir orelse d.source_dir;
    for (d.drift.files) |f| {
        const full = if (std.fs.path.isAbsolute(f.path)) f.path else try std.fs.path.join(a, &.{ source_dir, f.path });
        // Why: A configuration file is hashed under the same 1 MiB bound the parser applies, since a larger one cannot have been planned.
        const actual = snapshot.sha256Bounded(full, fail2ban.max_file_bytes) catch {
            drifted = true;
            try reasons.append(a, try std.fmt.allocPrint(a, "file-removed:{s}", .{f.path}));
            continue;
        };
        const actual_hex = try hex(a, actual);
        if (!std.mem.eql(u8, actual_hex, f.sha256)) {
            drifted = true;
            try reasons.append(a, try std.fmt.allocPrint(a, "file-changed:{s}", .{f.path}));
        }
    }
    if (fail2ban.loadJailConfig(a, source_dir)) |ini| {
        const root = std.fs.path.resolve(a, &.{source_dir}) catch return error.OutOfMemory;
        for (ini.sources.items) |occ| {
            const rel = if (std.mem.startsWith(u8, occ.path, root) and occ.path.len > root.len and occ.path[root.len] == '/') occ.path[root.len + 1 ..] else occ.path;
            var known = false;
            for (d.drift.files) |f| if (std.mem.eql(u8, f.path, rel)) {
                known = true;
            };
            if (!known) {
                drifted = true;
                try reasons.append(a, try std.fmt.allocPrint(a, "file-added:{s}", .{rel}));
            }
        }
    } else |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            drifted = true;
            try reasons.append(a, try std.fmt.allocPrint(a, "source-unreadable:{s}", .{@errorName(err)}));
        },
    }

    for (try assetDrift(a, p, source_dir)) |reason| {
        drifted = true;
        try reasons.append(a, reason);
    }

    if (d.snapshot_fp) |recorded| {
        const path = options.snapshot_path orelse (if (d.snapshot) |s| s.path else null);
        if (path) |sp| {
            if (snapshot.sha256File(sp)) |actual| {
                if (!std.mem.eql(u8, try hex(a, actual), recorded)) {
                    drifted = true;
                    try reasons.append(a, "snapshot-changed");
                }
            } else |_| {
                drifted = true;
                try reasons.append(a, "snapshot-missing");
            }
        }
    }

    const socket_path = options.runtime_socket orelse d.drift.runtime_socket;
    const state = runtimeState(socket_path);
    if (!std.mem.eql(u8, state, d.drift.runtime_state)) {
        drifted = true;
        try reasons.append(a, try std.fmt.allocPrint(a, "runtime-state-changed:{s}->{s}", .{ d.drift.runtime_state, state }));
    }

    for (d.blockers) |b| try reasons.append(a, try std.fmt.allocPrint(a, "blocked:{s}:{s}", .{ b.group, b.reason }));
    if (p.compatibility_blocker) |reason| try reasons.append(a, reason);

    const outcome: Outcome = if (stale) .stale else if (drifted) .drifted else if (reasons.items.len > 0) .blocked else .valid;
    return .{ .outcome = outcome, .reasons = try reasons.toOwnedSlice(a), .arena = arena_state };
}
