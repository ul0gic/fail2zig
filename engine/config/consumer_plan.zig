// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Prepares one jail's native consumer: loads its rule programs and ignore entries and derives the plan generation from them.
// Holds: A rule or ignore file is read only if regular, root- or euid-owned, not group or world writable, and unchanged across the read.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const native = @import("config.zig");
const rules = @import("../detect/rules.zig");
const ignore = @import("../detect/ignore.zig");
const bridge = @import("../detect/consumer_coordinator.zig");
const detection = @import("../detect/detection_record.zig");
const consumer = @import("../detect/consumer.zig");

pub const version: u16 = 3;
pub const max_rule_bytes = 4096;
pub const Prepared = struct {
    allocator: std.mem.Allocator,
    owned_programs: [bridge.max_rules]*rules.Program = undefined,
    program_views: [bridge.max_rules]*const rules.Program = undefined,
    count: usize = 0,
    programs: []const *const rules.Program = &.{},
    jail_name: []u8,
    logical_source: []const u8 = "",
    parent_generation: [32]u8 = undefined,
    // Does:  Holds the host addresses the daemon publishes for this jail's ignoreself; every ignore snapshot of the jail points here.
    host_addresses: []const shared.IpAddress = &.{},
    ignore_options: ignore.Options = undefined,
    initial_ignore: *ignore.Snapshot = undefined,
    settings: bridge.Settings = undefined,
    reserved_bytes: usize = 0,
    preparation_bytes: usize = 0,

    pub fn create(a: std.mem.Allocator, cfg: *const native.Config, jail_index: usize, resolver_generation: [32]u8) !*Prepared {
        if (jail_index >= cfg.jails.len) return error.UnknownJail;
        const jail = &cfg.jails[jail_index];
        if (!cfg.global.native_ingestion) return error.NativeIngestionRequired;
        if (!jail.enabled) return error.DisabledJail;
        if (cfg.global.compatibility_pending or jail.compatibility_pending) return error.CompatibilityNotAdmitted;
        if (jail.rule_files.len == 0 or jail.rule_files.len > bridge.max_rules) return error.InvalidNativeRules;
        if (jail.name.len == 0 or jail.name.len > 64 or std.mem.indexOfScalar(u8, jail.name, 0) != null) return error.InvalidJail;
        const filter = try detection.Name.init(jail.filter);
        if (filter.len == 0) return error.InvalidNativeRules;
        const source = if (jail.source == .auto) cfg.defaults.source else jail.source;
        if (source != .file and source != .journald) return error.SourceSelectionRequired;
        const literals = jail.ignoreip orelse cfg.defaults.ignoreip;
        if (literals.len > ignore.max_entries) return error.IgnoreLimit;
        for (literals) |value| if (value.len == 0 or value.len > 254 or std.mem.indexOfAny(u8, value, " \t\r\n\x00") != null) return error.InvalidIgnoreEntry;
        for (jail.rule_files, 0..) |path, index| {
            try validatePath(path);
            for (jail.rule_files[0..index]) |prior| if (std.mem.eql(u8, path, prior)) return error.DuplicateRuleFile;
        }
        if (jail.ignore_file) |path| try validatePath(path);
        const self = try a.create(Prepared);
        errdefer a.destroy(self);
        self.* = .{ .allocator = a, .jail_name = try a.dupe(u8, jail.name) };
        errdefer a.free(self.jail_name);
        errdefer for (self.owned_programs[0..self.count]) |program| program.destroy();
        var hash = Hash.init();
        try hash.part("fail2zig-native-consumer-plan-v3");
        try hash.part(&resolver_generation);
        var hash_writer = hash.writer();
        std.json.Stringify.value(.{
            .jail_name = jail.name,
            .filter = jail.filter,
            .resolved_source = source,
        }, .{}, &hash_writer.interface) catch |err| switch (err) {
            error.WriteFailed => return error.ConsumerConfigLimit,
        };
        var hostname_rules: usize = 0;
        for (jail.rule_files) |path| {
            const bytes = try readProtected(a, path, max_rule_bytes, null);
            defer a.free(bytes);
            const program = try rules.Program.create(a, bytes, .{});
            errdefer program.destroy();
            const spec = program.metadata();
            if (self.count != 0 and !std.mem.eql(u8, spec.source, self.logical_source)) return error.ConsumerSourceMismatch;
            for (self.owned_programs[0..self.count]) |prior| if (std.mem.eql(u8, prior.metadata().id, spec.id)) return error.DuplicateRuleId;
            try hash.part(&program.generation);
            if (spec.subject_kind == .hostname) hostname_rules += 1;
            self.logical_source = if (self.count == 0) spec.source else self.logical_source;
            self.owned_programs[self.count] = program;
            self.program_views[self.count] = program;
            self.count += 1;
        }
        self.programs = self.program_views[0..self.count];
        self.parent_generation = hash.state.finalResult();
        self.ignore_options = .{ .parent_generation = self.parent_generation, .resolver_generation = resolver_generation, .family = .both, .host = &self.host_addresses };
        const snapshot = try buildIgnore(a, self.ignore_options, literals, jail.ignore_file);
        errdefer snapshot.destroy();
        var hostname_count = hostname_rules;
        for (snapshot.entries) |entry| if (entry == .hostname) {
            hostname_count += 1;
        };
        if (hostname_count != 0 and std.mem.allEqual(u8, &resolver_generation, 0)) return error.HostnameResolutionRequired;
        if (hostname_count > consumer.max_dependencies - 2) return error.ConsumerCapacity;
        self.initial_ignore = snapshot;
        self.settings = .{
            .jail = self.jail_name,
            .logical_source = self.logical_source,
            .filter = filter,
            .parent_generation = self.parent_generation,
            .ignore_generation = snapshot.generation,
            .family = .both,
            .journal = source == .journald,
        };
        self.reserved_bytes = @sizeOf(Prepared) + self.jail_name.len + self.count * @sizeOf(rules.Program) + @sizeOf(ignore.Snapshot) + snapshot.entries.len * @sizeOf(ignore.Entry) + snapshot.payload.len;
        self.preparation_bytes = try reservationBytes(self.count);
        return self;
    }

    pub fn legacySemanticGeneration(self: *const Prepared, old_parent: [32]u8, initial: *const ignore.Snapshot, settings: bridge.Settings, resolver: ?[32]u8) ![32]u8 {
        var prior = settings;
        prior.parent_generation = old_parent;
        prior.ignore_generation = initial.generation;
        if (!std.mem.eql(u8, &old_parent, &initial.options.parent_generation)) return error.IgnoreGenerationMismatch;
        return bridge.legacyGenerationFromPolicy(prior, self.programs, initial, resolver);
    }

    pub fn buildIgnore(a: std.mem.Allocator, options: ignore.Options, literals: []const []const u8, path: ?[]const u8) !*ignore.Snapshot {
        if (literals.len > ignore.max_entries) return error.IgnoreLimit;
        const file_text = if (path) |value| try readProtected(a, value, ignore.max_file_bytes, null) else null;
        defer if (file_text) |bytes| a.free(bytes);
        var values: [ignore.max_entries][]const u8 = undefined;
        @memcpy(values[0..literals.len], literals);
        var value_count = literals.len;
        if (file_text) |bytes| {
            if (std.mem.indexOfScalar(u8, bytes, 0) != null) return error.IgnoreLimit;
            var lines = std.mem.splitScalar(u8, bytes, '\n');
            while (lines.next()) |line| {
                if (line.len > 1024) return error.IgnoreLimit;
                const uncommented = line[0 .. std.mem.indexOfScalar(u8, line, '#') orelse line.len];
                const value = std.mem.trim(u8, uncommented, " \r\t");
                if (value.len == 0) continue;
                if (value_count == values.len) return error.IgnoreLimit;
                values[value_count] = value;
                value_count += 1;
            }
        }
        return ignore.Snapshot.create(a, options, values[0..value_count]);
    }

    pub fn destroy(self: *Prepared) void {
        const a = self.allocator;
        self.initial_ignore.destroy();
        for (self.owned_programs[0..self.count]) |program| program.destroy();
        a.free(self.jail_name);
        a.destroy(self);
    }
};

pub fn reservationBytes(rule_count: usize) !usize {
    if (rule_count == 0 or rule_count > bridge.max_rules) return error.InvalidNativeRules;
    return @sizeOf(Prepared) + 64 + rule_count * @sizeOf(rules.Program) + @sizeOf(ignore.Snapshot) + ignore.max_entries * @sizeOf(ignore.Entry) + 4 * ignore.max_checkpoint_bytes + ignore.max_file_bytes;
}

fn validatePath(path: []const u8) !void {
    if (path.len == 0 or path.len >= std.fs.max_path_bytes or !std.fs.path.isAbsolute(path) or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidConsumerPath;
}
const ReadHook = struct { context: ?*anyopaque, call: *const fn (?*anyopaque) anyerror!void };
fn readProtected(a: std.mem.Allocator, path: []const u8, cap: usize, hook: ?ReadHook) ![]u8 {
    try validatePath(path);
    // Why: A read-only nonblocking open of a FIFO returns at once (fifo(7)), so the fstat below can refuse it instead of hanging.
    const fd = try sys.open(path, .{ .ACCMODE = .RDONLY, .NONBLOCK = true, .CLOEXEC = true, .NOFOLLOW = true }, 0);
    const io = shared.runtime.io();
    const file = std.Io.File{ .handle = fd, .flags = .{ .nonblocking = true } };
    defer file.close(io);
    const before = try sys.fstat(fd);
    if (!std.posix.S.ISREG(before.mode) or before.mode & 0o022 != 0 or (before.uid != 0 and before.uid != std.os.linux.geteuid())) return error.UntrustedConsumerFile;
    if (before.size < 0 or before.size > cap) return error.ConsumerFileLimit;
    const bytes = try a.alloc(u8, @intCast(before.size));
    errdefer a.free(bytes);
    if (try file.readPositionalAll(io, bytes, 0) != bytes.len) return error.ConsumerFileChanged;
    // Why: One more byte past the fstat size means the file grew during the read.
    var extra: [1]u8 = undefined;
    if (try file.readPositional(io, &.{&extra}, bytes.len) != 0) return error.ConsumerFileChanged;
    if (hook) |observer| try observer.call(observer.context);
    const after = try sys.fstat(fd);
    if (before.dev != after.dev or before.ino != after.ino or before.mode != after.mode or before.uid != after.uid or before.gid != after.gid or before.size != after.size or !std.meta.eql(
        before.mtim,
        after.mtim,
    ) or !std.meta.eql(before.ctim, after.ctim)) return error.ConsumerFileChanged;
    return bytes;
}
const Hash = struct {
    state: std.crypto.hash.sha2.Sha256,
    remaining: usize = native.max_config_bytes + 8 * max_rule_bytes + ignore.max_file_bytes + 64 * 1024,
    fn init() Hash {
        return .{ .state = std.crypto.hash.sha2.Sha256.init(.{}) };
    }
    fn write(self: *Hash, bytes: []const u8) error{ConsumerConfigLimit}!usize {
        if (bytes.len > self.remaining) return error.ConsumerConfigLimit;
        self.remaining -= bytes.len;
        self.state.update(bytes);
        return bytes.len;
    }
    const Writer = struct {
        hash: *Hash,
        interface: std.Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
        // Why: The only failure of Hash.write is the byte limit, which the caller restores as ConsumerConfigLimit.
        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const self: *Writer = @fieldParentPtr("interface", w);
            var consumed: usize = 0;
            for (data[0 .. data.len - 1]) |bytes| consumed += self.hash.write(bytes) catch return error.WriteFailed;
            for (0..splat) |_| consumed += self.hash.write(data[data.len - 1]) catch return error.WriteFailed;
            return consumed;
        }
    };
    fn writer(self: *Hash) Writer {
        return .{ .hash = self };
    }
    // Why: Each part is prefixed with its 64-bit length, so splitting the same bytes differently yields a different generation.
    fn part(self: *Hash, bytes: []const u8) !void {
        var size: [8]u8 = undefined;
        std.mem.writeInt(u64, &size, bytes.len, .little);
        _ = try self.write(&size);
        _ = try self.write(bytes);
    }
};
