// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Holds a jail's configured log patterns and the file sources discovered from them, admitting each file once and polling all.
// Holds: A held or released-and-unchanged file is not readmitted; free slots go to other matches in path order, the rest counted.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const records = @import("source_record.zig");
const config = @import("../config/config.zig");
const durable = @import("durable_file_source.zig");
const Discovery = @import("file_discovery.zig").Discovery;
const Allocator = std.mem.Allocator;
const FileSource = durable.FileSource;
const Start = durable.Start;
const Presence = durable.Presence;
const Framing = durable.Framing;
const WallClock = durable.WallClock;
const Resume = durable.Resume;
const RemovedVerdict = durable.RemovedVerdict;
const DiscoveryStatus = durable.DiscoveryStatus;
const discovery_entries_per_turn = durable.discovery_entries_per_turn;
const discovery_entries_per_episode = durable.discovery_entries_per_episode;
const openRegularAt = durable.openRegularAt;

pub const RestoreCallback = *const fn (source_id: []const u8, userdata: ?*anyopaque) anyerror!?Resume;

pub const FileSet = struct {
    const Spec = struct { pattern: []u8, start: Start, presence: Presence = .unknown, discovered: bool = false, unread: usize = 0 };
    // Does:  Remembers a file without a slot by its stored position, so it resumes from there under the same source id if it grows.
    pub const Released = struct { source_id: []u8, path: []u8, device: u64, inode: u64, checkpoint: Resume, last_size: ?u64 = null, seen: bool = false };
    allocator: Allocator,
    jail: []u8,
    specs: std.array_list.Managed(Spec),
    sources: std.array_list.Managed(FileSource),
    released: std.array_list.Managed(Released),
    retired: std.array_list.Managed(Released),
    max_sources: usize = 4096,
    framing: Framing = .bytes,
    policy: config.TruncationPolicy = .refuse,
    health: records.Health = .waiting,
    wall_clock: WallClock = .{},
    restore: ?RestoreCallback = null,
    restore_userdata: ?*anyopaque = null,
    initialize_source: ?*const fn (*FileSource, ?*anyopaque) anyerror!void = null,
    initialize_userdata: ?*anyopaque = null,
    discovery: ?Discovery = null,
    discovery_spec: usize = 0,
    discovery_path: usize = 0,
    discovery_visited: usize = 0,
    discovery_matched: bool = false,
    discovery_settled: usize = 0,
    presence_revision: u64 = 0,

    pub fn init(allocator: Allocator, jail: []const u8) !FileSet {
        return .{
            .allocator = allocator,
            .jail = try allocator.dupe(u8, jail),
            .specs = std.array_list.Managed(Spec).init(allocator),
            .sources = std.array_list.Managed(FileSource).init(allocator),
            .released = std.array_list.Managed(Released).init(allocator),
            .retired = std.array_list.Managed(Released).init(allocator),
        };
    }
    pub fn deinit(self: *FileSet) void {
        self.cancelDiscovery();
        for (self.sources.items) |*source| source.deinit();
        self.sources.deinit();
        for (self.released.items) |entry| self.freeReleased(entry);
        self.released.deinit();
        for (self.retired.items) |entry| self.freeReleased(entry);
        self.retired.deinit();
        for (self.specs.items) |spec| self.allocator.free(spec.pattern);
        self.specs.deinit();
        self.allocator.free(self.jail);
    }
    pub fn add(self: *FileSet, pattern: []const u8, start: Start) !void {
        if (self.discovery != null or self.discovery_spec != 0) return error.DiscoveryInProgress;
        if (pattern.len == 0 or pattern.len > 16 * 1024) return error.InvalidSource;
        if (self.specs.items.len >= self.max_sources) return error.SourceLimit;
        const owned = try self.allocator.dupe(u8, pattern);
        errdefer self.allocator.free(owned);
        try self.specs.append(.{ .pattern = owned, .start = start });
    }
    pub fn configuredCount(self: *const FileSet) usize {
        return self.specs.items.len;
    }
    // Holds: The returned pattern is owned by this FileSet and stays valid until its deinit.
    pub fn configuredStatus(self: *const FileSet, index: usize) ?struct { pattern: []const u8, presence: Presence, unread: usize } {
        if (index >= self.specs.items.len) return null;
        const spec = self.specs.items[index];
        return .{ .pattern = spec.pattern, .presence = spec.presence, .unread = spec.unread };
    }
    fn setPresence(self: *FileSet, index: usize, presence: Presence) void {
        const spec = &self.specs.items[index];
        if (spec.presence == presence) return;
        spec.presence = presence;
        self.presence_revision +%= 1;
    }
    fn setUnread(self: *FileSet, index: usize, unread: usize) void {
        const spec = &self.specs.items[index];
        if (spec.unread == unread) return;
        spec.unread = unread;
        self.presence_revision +%= 1;
    }
    pub fn waiting(self: *const FileSet) bool {
        for (self.specs.items) |spec| if (spec.unread != 0) return true;
        return false;
    }
    // Does:  Tells discovery whether a source reads the file or waits for its path, or the file was released and has not changed size.
    fn holds(context: *anyopaque, path: []const u8, device: u64, inode: u64, size: u64) bool {
        const self: *FileSet = @ptrCast(@alignCast(context));
        for (self.sources.items) |source| {
            if (source.awaiting_path and std.mem.eql(u8, source.path, path)) return true;
            const known = source.committed orelse continue;
            if (known.device == device and known.inode == inode) return true;
        }
        for (self.released.items) |*entry| if (entry.device == device and entry.inode == inode) {
            entry.seen = true;
            entry.last_size = size;
            return entry.checkpoint.offset == size;
        };
        return false;
    }
    pub fn addReleased(self: *FileSet, source_id: []const u8, path: []const u8, checkpoint: Resume) !void {
        try self.released.ensureUnusedCapacity(1);
        const owned_id = try self.allocator.dupe(u8, source_id);
        errdefer self.allocator.free(owned_id);
        const owned_path = try self.allocator.dupe(u8, path);
        self.released.appendAssumeCapacity(.{ .source_id = owned_id, .path = owned_path, .device = checkpoint.device, .inode = checkpoint.inode, .checkpoint = checkpoint });
    }
    pub fn freeReleased(self: *FileSet, entry: Released) void {
        self.allocator.free(entry.source_id);
        self.allocator.free(entry.path);
    }
    // Holds: The returned id is owned by an attached or released source and outlives the next admission step.
    pub fn knownId(self: *const FileSet, source_id: []const u8) ?[]const u8 {
        for (self.sources.items) |source| if (std.mem.eql(u8, source.source_id, source_id)) return source.source_id;
        for (self.released.items) |entry| if (std.mem.eql(u8, entry.source_id, source_id)) return entry.source_id;
        return null;
    }
    fn findReleased(self: *const FileSet, device: u64, inode: u64) ?usize {
        for (self.released.items, 0..) |entry, index| if (entry.device == device and entry.inode == inode) return index;
        return null;
    }
    // Does:  Queues the stored positions of released files a whole discovery pass did not see, for the session to delete.
    fn pruneReleased(self: *FileSet) !void {
        try self.retired.ensureUnusedCapacity(self.released.items.len);
        var index: usize = 0;
        while (index < self.released.items.len) {
            if (self.released.items[index].seen) {
                self.released.items[index].seen = false;
                index += 1;
            } else self.retired.appendAssumeCapacity(self.released.swapRemove(index));
        }
    }
    pub fn addResume(self: *FileSet, path: []const u8, source_id: []const u8, checkpoint: Resume) !void {
        for (self.sources.items) |source| if (std.mem.eql(u8, source.source_id, source_id)) return error.DuplicateSource;
        if (self.sources.items.len >= self.max_sources) return error.SourceLimit;
        var source = try FileSource.init(self.allocator, path, source_id, .head, checkpoint);
        errdefer source.deinit();
        source.policy = self.policy;
        source.jail = self.jail;
        source.siblings = &self.sources;
        source.wall_clock = self.wall_clock;
        if (self.initialize_source) |initialize| try initialize(&source, self.initialize_userdata);
        try self.sources.append(source);
    }

    pub fn addProposal(self: *FileSet, path: []const u8, source_id: []const u8, proposal: Resume) !void {
        try self.addResume(path, source_id, proposal);
        self.sources.items[self.sources.items.len - 1].baseline_committed = false;
    }

    pub fn removedSuccessor(self: *const FileSet, index: usize) ?usize {
        const failure = self.sources.items[index].continuity_failure orelse return null;
        if (failure.kind != .replaced) return null;
        const inode = failure.observed_inode orelse return null;
        const device = failure.observed_device orelse return null;
        for (self.sources.items, 0..) |other, position| {
            if (position == index) continue;
            const saved = other.committed orelse continue;
            if (saved.device == device and saved.inode == inode) return position;
        }
        return null;
    }

    // Does:  Tells whether the file now at a replaced source's path is released, so the old incarnation can resolve without it attached.
    fn releasedSuccessor(self: *const FileSet, index: usize) bool {
        const failure = self.sources.items[index].continuity_failure orelse return false;
        if (failure.kind != .replaced) return false;
        return self.findReleased(failure.observed_device orelse return false, failure.observed_inode orelse return false) != null;
    }

    pub fn removedVerdict(self: *const FileSet, index: usize) ?RemovedVerdict {
        if (self.removedSuccessor(index) == null and !self.releasedSuccessor(index)) return null;
        const saved = self.sources.items[index].committed orelse return null;
        const size = saved.observed_size orelse return .unknown;
        if (saved.offset == size) return .drained;
        return if (saved.offset < size) .unread else .unknown;
    }

    pub fn discover(self: *FileSet) !void {
        while (try self.discoverTurn() != .complete) {}
    }

    pub fn cancelDiscovery(self: *FileSet) void {
        if (self.discovery) |*discovery| discovery.deinit();
        self.discovery = null;
        self.discovery_spec = 0;
        self.discovery_path = 0;
        self.discovery_visited = 0;
        self.discovery_matched = false;
        self.discovery_settled = 0;
    }

    pub fn discoverTurn(self: *FileSet) !DiscoveryStatus {
        return discoverTurnUnguarded(self) catch |err| {
            self.setPresence(self.discovery_spec, .failed);
            self.health = if (err == error.AccessDenied) .permission_denied else .read_failed;
            self.cancelDiscovery();
            return err;
        };
    }

    fn discoverTurnUnguarded(self: *FileSet) !DiscoveryStatus {
        if (self.discovery_spec == self.specs.items.len) {
            try self.pruneReleased();
            self.cancelDiscovery();
            self.health = if (self.sources.items.len == 0) .missing else .healthy;
            return .complete;
        }
        const spec = self.specs.items[self.discovery_spec];
        if (self.discovery == null) {
            self.discovery_matched = false;
            self.discovery_settled = 0;
            self.discovery = try Discovery.init(self.allocator, spec.pattern, self.max_sources);
            self.discovery.?.max_entries = discovery_entries_per_episode - self.discovery_visited;
            self.discovery.?.held = .{ .context = self, .check = holds };
            self.discovery_path = 0;
        }
        const discovery = &self.discovery.?;
        if (!discovery.complete) {
            _ = try discovery.pollTurn(discovery_entries_per_turn);
            return .pending;
        }
        if (self.discovery_path < discovery.paths.items.len) {
            const path = discovery.paths.items[self.discovery_path];
            self.discovery_path += 1;
            if (self.sources.items.len >= self.max_sources) {
                self.discovery_matched = true;
                return .pending;
            }
            const matched = try self.admitDiscovered(path, if (spec.discovered) .head else spec.start);
            self.discovery_matched = self.discovery_matched or matched;
            self.discovery_settled += 1;
            return .pending;
        }
        self.setUnread(self.discovery_spec, discovery.unheld_matches -| self.discovery_settled);
        self.setPresence(self.discovery_spec, if (self.discovery_matched or discovery.held_matches != 0) .present else .missing);
        self.specs.items[self.discovery_spec].discovered = true;
        self.discovery_visited += discovery.visited;
        discovery.deinit();
        self.discovery = null;
        self.discovery_spec += 1;
        return .pending;
    }

    fn admitDiscovered(self: *FileSet, path: []const u8, start: Start) !bool {
        const f = openRegularAt(std.Io.Dir.cwd(), path) catch |err| {
            if (err == error.FileNotFound or err == error.NotDir) return false;
            self.health = if (err == error.AccessDenied) .permission_denied else .read_failed;
            return err;
        };
        var owns_descriptor = true;
        defer if (owns_descriptor) f.close(shared.runtime.io());
        const stat = try sys.fstat(f.handle);
        const id = try std.fmt.allocPrint(self.allocator, "{s}:{s}:{d}:{d}", .{ self.jail, path, stat.dev, stat.ino });
        defer self.allocator.free(id);
        var found = false;
        for (self.sources.items) |*source| {
            if (std.mem.eql(u8, source.source_id, id) or (source.awaiting_path and std.mem.eql(u8, source.path, path))) {
                found = true;
                break;
            }
            if (source.committed) |known| {
                if (known.device == stat.dev and known.inode == stat.ino) {
                    if (std.mem.eql(u8, source.path, path)) {
                        found = true;
                        break;
                    }
                    const current = sys.fstatat(std.Io.Dir.cwd().handle, source.path, 0) catch |err| {
                        if (err == error.FileNotFound or err == error.NotDir) {
                            found = true;
                            break;
                        }
                        self.health = if (err == error.AccessDenied) .permission_denied else .read_failed;
                        return err;
                    };
                    if (current.dev != known.device or current.ino != known.inode) {
                        found = true;
                        break;
                    }
                }
            }
        }
        if (found) return true;
        try self.sources.ensureUnusedCapacity(1);
        const released = self.findReleased(stat.dev, stat.ino);
        const checkpoint = if (released) |index| self.released.items[index].checkpoint else if (self.restore) |restore| try restore(id, self.restore_userdata) else null;
        // Why: A released file keeps its stored row, so it resumes under that row's id and the row takes its current path.
        var source = try FileSource.init(self.allocator, path, if (released) |index| self.released.items[index].source_id else id, start, checkpoint);
        errdefer source.deinit();
        source.policy = self.policy;
        source.jail = self.jail;
        source.siblings = &self.sources;
        source.wall_clock = self.wall_clock;
        if (checkpoint == null) source.framing = self.framing;
        for (self.sources.items) |previous| {
            if (std.mem.eql(u8, previous.path, path) and previous.in_operation) source.in_operation = true;
        }
        if (self.initialize_source) |initialize| try initialize(&source, self.initialize_userdata);
        owns_descriptor = false;
        try source.acceptDescriptor(f);
        const observed = source.committed.?;
        if (observed.device != stat.dev or observed.inode != stat.ino) return error.SourceChanged;
        self.sources.appendAssumeCapacity(source);
        if (released) |index| self.freeReleased(self.released.swapRemove(index));
        return true;
    }
    pub fn poll(self: *FileSet, callback: records.AckCallback, userdata: ?*anyopaque) !usize {
        try self.discover();
        var delivered: usize = 0;
        for (self.sources.items) |*source| {
            if (source.poll(callback, userdata) catch |err| {
                self.health = source.health;
                return err;
            }) delivered += 1;
        }
        return delivered;
    }
};
