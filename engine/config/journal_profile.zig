// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Finds and qualifies the SSH daemon executables a journal origin profile trusts.
// Holds: A path qualifies only if every directory and the file are owned by the expected uid and not group or world writable.

const std = @import("std");
const sys = @import("shared").sys;
const posix = std.posix;

pub const max_executables = 8;
// Why: The origin profile generation hashes executables in this order, so reordering it changes an existing profile's generation.
pub const catalog = [_][]const u8{
    "/usr/sbin/sshd",
    "/usr/bin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/lib/ssh/sshd-session",
    "/usr/lib/ssh/sshd-auth",
    "/usr/libexec/openssh/sshd-session",
    "/usr/libexec/openssh/sshd-auth",
};

pub const Resolved = struct {
    allocator: std.mem.Allocator,
    paths: [max_executables][]const u8 = undefined,
    len: usize = 0,
    has_auth_helper: bool = false,

    pub fn executables(self: *const Resolved) []const []const u8 {
        return self.paths[0..self.len];
    }

    pub fn deinit(self: *Resolved) void {
        for (self.executables()) |path| self.allocator.free(path);
        self.len = 0;
    }

    fn append(self: *Resolved, path: []const u8) !void {
        for (self.executables()) |present| if (std.mem.eql(u8, present, path)) return;
        if (self.len == max_executables) return error.InvalidJournalExecutables;
        self.paths[self.len] = try self.allocator.dupe(u8, path);
        self.len += 1;
    }
};

pub fn discover(allocator: std.mem.Allocator) !Resolved {
    const root = try sys.open("/", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
    defer sys.close(root);
    return discoverAt(allocator, root, 0, &catalog);
}

fn discoverAt(allocator: std.mem.Allocator, root: posix.fd_t, uid: posix.uid_t, entries: []const []const u8) !Resolved {
    if (entries.len > catalog.len) return error.InvalidJournalExecutables;
    var result = Resolved{ .allocator = allocator };
    errdefer result.deinit();
    var output: [std.fs.max_path_bytes]u8 = undefined;
    for (entries) |path| {
        const canonical = walk(root, path, &output, uid) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => {
                std.log.err("cannot qualify default SSH journal executable {s}: {s}", .{ path, @errorName(err) });
                return err;
            },
        };
        try result.append(canonical);
        if (std.mem.endsWith(u8, path, "/sshd-auth")) result.has_auth_helper = true;
    }
    if (result.len == 0) return error.InvalidJournalExecutables;
    return result;
}

// Why: With O_PATH the file itself is not opened (open(2)), so a device or FIFO is inspected by fstat without blocking.
pub fn qualifyExplicit(path: []const u8) !void {
    try validatePath(path);
    const fd = try sys.open(path, .{ .PATH = true, .CLOEXEC = true }, 0);
    defer sys.close(fd);
    try qualifyLeaf(try sys.fstat(fd), 0);
}

fn validatePath(path: []const u8) !void {
    if (path.len == 0 or path[0] != '/' or path.len >= std.fs.max_path_bytes or std.mem.indexOfScalar(u8, path, 0) != null) return error.InvalidJournalExecutables;
}

fn qualifyDirectory(stat: sys.Stat, uid: posix.uid_t) !void {
    if (!posix.S.ISDIR(stat.mode) or stat.uid != uid or stat.mode & 0o022 != 0) return error.UnqualifiedJournalExecutable;
}

fn qualifyLeaf(stat: sys.Stat, uid: posix.uid_t) !void {
    if (!posix.S.ISREG(stat.mode) or stat.uid != uid or stat.mode & 0o022 != 0 or stat.mode & 0o111 == 0) return error.UnqualifiedJournalExecutable;
}

// Holds: Each component is opened NOFOLLOW under a verified directory fd, and a link is read from its own fd, never by path.
fn walk(root: posix.fd_t, path: []const u8, output: []u8, uid: posix.uid_t) ![]const u8 {
    try validatePath(path);
    try qualifyDirectory(try sys.fstat(root), uid);
    var pending: [std.fs.max_path_bytes]u8 = undefined;
    @memcpy(pending[0..path.len], path);
    var pending_len = path.len;
    var links: usize = 0;
    var steps: usize = 0;
    var required_end: usize = 0;
    restart: while (true) {
        var current = try posix.openat(root, ".", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
        defer sys.close(current);
        var canonical_len: usize = 0;
        var iterator = std.mem.tokenizeScalar(u8, pending[0..pending_len], '/');
        while (iterator.next()) |component| {
            const component_start = @intFromPtr(component.ptr) - @intFromPtr(&pending);
            const rest_start = @intFromPtr(iterator.rest().ptr) - @intFromPtr(&pending);
            steps += 1;
            if (steps > 1024) return error.UnqualifiedJournalExecutable;
            if (std.mem.eql(u8, component, ".")) continue;
            if (std.mem.eql(u8, component, "..")) {
                // Why: '..' restarts the walk from root on the canonical parent, so it cannot climb above root or skip a check.
                canonical_len = if (std.mem.lastIndexOfScalar(u8, output[0..canonical_len], '/')) |index| index else 0;
                var next: [std.fs.max_path_bytes]u8 = undefined;
                const expanded = try std.fmt.bufPrint(&next, "{s}/{s}", .{ output[0..canonical_len], iterator.rest() });
                required_end = if (required_end > rest_start) canonical_len + 1 + required_end - rest_start else 0;
                @memcpy(pending[0..expanded.len], expanded);
                pending_len = expanded.len;
                continue :restart;
            }
            const fd = posix.openat(current, component, .{ .PATH = true, .NOFOLLOW = true, .CLOEXEC = true }, 0) catch |err| {
                if (err == error.FileNotFound and component_start < required_end) return error.UnqualifiedJournalExecutable;
                return err;
            };
            defer sys.close(fd);
            const stat = try sys.fstat(fd);
            if (posix.S.ISLNK(stat.mode)) {
                if (stat.uid != uid or links == 40) return error.UnqualifiedJournalExecutable;
                // Why: Linux never uses a symlink's permissions (symlink(7)), so its owner and verified parent are the whole check.
                links += 1;
                var target: [std.fs.max_path_bytes]u8 = undefined;
                // Why: An empty path makes readlinkat read the link dirfd itself refers to (readlinkat(2)), not a name looked up again.
                const value = try sys.readlinkat(fd, "", &target);
                if (value.len == 0 or value.len == target.len) return error.UnqualifiedJournalExecutable;
                var next: [std.fs.max_path_bytes]u8 = undefined;
                const prefix = if (value[0] == '/') "" else output[0..canonical_len];
                const expanded = try std.fmt.bufPrint(&next, "{s}/{s}/{s}", .{ prefix, value, iterator.rest() });
                const target_end = prefix.len + 1 + value.len;
                required_end = if (required_end > rest_start) target_end + 1 + required_end - rest_start else target_end;
                @memcpy(pending[0..expanded.len], expanded);
                pending_len = expanded.len;
                continue :restart;
            }
            const is_last = iterator.peek() == null;
            if (is_last) {
                try qualifyLeaf(stat, uid);
            } else {
                try qualifyDirectory(stat, uid);
            }
            if (canonical_len + 1 + component.len >= output.len) return error.NameTooLong;
            output[canonical_len] = '/';
            canonical_len += 1;
            @memcpy(output[canonical_len..][0..component.len], component);
            canonical_len += component.len;
            if (is_last) return output[0..canonical_len];
            const next = try posix.openat(fd, ".", .{ .PATH = true, .DIRECTORY = true, .CLOEXEC = true }, 0);
            sys.close(current);
            current = next;
        }
        return error.UnqualifiedJournalExecutable;
    }
}
