// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Copies and verifies a schema-29 state under its temporary backup name and publishes the checked copy.
// Holds: The published backup contains the full SQLite snapshot, including committed WAL state, and is synced before the schema commit.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const store = @import("store.zig");
const Error = store.Error;
const source_schema = @import("upgrade30_count.zig").source_schema;

const suffix = ".pre30-backup";
const disk_reserve_bytes = 32 * 1024 * 1024;
const backup_step_pages = 1024;

extern fn sqlite3_backup_init(dest: *store.Db, dest_name: [*:0]const u8, source: *store.Db, source_name: [*:0]const u8) ?*anyopaque;
extern fn sqlite3_backup_step(backup: *anyopaque, pages: c_int) c_int;
extern fn sqlite3_backup_finish(backup: *anyopaque) c_int;
extern fn sqlite3_open_v2(path: [*:0]const u8, db: *?*store.Db, flags: c_int, vfs: ?[*:0]const u8) c_int;
extern fn sqlite3_close_v2(db: *store.Db) c_int;
extern fn sqlite3_exec(db: *store.Db, sql: [*:0]const u8, callback: ?*anyopaque, context: ?*anyopaque, message: ?*?[*:0]u8) c_int;
extern fn sqlite3_errcode(db: *store.Db) c_int;

const Statvfs = extern struct {
    bsize: c_ulong,
    frsize: c_ulong,
    blocks: u64,
    bfree: u64,
    bavail: u64,
    reserved: [128]u8,
};
extern fn fstatvfs(fd: c_int, buffer: *Statvfs) c_int;

pub const Prepared = struct {
    path: [:0]const u8,
    partial: [:0]const u8,
    sha256: [32]u8,

    pub fn publish(self: Prepared) Error!void {
        sys.renameZ(self.partial, self.path) catch return error.StorageIo;
        try syncPath(std.fs.path.dirname(self.path) orelse ".", true);
    }

    pub fn discardPartial(self: Prepared) void {
        discard(self.partial);
    }
};

pub fn prepare(self: *store.Store, state_path: []const u8, path_buffer: []u8, partial_buffer: []u8) Error!Prepared {
    const path = std.fmt.bufPrintSentinel(path_buffer, "{s}" ++ suffix, .{state_path}, 0) catch return error.StorageLimit;
    const partial = std.fmt.bufPrintSentinel(partial_buffer, "{s}" ++ suffix ++ ".partial", .{state_path}, 0) catch return error.StorageLimit;
    if (sys.fstatat(std.posix.AT.FDCWD, path, std.posix.AT.SYMLINK_NOFOLLOW)) |_| {
        std.log.warn("native storage: schema 30 migration refused: backup {s} already exists; keep it if it is the only copy of earlier state, otherwise move it aside and restart", .{path});
        return error.SchemaBackupExists;
    } else |failure| if (failure != error.FileNotFound) return error.StorageIo;
    try prepareFile(self, state_path, partial);
    errdefer discard(partial);
    return .{ .path = path, .partial = partial, .sha256 = try hashFile(partial) };
}

fn prepareFile(self: *store.Store, state_path: []const u8, partial: [:0]const u8) Error!void {
    const page_size = try self.integer("PRAGMA page_size;");
    const pages = try self.integer("PRAGMA page_count;");
    if (page_size <= 0 or pages <= 0) return error.DatabaseFailure;
    const bytes = std.math.mul(u64, @intCast(page_size), @intCast(pages)) catch return error.StorageLimit;
    std.Io.Dir.cwd().deleteFile(shared.runtime.io(), partial) catch |failure| if (failure != error.FileNotFound) return error.StorageIo;
    try requireFreeSpace(state_path, bytes *| 2 +| disk_reserve_bytes);
    const fd = sys.openZ(partial, .{ .ACCMODE = .WRONLY, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600) catch return error.StorageIo;
    sys.close(fd);
    errdefer discard(partial);
    try copy(self, partial);
    try syncPath(partial, false);
    var snapshot = try store.Store.openReadOnly(self.allocator, partial);
    defer snapshot.close();
    if (snapshot.schema_version != source_schema or try snapshot.integer("PRAGMA page_count;") != pages) return error.LoadRepairBackupInvalid;
    var checked = try snapshot.statement("PRAGMA quick_check;");
    defer checked.deinit();
    if (!try checked.row() or !std.mem.eql(u8, try checked.bytes(0), "ok") or try checked.row()) return error.LoadRepairBackupInvalid;
}

fn copy(self: *store.Store, partial: [:0]const u8) Error!void {
    var handle: ?*store.Db = null;
    // Why: The empty file exists, so SQLite needs READWRITE, FULLMUTEX and NOFOLLOW without CREATE (sqlite3.h).
    const opened = sqlite3_open_v2(partial, &handle, 0x02 | 0x10000 | 0x01000000, null);
    const destination = handle orelse return error.OpenFailed;
    defer if (sqlite3_close_v2(destination) != 0) std.log.err("native storage: could not close the schema backup", .{});
    if (opened != 0) return store.sqliteError(opened);
    const backup = sqlite3_backup_init(destination, "main", self.db, "main") orelse return store.sqliteError(sqlite3_errcode(destination));
    var rc = sqlite3_backup_step(backup, backup_step_pages);
    while (rc == 0) rc = sqlite3_backup_step(backup, backup_step_pages);
    const finished = sqlite3_backup_finish(backup);
    // Why: SQLITE_DONE (101) is the successful final backup step; finish returns SQLITE_OK (0) (sqlite3.h).
    if (rc != 101) return store.sqliteError(rc);
    if (finished != 0) return store.sqliteError(finished);
    // Why: The snapshot inherits WAL mode; DELETE leaves one file for verification and publication (sqlite3_backup_init).
    const journal = sqlite3_exec(destination, "PRAGMA journal_mode=DELETE;", null, null, null);
    if (journal != 0) return store.sqliteError(journal);
}

fn requireFreeSpace(path: []const u8, required: u64) Error!void {
    var directory = std.Io.Dir.cwd().openDir(shared.runtime.io(), std.fs.path.dirname(path) orelse ".", .{}) catch return error.StorageIo;
    defer directory.close(shared.runtime.io());
    var info: Statvfs = undefined;
    if (fstatvfs(directory.handle, &info) != 0) return error.StorageIo;
    const available = std.math.mul(u64, info.bavail, info.frsize) catch std.math.maxInt(u64);
    if (available < required) return error.LoadRepairDiskSpace;
}

fn syncPath(path: []const u8, directory: bool) Error!void {
    const fd = sys.open(path, .{ .ACCMODE = .RDONLY, .DIRECTORY = directory, .CLOEXEC = true, .NOFOLLOW = !directory }, 0) catch return error.StorageIo;
    defer sys.close(fd);
    sys.fsync(fd) catch return error.StorageIo;
}

fn hashFile(path: []const u8) Error![32]u8 {
    var file = std.Io.Dir.cwd().openFile(shared.runtime.io(), path, .{}) catch return error.StorageIo;
    defer file.close(shared.runtime.io());
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    while (true) {
        const n = file.readStreaming(shared.runtime.io(), &.{&buffer}) catch |failure| switch (failure) {
            error.EndOfStream => break,
            else => return error.StorageIo,
        };
        hash.update(buffer[0..n]);
    }
    return hash.finalResult();
}

fn discard(path: []const u8) void {
    std.Io.Dir.cwd().deleteFile(shared.runtime.io(), path) catch |failure| switch (failure) {
        error.FileNotFound => {},
        else => std.log.err("native storage: cannot remove the incomplete schema backup: {s}", .{@errorName(failure)}),
    };
}
