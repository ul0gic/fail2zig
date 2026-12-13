// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Opens the SQLite state file in existing, runtime, read-only or preflight mode and reads a preflight installation snapshot.
// Holds: A refused open fills the OpenDiagnostic with its stage and error, and a successful open leaves the diagnostic cleared.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const effects = @import("../effect/effect.zig");
const Error = @import("store.zig").Error;
const OpenStage = @import("store.zig").OpenStage;
const OpenPosixCause = @import("store.zig").OpenPosixCause;
const OpenDiagnostic = @import("store.zig").OpenDiagnostic;
const Limits = @import("store.zig").Limits;
const Db = @import("store.zig").Db;
const embedded_api = @import("store.zig").embedded_api;
const sqliteError = @import("store.zig").sqliteError;
const latest_schema = @import("store.zig").latest_schema;
const load_repair_schema = @import("store.zig").load_repair_schema;
const upgrade = @import("upgrade30_count.zig");
const budget = @import("budget.zig");

extern fn sqlite3_file_control(db: *Db, name: ?[*:0]const u8, op: c_int, arg: ?*anyopaque) c_int;

fn openPosixCause(failure: anyerror) OpenPosixCause {
    if (failure == error.AccessDenied) return .access_denied;
    if (failure == error.FileNotFound) return .file_not_found;
    if (failure == error.NotDir) return .not_directory;
    if (failure == error.SymLinkLoop) return .symbolic_link_loop;
    if (failure == error.NameTooLong) return .name_too_long;
    if (failure == error.PathAlreadyExists) return .path_already_exists;
    if (failure == error.NoSpaceLeft) return .no_space_left;
    if (failure == error.ProcessFdQuotaExceeded) return .process_file_descriptor_limit;
    if (failure == error.SystemFdQuotaExceeded) return .system_file_descriptor_limit;
    if (failure == error.NoDevice) return .no_device;
    if (failure == error.SystemResources) return .system_resources;
    if (failure == error.FileTooBig) return .file_too_big;
    if (failure == error.IsDir) return .is_directory;
    if (failure == error.DeviceBusy or failure == error.FileBusy) return .device_busy;
    if (failure == error.BadPathName) return .invalid_path;
    return .unexpected;
}

fn openFailure(diagnostic: *OpenDiagnostic, stage: OpenStage, failure: Error, posix_cause: ?OpenPosixCause, sqlite_code: ?c_int) Error {
    diagnostic.* = .{
        .stage = stage,
        .public_error = failure,
        .posix_cause = posix_cause,
        .sqlite_code = sqlite_code,
    };
    return failure;
}

pub fn Methods(comptime Store: type) type {
    return struct {
        const attribution_ring = Store.attribution_ring;
        const AttributedChange = Store.AttributedChange;
        const configureHeapLimit = Store.configureHeapLimit;
        const workProgress = Store.workProgress;
        pub fn openExisting(allocator: std.mem.Allocator, path: []const u8) Error!Store {
            var ignored = OpenDiagnostic{};
            return openExistingDetailed(allocator, path, &ignored);
        }
        pub fn openExistingDetailed(allocator: std.mem.Allocator, path: []const u8, diagnostic: *OpenDiagnostic) Error!Store {
            return openImpl(allocator, path, .existing, null, diagnostic);
        }

        pub fn openRuntime(allocator: std.mem.Allocator, path: []const u8) Error!Store {
            var ignored = OpenDiagnostic{};
            return openImpl(allocator, path, .runtime, null, &ignored);
        }
        pub fn openRuntimeDetailed(allocator: std.mem.Allocator, path: []const u8, diagnostic: *OpenDiagnostic) Error!Store {
            return openImpl(allocator, path, .runtime, null, diagnostic);
        }
        pub fn openReadOnly(allocator: std.mem.Allocator, path: []const u8) Error!Store {
            var ignored = OpenDiagnostic{};
            return openImpl(allocator, path, .readonly, null, &ignored);
        }
        pub fn openReadOnlyDetailed(allocator: std.mem.Allocator, path: []const u8, diagnostic: *OpenDiagnostic) Error!Store {
            return openImpl(allocator, path, .readonly, null, diagnostic);
        }

        // Holds: After the read closes, releaseBeforeStart or closing authority lets SQLite writers in. Live journals use normal reads.
        pub fn openBeforeStart(allocator: std.mem.Allocator, path: []const u8, authority: ?std.Io.File, mode: enum { preflight, readonly }, diagnostic: *OpenDiagnostic) Error!Store {
            const open_mode: OpenMode = if (mode == .preflight) .preflight else .readonly;
            if (authority) |file| {
                var lock = std.mem.zeroes(std.os.linux.Flock);
                lock.type = std.os.linux.F.WRLCK;
                // Why: An OFD write lock over the whole file conflicts with SQLite's POSIX locks, including an offline cutover's.
                if (sys.fcntl(file.handle, std.os.linux.F.OFD_SETLK, @intFromPtr(&lock))) |_| {
                    // Why: An isolated -shm is a transient index, whose committed pages live only in the WAL (sqlite3.c, wal-index).
                    const clean = for ([_][]const u8{ "-wal", "-journal" }) |suffix| {
                        var buf: [std.fs.max_path_bytes]u8 = undefined;
                        const side = std.fmt.bufPrint(&buf, "{s}{s}", .{ path, suffix }) catch break false;
                        _ = sys.fstatat(std.posix.AT.FDCWD, side, std.posix.AT.SYMLINK_NOFOLLOW) catch |failure| {
                            if (failure == error.FileNotFound) continue;
                            break false;
                        };
                        break false;
                    } else true;
                    if (clean) return openImpl(allocator, path, open_mode, file, diagnostic);
                    try releaseBeforeStart(file);
                } else |_| {}
            }
            return openImpl(allocator, path, open_mode, null, diagnostic);
        }

        pub fn releaseBeforeStart(file: std.Io.File) Error!void {
            var lock = std.mem.zeroes(std.os.linux.Flock);
            lock.type = std.os.linux.F.UNLCK;
            _ = sys.fcntl(file.handle, std.os.linux.F.OFD_SETLK, @intFromPtr(&lock)) catch return error.OpenFailed;
        }

        pub const InstallationSnapshot = struct {
            schema_version: i64,
            installation: ?effects.Installation,
            upgrade_pending: bool = false,
            counts: upgrade.Counts = .{},
        };

        pub fn installationSnapshotDetailed(store: *Store, diagnostic: *OpenDiagnostic) Error!InstallationSnapshot {
            store.last_error_code = null;
            const installation = if (store.schema_version >= upgrade.source_schema)
                store.readInstallation() catch |failure| return openFailure(diagnostic, .installation_read, failure, null, store.last_error_code)
            else
                null;
            const upgrade_pending = store.schema_version == latest_schema and
                (store.integer("SELECT EXISTS(SELECT 1 FROM upgrade_state WHERE phase<>0);") catch |failure|
                    return openFailure(diagnostic, .schema_inspection, failure, null, store.last_error_code)) != 0;
            return .{
                .schema_version = store.schema_version,
                .installation = installation,
                .upgrade_pending = upgrade_pending,
                .counts = if (store.schema_version == upgrade.source_schema)
                    store.countUpgradeClasses(shared.clock.microTimestamp()) catch |failure|
                        return openFailure(diagnostic, .schema_inspection, failure, null, store.last_error_code)
                else
                    .{},
            };
        }

        // Holds: The connection uses the budget's full page size and cannot grow the main database past its allocation limit.
        pub fn configurePageLimit(self: *Store) Error!void {
            if (try self.integer("PRAGMA page_size;") != budget.page_bytes) return error.UnsupportedPageLayout;
            // Why: With a negative input SQLITE_FCNTL_RESERVE_BYTES reads the page trailer without changing it (sqlite3.c:192604).
            var reserved: c_int = -1;
            try self.check(sqlite3_file_control(self.db, "main", 38, &reserved));
            if (reserved != 0) return error.UnsupportedPageLayout;
            // Why: OP_MaxPgcnt returns the existing page count if it already exceeds the requested limit (sqlite3.c:105241).
            const limit = std.fmt.comptimePrint("PRAGMA max_page_count={d};", .{budget.limit_pages});
            if (try self.integer(limit) != budget.limit_pages) return error.StorageLimit;
        }

        const OpenMode = enum { runtime, readonly, preflight, existing };
        // Holds: Opens only a regular file owned by the caller's euid, mode 0600 or tighter, in a parent no group or other user can write.
        fn openImpl(allocator: std.mem.Allocator, path: []const u8, open_mode: OpenMode, guard: ?std.Io.File, diagnostic: *OpenDiagnostic) Error!Store {
            diagnostic.* = .{};
            const runtime = open_mode == .runtime;
            if (path.len == 0 or std.mem.indexOfScalar(u8, path, 0) != null)
                return openFailure(diagnostic, .path_validation, error.OpenFailed, null, null);
            var parent = std.Io.Dir.cwd().openDir(shared.runtime.io(), std.fs.path.dirname(path) orelse ".", .{ .follow_symlinks = false }) catch |failure|
                return openFailure(diagnostic, .parent_open, error.OpenFailed, openPosixCause(failure), null);
            defer parent.close(shared.runtime.io());
            const parent_stat = sys.fstat(parent.handle) catch |failure|
                return openFailure(diagnostic, .parent_stat, error.OpenFailed, openPosixCause(failure), null);
            const reader_uid = std.os.linux.geteuid();
            const reading = open_mode == .readonly or open_mode == .preflight;
            const root_reader = open_mode == .readonly and reader_uid == 0;
            if ((parent_stat.uid != reader_uid and !root_reader) or parent_stat.mode & 0o022 != 0)
                return openFailure(diagnostic, .parent_permissions, error.UnsafePermissions, null, null);
            const stat = sys.fstatat(std.posix.AT.FDCWD, path, std.posix.AT.SYMLINK_NOFOLLOW) catch |failure| blk: {
                if (failure != error.FileNotFound or !runtime)
                    return openFailure(diagnostic, .file_stat, error.OpenFailed, openPosixCause(failure), null);
                const created = sys.open(path, .{ .ACCMODE = .RDWR, .CREAT = true, .EXCL = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600) catch |create_failure|
                    return openFailure(diagnostic, .file_create, error.OpenFailed, openPosixCause(create_failure), null);
                defer sys.close(created);
                break :blk sys.fstat(created) catch |stat_failure|
                    return openFailure(diagnostic, .created_file_stat, error.OpenFailed, openPosixCause(stat_failure), null);
            };
            if (!std.posix.S.ISREG(stat.mode))
                return openFailure(diagnostic, .file_type, error.UnsafePermissions, null, null);
            if (guard) |file| {
                const held = sys.fstat(file.handle) catch |failure|
                    return openFailure(diagnostic, .file_identity_recheck, error.OpenFailed, openPosixCause(failure), null);
                if (held.dev != stat.dev or held.ino != stat.ino)
                    return openFailure(diagnostic, .file_identity_changed, error.OpenFailed, null, null);
            }
            if (stat.mode & 0o077 != 0 or (stat.uid != reader_uid and !root_reader))
                return openFailure(diagnostic, .file_permissions, error.UnsafePermissions, null, null);
            const api = embedded_api;
            const immutable = guard != null;
            // Why: An empty URI authority keeps a Linux path starting with // in the path component.
            const uri = std.Uri{ .scheme = "file", .host = if (path[0] == '/') .empty else null, .path = .{ .raw = path }, .query = .{ .percent_encoded = "immutable=1" } };
            const filename = (if (immutable) allocator.printSentinel("{f}", .{uri}, 0) else allocator.dupeSentinel(u8, path, 0)) catch
                return openFailure(diagnostic, .path_copy, error.OutOfMemory, null, null);
            defer allocator.free(filename);
            var db: ?*Db = null;
            const access_flags: c_int = if (immutable) 0x41 else if (reading) 1 else 2;
            // Why: READONLY 1, READWRITE 2, URI 0x40, FULLMUTEX 0x10000 and NOFOLLOW 0x01000000 are SQLite open flags.
            const opened = api.open(filename, &db, access_flags | 0x10000 | 0x01000000, null);
            if (opened != 0 or db == null) {
                if (db) |handle| _ = api.close(handle);
                const failure = if (opened != 0) sqliteError(opened) else error.OpenFailed;
                return openFailure(diagnostic, .sqlite_open, failure, null, if (opened != 0) opened else null);
            }
            const ring = allocator.create([attribution_ring]AttributedChange) catch {
                _ = api.close(db.?);
                return openFailure(diagnostic, .connection_setup, error.OutOfMemory, null, null);
            };
            @memset(ring, .{});
            var self = Store{ .allocator = allocator, .api = api, .db = db.?, .attributed_changes = ring };
            errdefer {
                self.releaseStatementCache();
                _ = self.api.close(self.db);
                allocator.destroy(ring);
            }
            const db_config = @extern(*const fn (*Db, c_int, ...) callconv(.c) c_int, .{ .name = "sqlite3_db_config" });
            self.last_error_code = null;
            // Why: 1006 is SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE (sqlite3.h); closing a refused handle never checkpoints into the file.
            self.check(db_config(self.db, 1006, @as(c_int, 1), @as(?*c_int, null))) catch |failure|
                return openFailure(diagnostic, .connection_setup, failure, null, self.last_error_code);
            const selected = sys.fstatat(std.posix.AT.FDCWD, path, std.posix.AT.SYMLINK_NOFOLLOW) catch |failure|
                return openFailure(diagnostic, .file_identity_recheck, error.OpenFailed, openPosixCause(failure), null);
            // Why: The path is stat'd again after sqlite3_open_v2, so a file swapped in after the checks above is refused.
            if (selected.dev != stat.dev or selected.ino != stat.ino or selected.uid != stat.uid or selected.mode != stat.mode)
                return openFailure(diagnostic, .file_identity_changed, error.OpenFailed, null, null);
            var moved: c_int = 1;
            // Why: 20 is SQLITE_FCNTL_HAS_MOVED (sqlite3.h); a file renamed, moved or deleted since SQLite opened it is refused.
            self.last_error_code = null;
            self.check(sqlite3_file_control(self.db, "main", 20, &moved)) catch |failure|
                return openFailure(diagnostic, .sqlite_file_identity, failure, null, self.last_error_code);
            if (moved != 0) return openFailure(diagnostic, .sqlite_file_identity, error.OpenFailed, null, null);
            // Why: Limit 0 is SQLITE_LIMIT_LENGTH (sqlite3.h), the largest string, blob or row; this caps it at a checkpoint plus 128 KiB.
            _ = api.limit(self.db, 0, Limits.sqlite_row_bytes);
            if (api.limit(self.db, 0, -1) != Limits.sqlite_row_bytes)
                return openFailure(diagnostic, .sqlite_limits, error.StorageLimit, null, null);
            self.last_error_code = null;
            self.check(api.busy_timeout(self.db, 1000)) catch |failure|
                return openFailure(diagnostic, .sqlite_limits, failure, null, self.last_error_code);
            const progress = @extern(*const fn (*Db, c_int, ?*const fn (?*anyopaque) callconv(.c) c_int, ?*anyopaque) callconv(.c) void, .{ .name = "sqlite3_progress_handler" });
            defer if (runtime) progress(self.db, 0, null, null);
            if (runtime) {
                self.runtime_path = path;
                configureHeapLimit();
                self.runtime_limits = true;
                progress(self.db, 1000, workProgress, &self);
            }
            self.last_error_code = null;
            self.exec("PRAGMA trusted_schema=OFF;") catch |failure|
                return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
            const application = self.integer("PRAGMA application_id;") catch |failure|
                return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
            const schema = self.integer("PRAGMA user_version;") catch |failure|
                return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
            // Why: 0x46325a31 is ASCII "F2Z1", the application_id this program writes (1177705009 in decimal).
            if (application == 0) {
                if (schema != 0)
                    return openFailure(diagnostic, .schema_validation, error.ForeignDatabase, null, null);
                const objects = self.integer("SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%';") catch |failure|
                    return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
                if (objects != 0) return openFailure(diagnostic, .schema_validation, error.ForeignDatabase, null, null);
            } else if (application != 0x46325a31) return openFailure(diagnostic, .schema_validation, error.ForeignDatabase, null, null);
            if (schema < 0 or schema > latest_schema)
                return openFailure(diagnostic, .schema_validation, error.UnsupportedSchema, null, null);
            if (schema == load_repair_schema) {
                const migration_rows = self.integer("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='load_repair_migration';") catch |failure|
                    return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
                if (migration_rows != 1) return openFailure(diagnostic, .schema_validation, error.UnsupportedSchema, null, null);
            }
            self.schema_version = schema;
            if (schema == latest_schema) {
                // Why: Earlier development layouts used the same user_version and count a ban's hour without its placer.
                const current_layout = self.integer("SELECT EXISTS(SELECT 1 FROM pragma_table_info('ban_hours') WHERE name='placer');") catch |failure|
                    return openFailure(diagnostic, .schema_inspection, failure, null, self.last_error_code);
                if (current_layout == 0) return openFailure(diagnostic, .schema_validation, error.IncompatibleDevelopmentSchema, null, null);
            }
            if (reading) {
                if (application == 0 and open_mode == .readonly)
                    return openFailure(diagnostic, .schema_validation, error.ForeignDatabase, null, null);
                self.last_error_code = null;
                self.exec("PRAGMA foreign_keys=ON;") catch |failure|
                    return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
                diagnostic.* = .{};
                return self;
            }
            self.configurePageLimit() catch |failure|
                return openFailure(diagnostic, .sqlite_limits, failure, null, self.last_error_code);
            if (runtime) {
                self.last_error_code = null;
                self.configureRuntimeLimits() catch |failure|
                    return openFailure(diagnostic, .runtime_setup, failure, null, self.last_error_code);
                self.last_error_code = null;
                self.maintainWal(path) catch |failure|
                    return openFailure(diagnostic, .runtime_setup, failure, null, self.last_error_code);
            }
            self.last_error_code = null;
            self.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;") catch |failure|
                return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
            {
                var mode = self.statement("PRAGMA journal_mode;") catch |failure|
                    return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
                defer mode.deinit();
                const has_mode = mode.row() catch |failure|
                    return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
                if (!has_mode) return openFailure(diagnostic, .schema_setup, error.DatabaseFailure, null, null);
                const mode_name = mode.bytes(0) catch |failure|
                    return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
                if (!std.mem.eql(u8, mode_name, "wal"))
                    return openFailure(diagnostic, .schema_setup, error.DatabaseFailure, null, null);
                // Why: PRAGMA synchronous reads back 2 for FULL; the open fails unless both WAL and FULL took effect.
                const synchronous = self.integer("PRAGMA synchronous;") catch |failure|
                    return openFailure(diagnostic, .schema_setup, failure, null, self.last_error_code);
                if (synchronous != 2) return openFailure(diagnostic, .schema_setup, error.DatabaseFailure, null, null);
            }
            self.last_error_code = null;
            self.check(db_config(self.db, 1006, @as(c_int, 0), @as(?*c_int, null))) catch |failure|
                return openFailure(diagnostic, .connection_setup, failure, null, self.last_error_code);
            if (runtime) self.runtime_limits = false;
            diagnostic.* = .{};
            return self;
        }
    };
}
