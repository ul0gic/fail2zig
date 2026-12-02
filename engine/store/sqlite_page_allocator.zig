// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Packs the daemon's SQLite page-buffer size class into lazily populated Linux memory pages.
// Holds: SQLite accounts for every live slot and delegates all other allocations to its original allocator.

const std = @import("std");
const linux = std.os.linux;
const budget = @import("budget.zig");

const Methods = extern struct {
    malloc: *const fn (c_int) callconv(.c) ?*anyopaque,
    free: *const fn (*anyopaque) callconv(.c) void,
    realloc: *const fn (*anyopaque, c_int) callconv(.c) ?*anyopaque,
    size: *const fn (*anyopaque) callconv(.c) c_int,
    roundup: *const fn (c_int) callconv(.c) c_int,
    init: *const fn (?*anyopaque) callconv(.c) c_int,
    shutdown: *const fn (?*anyopaque) callconv(.c) void,
    context: ?*anyopaque,
};

const Config = enum(c_int) { malloc = 4, getmalloc = 5, memstatus = 9, pcache_hdrsz = 24 };
extern fn sqlite3_config(Config, ...) c_int;
extern fn sqlite3_threadsafe() c_int;

const page_bytes = 4096;
const slots_per_group = 15;
const group_bytes = (slots_per_group + 1) * page_bytes;
const slot_bytes = (group_bytes / slots_per_group) & ~@as(usize, 7);
const arena_bytes = budget.cache_kib * 1024;
const group_count = arena_bytes / group_bytes;
const Slots = std.bit_set.Static(slots_per_group);

var original: Methods = undefined;
var base: ?[*]u8 = null;
var enabled = false;
var free_slots: [group_count]Slots = @splat(.full);
var available: std.bit_set.Static(group_count) = .full;

// Holds: The daemon configures the process-wide methods before the first SQLite connection or worker starts.
pub fn install() error{SqliteMemoryConfiguration}!void {
    if (std.heap.pageSize() != page_bytes or sqlite3_threadsafe() == 0) return;
    var header: c_int = 0;
    var current: Methods = undefined;
    if (sqlite3_config(.pcache_hdrsz, &header) != 0 or sqlite3_config(.getmalloc, &current) != 0) return error.SqliteMemoryConfiguration;
    if (current.malloc == allocate) return;
    if (header < 0 or header > slot_bytes - budget.page_bytes) return;
    if (current.roundup(@as(c_int, budget.page_bytes) + header) != slot_bytes) return;

    // Why: SQLite's memory status setting serializes allocating and freeing callbacks with SQLITE_MUTEX_STATIC_MEM.
    if (sqlite3_config(.memstatus, @as(c_int, 1)) != 0) return error.SqliteMemoryConfiguration;
    original = current;
    current.malloc = allocate;
    current.free = release;
    current.realloc = resize;
    current.size = size;
    current.init = init;
    current.shutdown = shutdown;
    if (sqlite3_config(.malloc, &current) != 0) return error.SqliteMemoryConfiguration;
}

fn init(context: ?*anyopaque) callconv(.c) c_int {
    const result = original.init(context);
    if (result != 0) return result;
    if (base == null) {
        const address = linux.mmap(null, arena_bytes, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
        if (linux.errno(address) != .SUCCESS) return 0;
        base = @ptrFromInt(address);
    }
    const memory = base orelse return 0;
    // Why: Linux transparent huge pages could otherwise charge a sparse group for much more than its live slots.
    enabled = linux.errno(linux.madvise(memory, arena_bytes, linux.MADV.NOHUGEPAGE)) == .SUCCESS;
    if (!enabled and linux.errno(linux.munmap(memory, arena_bytes)) == .SUCCESS) base = null;
    return 0;
}

fn shutdown(context: ?*anyopaque) callconv(.c) void {
    enabled = false;
    if (base) |memory| {
        if (linux.errno(linux.munmap(memory, arena_bytes)) == .SUCCESS) base = null;
    }
    free_slots = @splat(.full);
    available = .full;
    original.shutdown(context);
}

// Why: SQLite can call xSize before taking its memory mutex, so ownership depends only on the arena's fixed address range.
fn offset(pointer: *anyopaque) ?usize {
    const start = @intFromPtr(base orelse return null);
    const address = @intFromPtr(pointer);
    if (address < start or address - start >= arena_bytes) return null;
    return address - start;
}

fn takeSlot(bytes: c_int) ?*anyopaque {
    if (!enabled or bytes != slot_bytes) return null;
    const group = available.findFirstSet() orelse return null;
    const slots = &free_slots[group];
    const index = slots.findFirstSet().?;
    slots.unset(index);
    if (slots.mask == 0) available.unset(group);
    return @ptrCast(base.? + group * group_bytes + index * slot_bytes);
}

fn allocate(bytes: c_int) callconv(.c) ?*anyopaque {
    return takeSlot(bytes) orelse original.malloc(bytes);
}

fn size(pointer: *anyopaque) callconv(.c) c_int {
    return if (offset(pointer) != null) slot_bytes else original.size(pointer);
}

fn release(pointer: *anyopaque) callconv(.c) void {
    const position = offset(pointer) orelse return original.free(pointer);
    const group = position / group_bytes;
    const index = position % group_bytes / slot_bytes;
    const slots = &free_slots[group];
    slots.set(index);
    available.set(group);

    // Why: Slot i covers pages i and i+1, each shared only with its immediate neighbor in the same group.
    const first = if (index == 0 or slots.isSet(index - 1)) index else index + 1;
    const end = if (index + 1 == slots_per_group or slots.isSet(index + 1)) index + 2 else index + 1;
    if (first < end) {
        const pages = base.? + group * group_bytes + first * page_bytes;
        if (linux.errno(linux.madvise(pages, (end - first) * page_bytes, linux.MADV.DONTNEED)) != .SUCCESS) enabled = false;
    }
}

fn resize(pointer: *anyopaque, bytes: c_int) callconv(.c) ?*anyopaque {
    const replacement = if (offset(pointer) == null)
        takeSlot(bytes) orelse return original.realloc(pointer, bytes)
    else if (bytes == slot_bytes)
        return pointer
    else
        original.malloc(bytes) orelse return null;
    const copy: usize = @intCast(@min(bytes, size(pointer)));
    @memcpy(@as([*]u8, @ptrCast(replacement))[0..copy], @as([*]const u8, @ptrCast(pointer))[0..copy]);
    release(pointer);
    return replacement;
}
