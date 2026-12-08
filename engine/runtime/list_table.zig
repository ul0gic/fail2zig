// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the writer's block-list table, each list's last load or removal as blocklists shows it, and the open load's session.
// Holds: A list has at most one row, and a table full of rows drops an ended row before any running one.

const std = @import("std");
const limits = @import("../ban/limits.zig");

// Does:  A list name: 1 to list_name_bytes bytes of a-z, 0-9, '.', '_' and '-', starting with a letter or digit.
pub const Name = struct {
    bytes: [limits.list_name_bytes]u8 = undefined,
    len: u8 = 0,

    pub fn init(text: []const u8) error{InvalidName}!Name {
        if (text.len == 0 or text.len > limits.list_name_bytes) return error.InvalidName;
        if (!std.ascii.isLower(text[0]) and !std.ascii.isDigit(text[0])) return error.InvalidName;
        for (text) |c| if (!std.ascii.isLower(c) and !std.ascii.isDigit(c) and c != '.' and c != '_' and c != '-') return error.InvalidName;
        var name = Name{ .len = @intCast(text.len) };
        @memcpy(name.bytes[0..text.len], text);
        return name;
    }

    pub fn slice(self: *const Name) []const u8 {
        return self.bytes[0..self.len];
    }

    pub fn eql(self: *const Name, text: []const u8) bool {
        return std.mem.eql(u8, self.slice(), text);
    }
};

pub const State = enum { loading, removing, failed, interrupted };

// Does:  Which half of a load runs: store until the commit, kernel while its edition is published or a removed one retired.
pub const Phase = enum { store, kernel };

// Does:  A list's last load or removal: running, or ended without completing until its next load, its removal or a restart.
pub const Load = struct {
    // Does:  The begin's or the removal's request id; null for a load a restart interrupted, whose begin is not stored.
    request_id: ?[32]u8,
    // Does:  The placement id of the edition this load stages or publishes, or of the edition a removal retires.
    load_id: i64,
    state: State,
    phase: Phase,
    // Does:  Entries received in the store phase; rows published or retired in the kernel phase.
    done: u64 = 0,
    // Does:  Entries declared in the store phase; the edition's entries in the kernel phase.
    entries: u64,
    started_us: i64,
    ended_us: ?i64 = null,
    // Does:  The refusal word that ended a failed load, or idle, aborted or restart; null while it runs.
    refusal: ?[]const u8 = null,
    // Does:  The entries of the edition a committed load replaced, which its published line names.
    replaced: u64 = 0,

    pub fn percent(self: Load) u8 {
        if (self.entries == 0) return 0;
        return @intCast(@min(100, self.done *| 100 / self.entries));
    }

    pub fn running(self: Load) bool {
        return self.state == .loading or self.state == .removing;
    }
};

pub const Row = struct { name: Name, load: Load };

// Does:  The open load between its begin and its commit: what the chunks are checked against and what its audit record carries.
pub const Session = struct {
    load_id: i64,
    placer: i64,
    name: Name,
    request_id: [32]u8,
    uid: u32,
    digest: [32]u8,
    allow_wide: bool,
    declared: u64,
    // Does:  Entries of every applied chunk, repeats inside the list included; the commit's entries_sent must equal it.
    received: u64 = 0,
    // Does:  Distinct entries staged as membership rows, the edition's entries at its commit.
    staged: u64 = 0,
    next_chunk: u64 = 0,
    // Does:  Whether a staged entry is an IPv4 range and an IPv6 range, so the commit raises the families the edition touches.
    ranges: [2]bool = .{ false, false },
    // Does:  The monotonic millisecond of the begin or the last chunk naming this load; the idle limit counts from it.
    last_ms: u64,
};

pub const Table = struct {
    // Why: Running rows are at most the lists in force and the one load or removal, list_limit + 1, so a running row is never dropped.
    rows: [limits.list_limit + 1]Row = undefined,
    count: usize = 0,

    pub fn find(self: *Table, name: []const u8) ?*Row {
        for (self.rows[0..self.count]) |*row| if (row.name.eql(name)) return row;
        return null;
    }

    // Does:  The row of the load in its store phase or the removal running now; null when neither runs.
    pub fn runningRow(self: *const Table) ?*const Row {
        for (self.rows[0..self.count]) |*row| {
            if (row.load.state == .removing or (row.load.state == .loading and row.load.phase == .store)) return row;
        }
        return null;
    }

    // Does:  Sets a list's row, replacing its earlier one; a full table first drops the row that ended or started first, ended rows first.
    pub fn put(self: *Table, row: Row) void {
        if (self.find(row.name.slice())) |held| {
            held.* = row;
            return;
        }
        if (self.count == self.rows.len) {
            var oldest: usize = 0;
            for (self.rows[0..self.count], 0..) |held, index| if (before(held.load, self.rows[oldest].load)) {
                oldest = index;
            };
            self.dropAt(oldest);
        }
        self.rows[self.count] = row;
        self.count += 1;
    }

    fn before(a: Load, b: Load) bool {
        if (a.running() != b.running()) return !a.running();
        return (a.ended_us orelse a.started_us) < (b.ended_us orelse b.started_us);
    }

    pub fn drop(self: *Table, name: []const u8) void {
        for (self.rows[0..self.count], 0..) |*row, index| if (row.name.eql(name)) return self.dropAt(index);
    }

    fn dropAt(self: *Table, index: usize) void {
        self.rows[index] = self.rows[self.count - 1];
        self.count -= 1;
    }
};
