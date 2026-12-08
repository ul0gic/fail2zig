// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Bounds the state-file pages each kind of write can add and admits or refuses intake against the capacity line.
// Holds: Intake that would take used plus owed pages past 262,144 is refused, and after a refusal reopens only 1,024 pages lower.

const shared = @import("shared");
const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const limits = @import("../ban/limits.zig");
const consumer = @import("../detect/consumer.zig");
const retry = @import("../detect/retry.zig");
const ignore = @import("../detect/ignore.zig");
const Error = store.Error;

pub const Class = enum { intake, obligation, reclamation };

pub const capacity_pages: u64 = 262_144;
pub const limit_pages: u64 = capacity_pages + 16_384;
pub const reclamation_pages: u64 = 2_048;
pub const hysteresis_pages: u64 = 1_024;
pub const owed_work_schema: i64 = 29;

// Why: SQLITE_DEFAULT_PAGE_SIZE is 4096 (vendor/sqlite/sqlite3.c:14904) and the store never sets page_size.
pub const page_bytes: u64 = 4096;
pub const cache_kib = 32 * 1024;
// Why: A table leaf keeps at most the usable size less 35 bytes of payload before spilling to overflow pages (sqlite3.c:76668).
const max_local_bytes: u64 = page_bytes - 35;
// Why: Each overflow page carries the usable size less its 4-byte next-page pointer (sqlite3.c:74664).
const overflow_bytes: u64 = page_bytes - 4;
// Why: balance() leaves a page alone while at least a third of it is in use (sqlite3.c:82368).
const fill_divisor: u64 = 3;
// Why: SQLite limits cell size so at least four cells fit on a page (sqlite3.c:72278).
const min_fanout: u64 = 4;
// Why: balance_nonroot turns at most three siblings into five (sqlite3.c:81492); balance_deeper adds the root's page.
const pages_per_level: u64 = 2;
// Why: Schema version 30 creates 77 b-trees, the sqlite_schema rows with a root page: 50 tables with sqlite_sequence and 27 indexes.
const schema_trees: u64 = 77;
// Why: Covers the payload-size, rowid and header-size varints and the 2-byte cell pointer.
const cell_overhead: u64 = 20;
// Why: Serial types up to 2 x 16 MiB + 13 fit a 4-byte varint.
const column_header: u64 = 4;

const max_depth: u64 = blk: {
    var depth: u64 = 1;
    var reach: u64 = min_fanout;
    while (reach < limit_pages) : (depth += 1) reach *= min_fanout;
    break :blk depth;
};
const split_pages: u64 = pages_per_level * max_depth + 1;
const transaction_pages: u64 = schema_trees * split_pages;

pub const Cost = struct {
    cell_bytes: u64 = 0,
    overflow_pages: u64 = 0,

    fn plus(self: Cost, other: Cost) Cost {
        return .{ .cell_bytes = self.cell_bytes +| other.cell_bytes, .overflow_pages = self.overflow_pages +| other.overflow_pages };
    }
    fn times(self: Cost, count: u64) Cost {
        return .{ .cell_bytes = self.cell_bytes *| count, .overflow_pages = self.overflow_pages *| count };
    }
    fn pages(self: Cost) u64 {
        return ((self.cell_bytes *| fill_divisor) +| (page_bytes - 1)) / page_bytes +| self.overflow_pages;
    }
};

fn entry(columns: u64, value_bytes: u64) Cost {
    const payload = cell_overhead + columns * column_header + value_bytes;
    if (payload <= max_local_bytes) return .{ .cell_bytes = payload };
    return .{ .cell_bytes = max_local_bytes, .overflow_pages = (payload + overflow_bytes - 1) / overflow_bytes };
}
fn index(columns: u64, key_bytes: u64) Cost {
    return entry(columns + 1, key_bytes + int);
}

const hash: u64 = 32;
const int: u64 = 8;
const owner_jail: u64 = 64;
const subject: u64 = 16;
const attempts: u64 = retry.max_attempts * retry.attempt_bytes;
const record_jail: u64 = 4096;
const source: u64 = store.Limits.source_bytes;
const occurrence: u64 = 16384;
const cursor: u64 = store.Limits.cursor_bytes;
const timestamp_text: u64 = 20;
const disposition: u64 = 64;
const shared_name: u64 = 4096;
const action_intent: u64 = 1024 * 1024;
const config_path: u64 = 4096;
const allowlist_snapshot: u64 = 65536;
const config_jails: u64 = 64;
const ignore_address: u64 = shared.types.IgnoreEntry.max_text_bytes;
// Why: The widest encoded scope is an IPv6 range: the set byte, 16 address bytes and the prefix byte.
const scope_key: u64 = 18;

// Why: The rows below are the ban record tables as the schema-30 DDL declares them, one entry per row and per index entry.
const placer = entry(4, 3 * int + owner_jail).plus(index(2, int + owner_jail));
const placement_row = entry(17, scope_key + hash + 15 * int).plus(index(1, int));
const membership = entry(2, scope_key + int);
const active_evidence = entry(6, scope_key + 5 * int);
const ban_hour = entry(3, 3 * int);
const cause = entry(2, int + ban_records.max_match_bytes);
const record_row = entry(18, scope_key + hash + 16 * int);
const detection_evidence = entry(5, record_jail + subject + 3 * int + attempts).plus(index(3, record_jail + int + subject));

// Does:  Placing one active ban, an intake write: its placer, placement, membership, evidence claim, hour count and matched text.
const active_ban = placer.plus(placement_row).plus(membership).plus(active_evidence).plus(ban_hour).plus(cause);
// Does:  A log-only decision's record, which neither record index takes, with its hour row and matched text.
const log_only = placer.plus(record_row).plus(ban_hour).plus(cause);
// Why: A detection either tracks the address, places a ban or appends a log-only record; the bound covers all three.
const detection = detection_evidence.plus(active_ban).plus(log_only);
// Why: Confirming fills confirmed_us on the placement and two confirmed columns on the evidence row, each a null growing to an integer.
const confirm = Cost{ .cell_bytes = 3 * int };
// Why: Retiring fills ended_us and end_reason on the placement.
const retire = Cost{ .cell_bytes = 2 * int };
// Does:  Closing one placement: the record with its two index entries and its hour row; the open rows it deletes free space.
const close = record_row.plus(index(1, scope_key)).plus(index(1, int)).plus(ban_hour);
// Does:  The obligations one held active ban carries until it is a record: its confirmation, its retirement and its close.
const held_ban = confirm.plus(retire).plus(close);
const record = entry(20, record_jail + source + occurrence + 4 * hash + cursor + 10 * int + timestamp_text + disposition)
    .plus(index(3, record_jail + source + occurrence)).plus(index(4, record_jail + source + hash + int))
    .plus(entry(5, record_jail + source + cursor + occurrence + source)).plus(index(2, record_jail + source))
    .plus(entry(7, record_jail + source + 2 * hash + occurrence + cursor + int)).plus(index(2, record_jail + source))
    .plus(entry(3, record_jail + store.Limits.checkpoint_bytes + int)).plus(index(1, record_jail))
    .plus(entry(3, shared_name + store.Limits.shared_bytes + int)).plus(index(1, shared_name))
    .plus(entry(5, record_jail + source + occurrence + action_intent + disposition)).plus(index(3, record_jail + source + occurrence))
    .plus(entry(9, 4 * int + record_jail + 2 * source + hash + consumer.max_payload).plus(index(5, int + record_jail + 2 * source + hash)).times(consumer.max_deltas))
    .plus(detection.times(store.max_native_detections));
const ignore_entry = entry(6, owner_jail + 4 * int + subject);
const reload = entry(6, 2 * hash + config_path + 3 * int)
    .plus(entry(4, hash + owner_jail + hash + allowlist_snapshot).times(config_jails))
    .plus(entry(6, int + owner_jail + ignore_address + 3 * int).times(config_jails * ignore.max_entries));

pub const record_pages: u64 = transaction_pages + record.pages();
pub const ban_pages: u64 = transaction_pages + active_ban.pages();
pub const ignore_pages: u64 = transaction_pages + ignore_entry.pages();
pub const reload_pages: u64 = transaction_pages + reload.pages();
// Does:  A list load's intake write: its placer and edition at the begin, or a chunk's rows, rows membership rows in all.
pub fn listPages(rows: u64) u64 {
    return transaction_pages +| placer.plus(placement_row).plus(membership.times(rows)).pages();
}
pub fn activationPages(owners: u64) u64 {
    return transaction_pages +| active_ban.times(owners).pages();
}

comptime {
    if (capacity_pages + record_pages > limit_pages - reclamation_pages) @compileError("a record staged above the capacity line must fit below the reclamation reserve");
    // Why: A retiring placement has left the held count owed work multiplies, so a whole cap retired at once closes within the margin.
    if (capacity_pages + close.times(limits.active_cap).pages() > limit_pages - reclamation_pages) @compileError("closing every active ban must fit below the reclamation reserve");
}

pub fn Methods(comptime Store: type) type {
    return struct {
        // Does:  The pages the held active bans still owe until each is a record, from the count the one writer keeps.
        pub fn owedPages(self: *Store) Error!u64 {
            const held = self.currentBanCounts().active;
            if (held < 0) return error.InvalidEffect;
            return held_ban.times(@intCast(held)).pages();
        }

        // Does:  Tells whether intake of this many pages is refused now, against the line the last refusal left in force.
        pub fn intakeHeld(self: *Store, pages: u64) Error!bool {
            const line = if (self.intake_closed) capacity_pages - hysteresis_pages else capacity_pages;
            return (try self.usedPages()) +| (try self.owedPages()) +| pages > line;
        }

        pub fn admitIntake(self: *Store, pages: u64) Error!void {
            if (!self.runtime_limits) return;
            if (try intakeHeld(self, pages)) {
                self.intake_closed = true;
                return error.StorageCapacity;
            }
            self.intake_closed = false;
        }

        pub fn assertIntake(self: *Store) Error!void {
            if (!self.runtime_limits or self.admission != .intake) return;
            if ((try self.usedPages()) +| (try self.owedPages()) > capacity_pages) {
                self.intake_closed = true;
                return error.StorageCapacity;
            }
        }
    };
}
