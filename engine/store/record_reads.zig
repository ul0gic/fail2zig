// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads ban records for the queries: history and standing pages, lookups, the export, activity windows, offenders and candidates.
// Holds: A page and all shown with it come from one read transaction of at most examine_rows rows, each decoded and validated first.

const std = @import("std");
const store = @import("store.zig");
const ban_records = @import("ban_records.zig");
const placement = @import("../ban/placement.zig");
const limits = @import("../ban/limits.zig");
const detection = @import("../detect/detection_record.zig");
const standing_evidence = @import("standing_evidence.zig");
const Error = store.Error;
pub const Scope = ban_records.Scope;
const decodeEnum = ban_records.decodeEnum;
const decodeFlags = ban_records.decodeFlags;
const decodeStrike = ban_records.decodeStrike;

const us_per_s: i64 = 1_000_000;
const us_per_hour: i64 = 3_600 * us_per_s;

pub const RecordState = enum { active, standing, closed };

// Does:  The set a standing record is in: name null for a list, which spans the content sets, and since when it is confirmed.
pub const SetState = struct { name: ?placement.StandingSet, confirmed: bool, confirmed_us: ?i64 };
const ContentSets = [standing_evidence.families.len]standing_evidence.Evidence;

// Does:  One placement or closed record as the record object shows it, every time absolute in microseconds.
pub const Record = struct {
    id: i64,
    state: RecordState,
    pending: bool,
    origin: placement.Origin,
    placer_kind: ?placement.PlacerKind,
    // Does:  The jail or list that placed it; null for an import run, whose name is not shown, and for no placer.
    placer: ?detection.Name,
    // Does:  The entry it holds; null on a list's own record.
    scope: ?Scope,
    entries: i64,
    digest: ?[32]u8,
    strike: u8,
    flags: placement.Flags,
    uid: ?i64,
    placed_us: i64,
    deadline_us: ?i64,
    cut_from_us: ?i64,
    confirmed_us: ?i64,
    promoted_us: ?i64,
    ended_us: ?i64,
    removed_us: ?i64,
    end: ?placement.EndReason,
    seq: ?i64,
    // Does:  The set of a standing record; null for any other.
    set: ?SetState = null,
    // Does:  A committed list edition's content_sets mask, bit set id less one per set it has entries in; null on any other record.
    content_sets: ?u4,
    // Does:  The matched text, read only for a detailed history page; null when none is kept or the policy hides it.
    match: ?[]const u8 = null,
};

// Does:  A history page: the records read and the seq the next page reads below, null when none is left.
pub const HistoryPage = struct { count: usize, next: ?i64 };

// Does:  Where an export stands: the part, the numbers its first read fixed, seq1 once the open scan ended, and the next row.
// Holds: pos is the next seq to return in parts 1 and 3, a seq that existed when the cursor was made, and the last id read in part 2.
pub const ExportCursor = struct { part: u8, seq0: i64, id0: i64, seq1: i64 = 0, pos: i64 };
pub const ExportPage = struct { count: usize, next: ?ExportCursor, incomplete: bool, records_since_us: ?i64 };

// Does:  The single bans placed in a window and in the span of the same length before it.
pub const Span = struct { placed: i64 = 0, previous: i64 = 0 };
// Does:  One window of the host: its bans, what the hour rows reach over, and how the bans placed in it reached the kernel.
pub const Window = struct { seconds: i64, bans: Span = .{}, covered_s: i64 = 0, previous_covered: bool = false, confirmed: i64 = 0, confirm_ms: i64 = 0, slowest_ms: i64 = 0 };
// Why: The windows ascend, so the hour rows of the last one and of the span before it are every row any window counts.
pub const activity_windows = [_]i64{ 3_600, 86_400, 604_800, 2_592_000 };
// Why: An hour row places a ban only within its hour, which is too coarse to set a span under a day beside the one before it.
const compared_from_s = 86_400;
// Does:  One placer's bans in each window; jail is null on the entry that gathers the bans no named jail placed.
pub const JailActivity = struct { placer: i64, jail: ?detection.Name = null, spans: [activity_windows.len]Span = @splat(.{}) };
// Does:  The activity windows and how many entries of the caller's jails hold a jail, busiest first, the unnamed entry last.
pub const Activity = struct { windows: [activity_windows.len]Window, jails: usize, records_since_us: ?i64 };

pub const UnbanCounts = struct { released: usize = 0, remaining: usize = 0, total: u64 = 0 };

pub const RepeatList = enum { offenders, candidates };
pub const RepeatCause = enum { strike_three, ceiling, unavailable };
// Does:  One address of the offender or candidate list: a live ban when live, else the scope's latest strike-bearing record.
pub const Repeat = struct {
    scope: Scope,
    strike: u8,
    live: bool,
    jail: ?detection.Name,
    deadline_us: ?i64,
    last_ended_us: ?i64,
    cause: RepeatCause,
};
// Does:  Where a repeat list stands: part 1 walks live bans down from id pos, part 2 strike records down from seq pos.
pub const RepeatCursor = struct { part: u8, pos: i64 };
pub const RepeatPage = struct { count: usize, next: ?RepeatCursor };

pub const LookupState = enum { standing, active, not_banned };
// Does:  Where a host stands: its state and strike, how many covers were kept and how many there are.
pub const Lookup = struct { state: LookupState, strike: u8, window_ends_us: ?i64, count: usize, total: usize };

// Does:  A standing page: the records read and the id the next page reads after, null when none is left.
pub const StandingPage = struct { count: usize, next: ?i64 };

const record_columns = "r.seq,r.id,r.scope,r.origin,r.strike,r.flags,r.entries,r.uid,r.digest,r.placed_us,r.confirm_ms,r.term_s,r.cut_s,r.promoted_s,r.end_s,r.release_s,r.end_reason,c.kind,c.name";
const record_placer = 17;
const placement_columns = "p.id,p.state,p.origin,p.scope,p.strike,p.flags,p.entries,p.uid,p.digest,p.placed_us,p.deadline_us,p.cut_from_us,p.confirmed_us,p.promoted_us,c.kind,c.name,p.ended_us,p.end_reason,p.content_sets";
const placement_placer = 14;
const record_match = 19;
// Why: Text shows only while the current policy keeps some for the record's jail, so a limit reloaded to zero hides it at once.
const visible_match = "(SELECT max_matches FROM retention_policy WHERE id=1)>0 " ++
    "AND NOT EXISTS(SELECT 1 FROM history_jail_limits l WHERE l.jail=c.name AND l.max_matches=0)";
// Why: A rejected jail must advance the cursor without looking up the record's matched line.
const match_join = " LEFT JOIN cause_detail d ON d.id=CASE WHEN ?4 IS NULL OR c.id IS NOT NULL THEN r.id END AND " ++ visible_match;
const history_selects = [2][2][:0]const u8{
    .{ historySelect(false, false), historySelect(false, true) },
    .{ historySelect(true, false), historySelect(true, true) },
};

// Does:  Builds the history select, by address or over every record, joining the matched text when details are asked.
fn historySelect(comptime by_host: bool, comptime details: bool) [:0]const u8 {
    // Why: record_scope leaves out log-only records, so a read by address uses it only with the same condition.
    return "SELECT " ++ record_columns ++ (if (details) ",d.match" else "") ++ " FROM record r" ++ (if (by_host) " INDEXED BY record_scope" else "") ++
        " LEFT JOIN placer c ON c.id=r.placer AND (?4 IS NULL OR (c.kind=?5 AND c.name=?4))" ++ (if (details) match_join else "") ++
        " WHERE " ++ (if (by_host) "r.scope=?1 AND r.end_reason<>11 AND " else "") ++ "r.seq<=?2 ORDER BY r.seq DESC LIMIT ?3;";
}

pub fn Methods(comptime Store: type) type {
    return struct {
        const Evidence = standing_evidence.Methods(Store);

        // Does:  Reads closed records newest first below the cursor's seq, of a host or a jail when given, the text copied into details.
        // Holds: One SELECT checks the cursor and reads the page, returning null only when the cursor row is missing.
        pub fn historyPage(self: *Store, jail: ?[]const u8, host: ?Scope, before: ?i64, details: ?std.mem.Allocator, out: []Record) Error!?HistoryPage {
            if (out.len == 0) return error.InvalidEffect;
            var row = try self.statement(history_selects[@intFromBool(host != null)][@intFromBool(details != null)]);
            defer row.deinit();
            var encoded: [18]u8 = undefined;
            if (host) |scope| try row.blob(1, scope.encode(&encoded));
            try row.int(2, before orelse std.math.maxInt(i64));
            try row.int(3, limits.examine_rows);
            if (jail) |name| {
                try row.text(4, name);
                try row.int(5, @backingInt(placement.PlacerKind.jail));
            }
            var examined: usize = 0;
            if (before) |seq| {
                // Why: The cursor names the last row examined, even if the jail filter skipped it.
                if (!try row.row() or try row.signed(0) != seq) return null;
                examined = 1;
            }
            var count: usize = 0;
            var last: i64 = 0;
            while (try row.row()) {
                if (count == out.len) {
                    // Why: Lookahead stops before SQLITE_DONE, so reset reports any error ending the read (sqlite3.c:91071).
                    try row.reset();
                    return .{ .count = count, .next = last };
                }
                examined += 1;
                last = try row.signed(0);
                if (jail != null and try row.optionalSigned(record_placer) == null) continue;
                out[count] = try decodeRecord(&row);
                if (details) |allocator| {
                    const text = try row.boundedBytes(record_match, ban_records.max_match_bytes);
                    // Why: The writer never stores empty text, so an empty column is the join's null: none kept or hidden.
                    if (text.len != 0) out[count].match = try allocator.dupe(u8, text);
                }
                count += 1;
            }
            return .{ .count = count, .next = if (examined == limits.examine_rows) last else null };
        }

        // Does:  Reads one export page in the three parts of the export, starting a new export when no cursor is given.
        // Holds: A part 1 or 3 page missing its cursor's row, or a part 3 starting past the head, is incomplete with no next.
        pub fn exportPage(self: *Store, cursor: ?ExportCursor, since_us: i64, until_us: i64, out: []Record) Error!ExportPage {
            if (out.len == 0 or since_us > until_us) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            const records_since_us = try recordsSince(self);
            var next = cursor orelse first: {
                const seq0 = try sequenceOf(self, "record");
                break :first ExportCursor{ .part = 1, .seq0 = seq0, .id0 = try sequenceOf(self, "placement"), .pos = try firstSeqFrom(self, since_us, seq0) };
            };
            const resumed = cursor != null;
            var count: usize = 0;
            var examined: usize = 0;
            const page: ExportPage = page: while (true) switch (next.part) {
                1, 3 => {
                    const bound = if (next.part == 1) next.seq0 else next.seq1;
                    var row = try self.statement("SELECT " ++ record_columns ++ " FROM record r LEFT JOIN placer c ON c.id=r.placer WHERE r.seq>=?1 AND r.seq<=?2 ORDER BY r.seq LIMIT ?3;");
                    defer row.deinit();
                    try row.int(1, next.pos);
                    try row.int(2, bound);
                    try row.int(3, @intCast(limits.examine_rows - examined + 1));
                    var first = resumed and count == 0 and examined == 0;
                    while (true) {
                        if (!try row.row()) {
                            if (first and next.pos <= bound) break :page .{ .count = count, .next = null, .incomplete = true, .records_since_us = records_since_us };
                            break;
                        }
                        const seq = try row.signed(0);
                        // Why: The cursor names a row that existed; a read that starts past it lost rows to retention in between.
                        if (first and seq != next.pos) break :page .{ .count = count, .next = null, .incomplete = true, .records_since_us = records_since_us };
                        first = false;
                        next.pos = seq;
                        if (count == out.len or examined == limits.examine_rows) break :page .{ .count = count, .next = next, .incomplete = false, .records_since_us = records_since_us };
                        examined += 1;
                        const record = try decodeRecord(&row);
                        const ended_us = record.ended_us orelse return error.InvalidEffect;
                        const keep = if (next.part == 1)
                            ended_us >= since_us and ended_us < until_us
                        else
                            record.id <= next.id0 and record.placed_us < until_us;
                        if (!keep) continue;
                        out[count] = record;
                        count += 1;
                    }
                    if (next.part == 3) break :page .{ .count = count, .next = null, .incomplete = false, .records_since_us = records_since_us };
                    next = .{ .part = 2, .seq0 = next.seq0, .id0 = next.id0, .pos = 0 };
                },
                2 => {
                    const sets = try Evidence.readStandingEvidence(self);
                    var row = try self.statement("SELECT " ++ placement_columns ++ " FROM placement p LEFT JOIN placer c ON c.id=p.placer WHERE p.id>?1 AND p.id<=?2 ORDER BY p.id LIMIT ?3;");
                    defer row.deinit();
                    try row.int(1, next.pos);
                    try row.int(2, next.id0);
                    try row.int(3, @intCast(limits.examine_rows - examined + 1));
                    while (try row.row()) {
                        if (count == out.len or examined == limits.examine_rows) break :page .{ .count = count, .next = next, .incomplete = false, .records_since_us = records_since_us };
                        examined += 1;
                        next.pos = try row.signed(0);
                        const record = try decodePlacement(&row) orelse continue;
                        if (record.placed_us >= until_us) continue;
                        out[count] = try withSet(record, &sets);
                        count += 1;
                    }
                    const seq1 = try sequenceOf(self, "record");
                    next = .{ .part = 3, .seq0 = next.seq0, .id0 = next.id0, .seq1 = seq1, .pos = next.seq0 + 1 };
                    if (seq1 > next.seq0) {
                        const head = try self.integer("SELECT coalesce(min(seq),0) FROM record;");
                        // Why: seq grows by one per record, so a head past seq0+1 means records part 3 needs left before it read them.
                        if (head == 0 or head > next.seq0 + 1) break :page .{ .count = count, .next = null, .incomplete = true, .records_since_us = records_since_us };
                    }
                },
                else => return error.InvalidEffect,
            };
            try self.commitTransaction();
            return page;
        }

        // Does:  Reads one placement as a record; null when it is gone or still loading.
        pub fn placementRecord(self: *Store, id: i64) Error!?Record {
            var row = try self.statement("SELECT " ++ placement_columns ++ " FROM placement p LEFT JOIN placer c ON c.id=p.placer WHERE p.id=?1;");
            defer row.deinit();
            try row.int(1, id);
            if (!try row.row()) return null;
            const record = try decodePlacement(&row) orelse return null;
            try row.done();
            if (record.state != .standing) return record;
            const sets = try Evidence.readStandingEvidence(self);
            return try withSet(record, &sets);
        }

        // Does:  Reads what an unban or release at the instant retired on the target, and its live covers: all counted, remaining.len kept.
        pub fn unbanRecords(self: *Store, target: Scope, reason: placement.EndReason, ended_us: i64, released: []Record, remaining: []Record) Error!UnbanCounts {
            var encoded: [18]u8 = undefined;
            try self.beginRead();
            errdefer self.rollback();
            var counts: UnbanCounts = .{};
            {
                var row = try self.statement("SELECT " ++ placement_columns ++ " FROM membership m JOIN placement p ON p.id=m.placement LEFT JOIN placer c ON c.id=p.placer " ++
                    "WHERE m.scope=?1 AND p.state=5 AND p.end_reason=?4 AND p.ended_us=?2 ORDER BY p.id LIMIT ?3;");
                defer row.deinit();
                try row.blob(1, target.encode(&encoded));
                try row.int(2, ended_us);
                try row.int(3, @intCast(released.len));
                try row.int(4, @backingInt(reason));
                while (try row.row()) {
                    released[counts.released] = try decodePlacement(&row) orelse return error.InvalidEffect;
                    counts.released += 1;
                }
            }
            {
                const sets = try Evidence.readStandingEvidence(self);
                var walk = try coverWalk(self, target, ended_us);
                defer walk.row.deinit();
                while (try walk.next()) |cover| {
                    counts.total += 1;
                    if (counts.remaining == remaining.len) continue;
                    var record = cover.record;
                    record.scope = cover.entry;
                    remaining[counts.remaining] = try withSet(record, &sets);
                    counts.remaining += 1;
                }
            }
            try self.commitTransaction();
            return counts;
        }

        // Does:  Reads what covers a host: in-force placements before live active ones, newest first in each, with the host's strike.
        // Holds: One membership probe per prefix length; each placement covering it counts once and the first out.len in that order kept.
        pub fn lookup(self: *Store, host: Scope, now_us: i64, out: []Record) Error!Lookup {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            const sets = try Evidence.readStandingEvidence(self);
            const strike = try self.strikeCount(host, now_us);
            // Why: The count resets a window after the record that carries it ended; a strike an open placement carries has no reset yet.
            const window_ends_us = if (strike.ended_us) |ended_us| std.math.add(i64, ended_us, limits.strike_window_s * us_per_s) catch return error.InvalidEffect else null;
            var result = Lookup{ .state = .not_banned, .strike = strike.count, .window_ends_us = window_ends_us, .count = 0, .total = 0 };
            {
                var walk = try coverWalk(self, host, now_us);
                defer walk.row.deinit();
                while (try walk.next()) |cover| {
                    var record = cover.record;
                    // Why: A lookup names the entry that covers the address, which for a list edition is one of its members.
                    record.scope = cover.entry;
                    result.total += 1;
                    if (record.state == .standing) result.state = .standing else if (result.state == .not_banned) result.state = .active;
                    keepCover(out, &result.count, try withSet(record, &sets));
                }
            }
            try self.commitTransaction();
            return result;
        }

        fn coverWalk(self: *Store, target: Scope, now_us: i64) Error!CoverWalk {
            const row = try self.statement("SELECT " ++ placement_columns ++ " FROM membership m JOIN placement p ON p.id=m.placement LEFT JOIN placer c ON c.id=p.placer " ++
                "WHERE m.scope=?1 AND (p.state IN (2,3) OR (p.state=1 AND p.deadline_us>?2)) ORDER BY p.id;");
            return .{ .row = row, .target = target, .now_us = now_us, .prefix = target.prefix };
        }

        // Does:  Reads standing placements by id after the cursor: single entries of the origin, or with origin list the editions in force.
        pub fn standingPage(self: *Store, origin: ?placement.Origin, after: i64, out: []Record) Error!StandingPage {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            const sets = try Evidence.readStandingEvidence(self);
            var page = StandingPage{ .count = 0, .next = null };
            {
                var row = try self.statement("SELECT " ++ placement_columns ++ " FROM placement p LEFT JOIN placer c ON c.id=p.placer WHERE p.id>?1 ORDER BY p.id LIMIT ?2;");
                defer row.deinit();
                try row.int(1, after);
                try row.int(2, limits.examine_rows);
                var read: usize = 0;
                var last = after;
                while (try row.row()) {
                    read += 1;
                    last = try row.signed(0);
                    const record = try decodePlacement(&row) orelse continue;
                    if (record.state != .standing) continue;
                    if (if (origin) |wanted| record.origin != wanted else record.origin == .list) continue;
                    out[page.count] = try withSet(record, &sets);
                    page.count += 1;
                    if (page.count == out.len) break;
                }
                if (page.count == out.len or read == limits.examine_rows) page.next = last;
            }
            try self.commitTransaction();
            return page;
        }

        // Does:  Counts the active placements a fourth strike placed while standing was full or unavailable.
        pub fn promotionsWaiting(self: *Store) Error!i64 {
            return self.integer("SELECT count(*) FROM placement INDEXED BY placement_work WHERE state<>3 AND state=1 AND flags&6<>0;");
        }

        // Does:  Returns the matched text kept for a placement id, copied into the allocator; null when none is kept.
        pub fn recordMatch(self: *Store, allocator: std.mem.Allocator, id: i64) !?[]u8 {
            var row = try self.statement("SELECT d.match FROM cause_detail d JOIN placer c ON c.id=d.placer WHERE d.id=?1 AND " ++ visible_match ++ ";");
            defer row.deinit();
            try row.int(1, id);
            if (!try row.row()) return null;
            const text = try allocator.dupe(u8, try row.boundedBytes(0, ban_records.max_match_bytes));
            try row.done();
            return text;
        }

        // Does:  Returns the end of the oldest record held, or null when none is held.
        pub fn recordsSince(self: *Store) Error!?i64 {
            var row = try self.statement("SELECT placed_us,end_s FROM record ORDER BY seq LIMIT 1;");
            defer row.deinit();
            if (!try row.row()) return null;
            const ended = try offset(try row.signed(0), try row.signed(1), us_per_s);
            try row.done();
            return ended;
        }

        // Does:  Sums the hour rows into each activity window and the span before it, for the host and for each jail, into jails.
        // Holds: Every row read is added to the host and to one entry of jails, so the entries of a window sum to the host's.
        pub fn activity(self: *Store, now_us: i64, jails: []JailActivity) Error!Activity {
            if (jails.len < 2 or now_us < 0) return error.InvalidEffect;
            errdefer self.rollback();
            var result: Activity = .{ .windows = undefined, .jails = 0, .records_since_us = null };
            // Why: Hour rows are whole hours, so a span takes the hour its start falls in and never misses a ban inside it.
            var starts: [activity_windows.len][2]i64 = undefined;
            for (activity_windows, &result.windows, &starts) |seconds, *window, *start| {
                window.* = .{ .seconds = seconds };
                start.* = .{ @divFloor(now_us - seconds * us_per_s, us_per_hour), @divFloor(now_us - 2 * seconds * us_per_s, us_per_hour) };
            }
            const named = jails[0 .. jails.len - 1];
            const other = &jails[named.len];
            other.* = .{ .placer = 0 };
            var count: usize = 0;
            var after = [2]i64{ starts[starts.len - 1][1] - 1, std.math.maxInt(i64) };
            // Why: A host's rows can pass what one read transaction may examine, so each page of examine_rows is a transaction of its own.
            while (true) {
                try self.beginRead();
                var read: usize = 0;
                {
                    var row = try self.statement("SELECT hour,placer,placed,confirmed,confirm_ms,slowest_ms FROM ban_hours WHERE (hour,placer)>(?1,?2) ORDER BY hour,placer LIMIT ?3;");
                    defer row.deinit();
                    try row.int(1, after[0]);
                    try row.int(2, after[1]);
                    try row.int(3, limits.examine_rows);
                    while (try row.row()) : (read += 1) {
                        const hour = try row.signed(0);
                        const placer = try row.signed(1);
                        const placed = try row.signed(2);
                        const confirmed = try row.signed(3);
                        const confirm_ms = try row.signed(4);
                        const slowest_ms = try row.signed(5);
                        if (placer < 0 or placed < 0 or confirmed < 0 or confirm_ms < 0 or slowest_ms < 0) return error.InvalidEffect;
                        after = .{ hour, placer };
                        const entry = for (named[0..count]) |*known| {
                            if (known.placer == placer) break known;
                        } else if (count == named.len) other else new: {
                            named[count] = .{ .placer = placer };
                            count += 1;
                            break :new &named[count - 1];
                        };
                        for (starts, &result.windows, &entry.spans) |start, *window, *span| {
                            if (hour >= start[0]) {
                                window.bans.placed +|= placed;
                                span.placed +|= placed;
                                window.confirmed +|= confirmed;
                                window.confirm_ms +|= confirm_ms;
                                window.slowest_ms = @max(window.slowest_ms, slowest_ms);
                            } else if (hour >= start[1]) {
                                window.bans.previous +|= placed;
                                span.previous +|= placed;
                            }
                        }
                    }
                }
                try self.commitTransaction();
                if (read < limits.examine_rows) break;
            }
            try self.beginRead();
            result.records_since_us = try recordsSince(self);
            // Why: Read after the rows, so a retention pass between two pages leaves a span before a window uncovered, never short.
            const oldest = try self.integer("SELECT coalesce(min(hour),-1) FROM (SELECT min(hour) AS hour FROM ban_hours UNION ALL SELECT min(hour) FROM record_hours);");
            const covered = if (oldest < 0 or oldest > @divFloor(now_us, us_per_hour)) 0 else @divFloor(now_us - oldest * us_per_hour, us_per_s);
            for (&result.windows) |*window| {
                window.covered_s = @min(covered, window.seconds);
                window.previous_covered = window.seconds >= compared_from_s and covered >= 2 * window.seconds;
            }
            {
                var row = try self.statement("SELECT name FROM placer WHERE id=?1 AND kind=?2;");
                defer row.deinit();
                for (named[0..count]) |entry| {
                    try row.int(1, entry.placer);
                    try row.int(2, @backingInt(placement.PlacerKind.jail));
                    if (try row.row()) {
                        named[result.jails] = entry;
                        named[result.jails].jail = detection.Name.init(try row.bytes(0)) catch return error.InvalidEffect;
                        result.jails += 1;
                    } else for (&other.spans, entry.spans) |*sum, span| {
                        sum.placed +|= span.placed;
                        sum.previous +|= span.previous;
                    }
                    try row.reset();
                }
            }
            try self.commitTransaction();
            std.mem.sort(JailActivity, named[0..result.jails], {}, busierJail);
            const widest = other.spans[other.spans.len - 1];
            if (widest.placed != 0 or widest.previous != 0) {
                jails[result.jails] = other.*;
                result.jails += 1;
            }
            return result;
        }

        // Does:  Reads offenders or candidates: live detection bans newest first, then quiet addresses by their latest strike record.
        pub fn repeatPage(self: *Store, list: RepeatList, cursor: ?RepeatCursor, now_us: i64, out: []Repeat) Error!RepeatPage {
            if (out.len == 0) return error.InvalidEffect;
            try self.beginRead();
            errdefer self.rollback();
            var next = cursor orelse RepeatCursor{ .part = 1, .pos = std.math.maxInt(i64) };
            var count: usize = 0;
            var examined: usize = 0;
            const page: RepeatPage = page: while (true) switch (next.part) {
                1 => {
                    var row = try self.statement("SELECT p.id,p.scope,p.strike,p.flags,p.deadline_us,c.kind,c.name FROM placement p INDEXED BY placement_work " ++
                        "LEFT JOIN placer c ON c.id=p.placer WHERE p.state<>3 AND p.state=1 AND p.origin=1 AND p.strike>=2 AND p.id<?1 ORDER BY p.id DESC LIMIT ?2;");
                    defer row.deinit();
                    try row.int(1, next.pos);
                    try row.int(2, @intCast(limits.examine_rows - examined + 1));
                    while (try row.row()) {
                        if (count == out.len or examined == limits.examine_rows) break :page .{ .count = count, .next = next };
                        examined += 1;
                        next.pos = try row.signed(0);
                        const strike = try decodeStrike(try row.signed(2), .detection);
                        const flags = try decodeFlags(try row.signed(3), false);
                        if (flags.forgiven) continue;
                        const cause = causeOf(list, strike, flags) orelse continue;
                        out[count] = .{
                            .scope = Scope.decode(try row.bytes(1)) catch return error.InvalidEffect,
                            .strike = strike,
                            .live = true,
                            .jail = try jailOf(&row, 5),
                            .deadline_us = try row.signed(4),
                            .last_ended_us = null,
                            .cause = cause,
                        };
                        count += 1;
                    }
                    next = .{ .part = 2, .pos = std.math.maxInt(i64) };
                },
                2 => {
                    const window_us = limits.strike_window_s * us_per_s;
                    const floor = try firstSeqFrom(self, now_us - window_us, std.math.maxInt(i64));
                    var row = try self.statement("SELECT r.seq,r.scope,r.strike,r.flags,r.placed_us,r.end_s,r.end_reason,c.kind,c.name,r.origin FROM record r INDEXED BY record_repeat " ++
                        "LEFT JOIN placer c ON c.id=r.placer WHERE r.strike>=2 AND r.seq<?1 AND r.seq>=?2 ORDER BY r.seq DESC LIMIT ?3;");
                    defer row.deinit();
                    try row.int(1, next.pos);
                    try row.int(2, floor);
                    try row.int(3, @intCast(limits.examine_rows - examined + 1));
                    while (try row.row()) {
                        if (count == out.len or examined == limits.examine_rows) break :page .{ .count = count, .next = next };
                        examined += 1;
                        const seq = try row.signed(0);
                        next.pos = seq;
                        if (try decodeEnum(placement.EndReason, try row.signed(6)) == .log_only) return error.InvalidEffect;
                        const strike = try decodeStrike(try row.signed(2), try decodeEnum(placement.Origin, try row.signed(9)));
                        const flags = try decodeFlags(try row.signed(3), true);
                        const ended_us = try offset(try row.signed(4), try row.signed(5), us_per_s) orelse return error.InvalidEffect;
                        if (flags.forgiven or now_us -| ended_us > window_us or strike == 4) continue;
                        const cause = causeOf(list, strike, flags) orelse continue;
                        const scope = Scope.decode(try row.bytes(1)) catch return error.InvalidEffect;
                        if (!try latestStrike(self, scope, seq)) continue;
                        out[count] = .{ .scope = scope, .strike = strike, .live = false, .jail = try jailOf(&row, 7), .deadline_us = null, .last_ended_us = ended_us, .cause = cause };
                        count += 1;
                    }
                    break :page .{ .count = count, .next = null };
                },
                else => return error.InvalidEffect,
            };
            try self.commitTransaction();
            return page;
        }

        // Does:  Tells whether the record is the scope's latest with a strike and no open detection placement holds the scope.
        fn latestStrike(self: *Store, scope: Scope, seq: i64) Error!bool {
            var encoded: [18]u8 = undefined;
            const key = scope.encode(&encoded);
            var row = try self.statement("SELECT (SELECT max(seq) FROM record INDEXED BY record_scope WHERE scope=?1 AND end_reason<>11 AND strike>0)," ++
                "EXISTS(SELECT 1 FROM membership m JOIN placement p ON p.id=m.placement WHERE m.scope=?1 AND p.origin=1);");
            defer row.deinit();
            try row.blob(1, key);
            if (!try row.row()) return error.DatabaseFailure;
            const latest = try row.optionalSigned(0) orelse return error.InvalidEffect;
            const live = try row.signed(1) != 0;
            try row.done();
            return latest == seq and !live;
        }

        // Does:  Returns the first seq closed in or after the hour of the instant, or one past bound when none was.
        fn firstSeqFrom(self: *Store, at_us: i64, bound: i64) Error!i64 {
            var row = try self.statement("SELECT first_seq FROM record_hours WHERE hour>=?1 ORDER BY hour LIMIT 1;");
            defer row.deinit();
            try row.int(1, @divFloor(at_us, us_per_hour));
            if (!try row.row()) return bound +| 1;
            const seq = try row.signed(0);
            try row.done();
            return seq;
        }

        fn sequenceOf(self: *Store, comptime table: []const u8) Error!i64 {
            const value = try self.integer("SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='" ++ table ++ "'),0);");
            if (value < 0) return error.InvalidEffect;
            return value;
        }
    };
}

// Does:  Gives a standing record its set: its entry's host or range set, or for a list edition the content sets it has entries in.
fn withSet(record: Record, sets: *const ContentSets) Error!Record {
    if (record.state != .standing) return record;
    var shown = record;
    if (record.origin == .list) {
        const mask = record.content_sets orelse return error.InvalidEffect;
        var oldest: ?i64 = null;
        var confirmed = true;
        for (sets[0..4], 0..) |item, index| if ((mask >> @intCast(index)) & 1 != 0) {
            if (item.confirmed_us) |at| {
                oldest = if (oldest) |prior| @min(prior, at) else at;
            } else confirmed = false;
        };
        shown.set = .{ .name = null, .confirmed = confirmed, .confirmed_us = if (confirmed) oldest else null };
        return shown;
    }
    const scope = record.scope orelse return error.InvalidEffect;
    const name: placement.StandingSet = switch (scope.set) {
        .ipv4_host => .hosts4,
        .ipv6_host => .hosts6,
        .ipv4_range => .ranges4,
        .ipv6_range => .ranges6,
    };
    const at = sets[@backingInt(name) - 1].confirmed_us;
    shown.set = .{ .name = name, .confirmed = at != null, .confirmed_us = at };
    return shown;
}

// Does:  Walks the live placements covering a target, most specific prefix first, each once with the entry it covers through.
// Holds: A list edition met at several prefixes is yielded once, at the most specific of its members, which the walk meets first.
const CoverWalk = struct {
    row: store.Stmt,
    target: Scope,
    now_us: i64,
    // Does:  The prefix length probed next; null once the probe at length 0 is bound.
    prefix: ?u8,
    // Does:  The entry bound to the statement while its rows are read; null between probes.
    entry: ?Scope = null,
    encoded: [18]u8 = undefined,
    lists: [limits.list_limit + 1]i64 = undefined,
    list_count: usize = 0,

    fn next(walk: *CoverWalk) Error!?struct { record: Record, entry: Scope } {
        while (true) {
            const entry = walk.entry orelse bind: {
                const prefix = walk.prefix orelse return null;
                walk.prefix = if (prefix == 0) null else prefix - 1;
                const probe = walk.target.containing(prefix);
                try walk.row.blob(1, probe.encode(&walk.encoded));
                try walk.row.int(2, walk.now_us);
                walk.entry = probe;
                break :bind probe;
            };
            if (!try walk.row.row()) {
                try walk.row.reset();
                walk.entry = null;
                continue;
            }
            const record = try decodePlacement(&walk.row) orelse return error.InvalidEffect;
            if (record.origin == .list) {
                if (std.mem.indexOfScalar(i64, walk.lists[0..walk.list_count], record.id) != null) continue;
                // Why: At most list_limit editions are in force and one more is switching in, so another is a state no writer makes.
                if (walk.list_count == walk.lists.len) return error.InvalidEffect;
                walk.lists[walk.list_count] = record.id;
                walk.list_count += 1;
            }
            return .{ .record = record, .entry = entry };
        }
    }
};

// Does:  Keeps a cover in the lookup's order, standing before active and newest first, dropping the last kept when out is full.
fn keepCover(out: []Record, count: *usize, record: Record) void {
    var at = count.*;
    while (at > 0 and coversBefore(record, out[at - 1])) at -= 1;
    if (at == out.len) return;
    var index = @min(count.*, out.len - 1);
    while (index > at) : (index -= 1) out[index] = out[index - 1];
    out[at] = record;
    count.* = @min(count.* + 1, out.len);
}

fn coversBefore(a: Record, b: Record) bool {
    if ((a.state == .standing) != (b.state == .standing)) return a.state == .standing;
    return a.id > b.id;
}

// Does:  Says whether an address at this strike belongs on the list, and why; null when it does not.
fn causeOf(list: RepeatList, strike: u8, flags: placement.Flags) ?RepeatCause {
    if (list == .offenders) return .strike_three;
    if (strike == 3) return .strike_three;
    if (strike == 4 and flags.held_ceiling) return .ceiling;
    if (strike == 4 and flags.held_unavailable) return .unavailable;
    return null;
}

// Does:  Orders jails by the bans placed in the widest window, most first, and equal ones by name.
fn busierJail(_: void, a: JailActivity, b: JailActivity) bool {
    const widest = activity_windows.len - 1;
    if (a.spans[widest].placed != b.spans[widest].placed) return a.spans[widest].placed > b.spans[widest].placed;
    return std.mem.lessThan(u8, if (a.jail) |*name| name.slice() else "", if (b.jail) |*name| name.slice() else "");
}

fn jailOf(row: *store.Stmt, column: c_int) Error!?detection.Name {
    const kind = try row.optionalSigned(column) orelse return null;
    if (kind != @backingInt(placement.PlacerKind.jail)) return null;
    return detection.Name.init(try row.bytes(column + 1)) catch error.InvalidEffect;
}

fn offset(base: i64, value: ?i64, unit: i64) Error!?i64 {
    const amount = value orelse return null;
    if (amount < 0) return error.InvalidEffect;
    return std.math.add(i64, base, std.math.mul(i64, amount, unit) catch return error.InvalidEffect) catch error.InvalidEffect;
}

fn decodeScope(row: *store.Stmt, column: c_int) Error!?Scope {
    const raw = try row.bytes(column);
    if (raw.len == 0) return null;
    return Scope.decode(raw) catch error.InvalidEffect;
}

fn decodeDigest(row: *store.Stmt, column: c_int) Error!?[32]u8 {
    const raw = try row.bytes(column);
    if (raw.len == 0) return null;
    if (raw.len != 32) return error.InvalidEffect;
    return raw[0..32].*;
}

fn decodePlacer(row: *store.Stmt, column: c_int) Error!struct { ?placement.PlacerKind, ?detection.Name } {
    const raw = try row.optionalSigned(column) orelse return .{ null, null };
    const kind = try decodeEnum(placement.PlacerKind, raw);
    if (kind == .import_run) return .{ kind, null };
    return .{ kind, detection.Name.init(try row.bytes(column + 1)) catch return error.InvalidEffect };
}

fn decodeRecord(row: *store.Stmt) Error!Record {
    const origin = try decodeEnum(placement.Origin, try row.signed(3));
    const placed_us = try row.signed(9);
    if (placed_us < 0) return error.InvalidEffect;
    const end = try decodeEnum(placement.EndReason, try row.signed(16));
    const raw_strike = try row.signed(4);
    // Why: Log-only decisions and historical records from before the upgrade contribute no strike.
    const strike: u8 = if (end == .before_upgrade and raw_strike == 0) 0 else if (end == .log_only)
        (if (raw_strike == 0) 0 else return error.InvalidEffect)
    else
        try decodeStrike(raw_strike, origin);
    const kind, const name = try decodePlacer(row, record_placer);
    return .{
        .id = try row.signed(1),
        .state = .closed,
        .pending = false,
        .origin = origin,
        .placer_kind = kind,
        .placer = name,
        .scope = try decodeScope(row, 2),
        .entries = try row.signed(6),
        .digest = try decodeDigest(row, 8),
        .strike = strike,
        .flags = try decodeFlags(try row.signed(5), true),
        .uid = try row.optionalSigned(7),
        .placed_us = placed_us,
        .confirmed_us = try offset(placed_us, try row.optionalSigned(10), 1_000),
        .deadline_us = try offset(placed_us, try row.optionalSigned(11), us_per_s),
        .cut_from_us = try offset(placed_us, try row.optionalSigned(12), us_per_s),
        .promoted_us = try offset(placed_us, try row.optionalSigned(13), us_per_s),
        .ended_us = try offset(placed_us, try row.signed(14), us_per_s),
        .removed_us = try offset(placed_us, try row.optionalSigned(15), us_per_s),
        .end = end,
        .seq = try row.signed(0),
        .content_sets = null,
    };
}

// Does:  Decodes an open placement as a record; null for a loading edition, which is not a record yet.
fn decodePlacement(row: *store.Stmt) Error!?Record {
    const state = try decodeEnum(placement.State, try row.signed(1));
    // Why: A retiring placement's end is decided and only its kernel removal is owed, so it shows as closed and pending.
    const shown: RecordState = switch (state) {
        .active => .active,
        .retiring => .closed,
        .standing_pending, .standing => .standing,
        .loading => return null,
    };
    const origin = try decodeEnum(placement.Origin, try row.signed(2));
    const placed_us = try row.signed(9);
    if (placed_us < 0) return error.InvalidEffect;
    const confirmed_us = try row.optionalSigned(12);
    const kind, const name = try decodePlacer(row, placement_placer);
    const content_sets: ?u4 = if (try row.optionalSigned(18)) |raw| std.math.cast(u4, raw) orelse return error.InvalidEffect else null;
    if (content_sets != null and origin != .list) return error.InvalidEffect;
    if (origin == .list and shown == .standing and (content_sets orelse 0) == 0) return error.InvalidEffect;
    return .{
        .id = try row.signed(0),
        .state = shown,
        .pending = switch (state) {
            .active => confirmed_us == null,
            .standing_pending, .retiring => true,
            .standing, .loading => false,
        },
        .origin = origin,
        .placer_kind = kind,
        .placer = name,
        .scope = try decodeScope(row, 3),
        .entries = try row.signed(6),
        .digest = try decodeDigest(row, 8),
        .strike = try decodeStrike(try row.signed(4), origin),
        .flags = try decodeFlags(try row.signed(5), false),
        .uid = try row.optionalSigned(7),
        .placed_us = placed_us,
        .deadline_us = try row.optionalSigned(10),
        .cut_from_us = try row.optionalSigned(11),
        // Why: A standing record shows no confirmation of its own; its set's confirmation stands for it.
        .confirmed_us = if (shown == .standing) null else confirmed_us,
        .promoted_us = try row.optionalSigned(13),
        .ended_us = if (state == .retiring) try row.signed(16) else null,
        .removed_us = null,
        .end = if (state == .retiring) try decodeEnum(placement.EndReason, try row.signed(17)) else null,
        .seq = null,
        .content_sets = content_sets,
    };
}
