// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Records timings, counters, gauges, limits, events and lock totals in diag builds as a JSON journal, and stops at named points.
// Holds: Only the one attached thread writes recorder state; any other thread adds only to atomic totals.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const build_options = @import("build_options");
const posix = std.posix;

pub const banner = "DIAGNOSTIC BUILD — not for production";

pub const Section = enum {
    startup_admission,
    startup_schema,
    startup_maintenance,
    startup_recovery,
    recovery,
    journal,
    file,
    detect,
    dump,
    compare,
    expiry,
    begin,
    commit,
    wal,
    checkpoint,
    publish,
    publish_state,
    fsync,
    readback,
    dispatch,
    admin,
    reload,
    select,
    owners,
    history,
    maintenance,
    events,
    spent_prune,
    obsolete_reclaim,
    capacity_count,
    diagnostics,
    standing_batch,
    upgrade_standing,
    ignore_rebuild,
    load_chunk,
};
pub const Counter = enum {
    upgrade_store_pages,
    upgrade_standing_pages,
    wakes,
    spawns,
    dump_messages,
    dump_elements,
    readbacks,
    readback_attempts,
    verifications,
    limit_samples_failed,
    journal_records,
    file_records,
    ingest_full_bursts,
    write_commits,
    commit_rows,
    state_lock_acquisitions,
    state_lock_wait_us,
    state_lock_hold_us,
    events_received,
    events_applied,
    events_dropped,
    acknowledged_batches,
    statement_prepares,
    statement_cache_bypasses,
    prune_yields,
    reclaim_pages,
    reclaim_passes,
    expiries_prepared,
    expiries_settled,
    expiry_prepare_selected,
    expiry_remove_selected,
    expiry_settle_selected,
    expiry_readback_selected,
    history_pages,
    history_groups,
    history_yields,
    retry_projection_pages,
    retry_projection_pending,
    retry_live_reads,
    owner_full_pages,
    owner_scope_reads,
    record_cleanup_groups,
    coupled_cleanup_groups,
    history_cleanup_groups,
    retired_zero_rows,
    record_retention_passes,
    record_retention_rows,
    record_shed_pages,
    record_shed_rows,
    standing_batch_elements,
    standing_echo_events,
    load_chunks,
};
pub const Gauge = enum {
    readback_late_ms,
    readback_interval_ms,
    readback_real_interval_ms,
    memory_reserved_peak_bytes,
    state_allocated_pages,
    state_max_pages,
    wal_bytes,
    rss_bytes,
    startup_ready_ms,
    ingest_backlog_bytes,
    commit_rows_last,
    prune_batch,
    expiry_due,
    expiry_removal_pending,
    expiry_settle_ready,
    expiry_readback_blocked,
    live_pending,
    retry_projection_pending_state,
    standing_fill_ms,
    standing_confirmed_ms,
    standing_build_ms,
    standing_build_rows,
    standing_flush_ms,
    standing_flush_elements,
};
pub const Limit = enum {
    live_bans,
    banned_subjects,
    retry_rows,
    pending_receipts,
    state_pages,
    sqlite_heap,
    kernel_elements,
    memory_reservations,
    fds,
    event_buffer,
    standing_entries,
};
pub const Event = enum { commit_refused, source_paused, readback_stale, readback_deferred, storage_failed, continuity_loss, slow_startup, headroom_low, events_overflowed, stop_point, records_removed };
// Does:  Names the instant directly after one step of a ban's path, where a diag build can stop the process for a kill.
pub const StopPoint = enum {
    ban_decided,
    ban_applied,
    ban_confirming,
    promote_claimed,
    promote_published,
    promote_settled,
    load_staging,
    load_committed,
    standing_reload_applied,
    upgrade_page,
};
pub const EventDetail = struct {
    subject: []const u8 = "",
    cause: []const u8 = "",
    detail: []const u8 = "",
    value: ?u64 = null,
};

const section_count = @typeInfo(Section).@"enum".field_names.len;
const counter_count = @typeInfo(Counter).@"enum".field_names.len;
const gauge_count = @typeInfo(Gauge).@"enum".field_names.len;
const event_count = @typeInfo(Event).@"enum".field_names.len;
const limit_count = @typeInfo(Limit).@"enum".field_names.len;
const summary_interval_ns = 10 * std.time.ns_per_s;
const publish_interval_ns = std.time.ns_per_s;
const headroom_alert_percent = 95;
const headroom_rearm_percent = 80;
const slow_startup_ms = 60 * std.time.ms_per_s;
const event_lines_per_window = 8;
const max_subject_bytes = 128;
const journal_name = "fail2zig-diag.jsonl";

const bucket_bounds_ns = [_]u64{
    10 * std.time.ns_per_us,  50 * std.time.ns_per_us,  100 * std.time.ns_per_us,  250 * std.time.ns_per_us,
    500 * std.time.ns_per_us, std.time.ns_per_ms,       2500 * std.time.ns_per_us, 5 * std.time.ns_per_ms,
    10 * std.time.ns_per_ms,  25 * std.time.ns_per_ms,  50 * std.time.ns_per_ms,   100 * std.time.ns_per_ms,
    250 * std.time.ns_per_ms, 500 * std.time.ns_per_ms, std.time.ns_per_s,         2500 * std.time.ns_per_ms,
    5 * std.time.ns_per_s,    10 * std.time.ns_per_s,
};
// Why: Each label is its bound in seconds and writeMetrics pairs them by index, so both arrays keep one length and order.
const bucket_labels = [_][]const u8{ "0.00001", "0.00005", "0.0001", "0.00025", "0.0005", "0.001", "0.0025", "0.005", "0.01", "0.025", "0.05", "0.1", "0.25", "0.5", "1", "2.5", "5", "10" };
const bucket_count = bucket_bounds_ns.len + 1;

const Totals = struct {
    entries: u64 = 0,
    wall_ns: u64 = 0,
    cpu_ns: u64 = 0,
    sum_ns: u64 = 0,
    buckets: [bucket_count]u64 = @as([bucket_count]u64, @splat(0)),
};

const Snapshot = struct {
    published_at: ?shared.clock.Instant = null,
    readback_at: ?shared.clock.Instant = null,
    verified_at: ?shared.clock.Instant = null,
    journal_enabled: bool = false,
    sections: [section_count]Totals = @splat(.{}),
    max_ns: [section_count]u64 = @as([section_count]u64, @splat(0)),
    counters: [counter_count]u64 = @as([counter_count]u64, @splat(0)),
    gauges: [gauge_count]u64 = @as([gauge_count]u64, @splat(0)),
    limit_used: [limit_count]u64 = @as([limit_count]u64, @splat(0)),
    limit_max: [limit_count]u64 = @as([limit_count]u64, @splat(0)),
    limit_peak: [limit_count]u64 = @as([limit_count]u64, @splat(0)),
    limit_available: [limit_count]bool = @as([limit_count]bool, @splat(false)),
    limit_sampled_at: [limit_count]?shared.clock.Instant = @as([limit_count]?shared.clock.Instant, @splat(null)),
    events: [event_count]u64 = @as([event_count]u64, @splat(0)),
    events_suppressed: u64 = 0,
    clock_failures: u64 = 0,
    write_failures: u64 = 0,
    process_cpu_ns: u64 = 0,
    worker_cpu_ns: u64 = 0,
    children_cpu_ns: u64 = 0,
};

const State = struct {
    timer: shared.clock.Timer = undefined,
    journal: ?posix.fd_t = null,
    child_wall_ns: u64 = 0,
    child_cpu_ns: u64 = 0,
    total: Snapshot = .{},
    at_summary: Snapshot = .{},
    window_max_ns: [section_count]u64 = @as([section_count]u64, @splat(0)),
    window_event_lines: [event_count]u8 = @as([event_count]u8, @splat(0)),
    headroom_alerted: [limit_count]bool = @as([limit_count]bool, @splat(false)),
    last_backlog_ns: ?u64 = null,
    started_wall_ns: u64 = 0,
    last_summary_ns: u64 = 0,
    last_publish_ns: u64 = 0,
    last_coord_stime_us: u64 = 0,
};

threadlocal var attached: bool = false;
var state: State = .{};
// Why: Set by the first attach and never cleared, so an attach after handOff continues the same recording.
var recording_started: bool = false;
var startup_span: ?Span = null;
var published_mutex: std.Io.Mutex = .init;
var published: ?Snapshot = null;
var lock_acquisitions: std.atomic.Value(u64) = .init(0);
var lock_wait_ns: std.atomic.Value(u64) = .init(0);
var lock_hold_ns: std.atomic.Value(u64) = .init(0);
var stop_occurrences: [@typeInfo(StopPoint).@"enum".field_names.len]std.atomic.Value(u32) = @splat(.init(0));

// Does:  The coordinator's mutex in a diag build: every thread's acquisitions and its wait and hold time go into atomic totals.
pub const TimedMutex = struct {
    inner: std.Io.Mutex = .init,
    held_since_ns: ?u64 = null,

    pub const init: TimedMutex = .{};

    pub fn lockUncancelable(self: *TimedMutex, io: std.Io) void {
        if (self.inner.tryLock()) return self.acquired(monotonicNs());
        const waiting_since = monotonicNs();
        self.inner.lockUncancelable(io);
        const now = monotonicNs();
        if (waiting_since) |start| if (now) |end| {
            _ = lock_wait_ns.fetchAdd(end -| start, .monotonic);
        };
        self.acquired(now);
    }

    // Holds: held_since_ns is written only by the thread that holds the lock and read by it before the lock is released.
    fn acquired(self: *TimedMutex, now: ?u64) void {
        self.held_since_ns = now;
        _ = lock_acquisitions.fetchAdd(1, .monotonic);
    }

    pub fn unlock(self: *TimedMutex, io: std.Io) void {
        const since = self.held_since_ns;
        const now = monotonicNs();
        self.inner.unlock(io);
        if (since) |start| if (now) |end| {
            _ = lock_hold_ns.fetchAdd(end -| start, .monotonic);
        };
    }
};

// Why: Lock timing runs on threads that may not be attached, so a failed read drops that one sample instead of touching state.
fn monotonicNs() ?u64 {
    const ts = sys.clock_gettime(.MONOTONIC) catch return null;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn foldLockTotals() void {
    state.total.counters[@backingInt(Counter.state_lock_acquisitions)] = lock_acquisitions.load(.monotonic);
    state.total.counters[@backingInt(Counter.state_lock_wait_us)] = lock_wait_ns.load(.monotonic) / std.time.ns_per_us;
    state.total.counters[@backingInt(Counter.state_lock_hold_us)] = lock_hold_ns.load(.monotonic) / std.time.ns_per_us;
}

pub const Span = struct {
    section: Section,
    active: bool,
    counted: bool = false,
    wall_start_ns: u64 = 0,
    cpu_start_ns: u64 = 0,
    outer_child_wall_ns: u64 = 0,
    outer_child_cpu_ns: u64 = 0,
};

comptime {
    if (build_options.diag) @export(&timedFsync, .{ .name = "f2z_diag_fsync" });
}

fn timedFsync(fd: c_int) callconv(.c) c_int {
    const span = enter(.fsync);
    const rc = std.c.fsync(fd);
    // Why: leave makes library calls that may overwrite errno, so fsync's errno is restored for the C caller.
    const saved_errno = std.c._errno().*;
    leave(span);
    std.c._errno().* = saved_errno;
    return rc;
}

fn clockNs(id: posix.clockid_t) u64 {
    const ts = sys.clock_gettime(id) catch {
        state.total.clock_failures += 1;
        return 0;
    };
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn timevalUs(value: posix.timeval) u64 {
    return @as(u64, @intCast(value.sec)) * std.time.us_per_s + @as(u64, @intCast(value.usec));
}

fn threadStimeUs() u64 {
    return timevalUs(posix.getrusage(posix.rusage.THREAD).stime);
}

// Why: RUSAGE_CHILDREN counts only children that have terminated and been waited for (getrusage(2)), so a running child is not in it yet.
fn childrenCpuNs() u64 {
    const usage = posix.getrusage(posix.rusage.CHILDREN);
    return (timevalUs(usage.utime) + timevalUs(usage.stime)) * std.time.ns_per_us;
}

pub fn attach() void {
    if (recording_started) {
        attached = true;
        state.total.worker_cpu_ns = clockNs(.THREAD_CPUTIME_ID);
        state.at_summary.worker_cpu_ns = state.total.worker_cpu_ns;
        state.last_coord_stime_us = threadStimeUs();
        return;
    }
    state.timer = shared.clock.Timer.start() catch |err| {
        std.log.err("diag: timer unavailable: {s}", .{@errorName(err)});
        return;
    };
    recording_started = true;
    attached = true;
    state.started_wall_ns = state.timer.read();
    state.last_summary_ns = state.started_wall_ns;
    state.last_publish_ns = state.started_wall_ns;
    state.total.process_cpu_ns = clockNs(.PROCESS_CPUTIME_ID);
    state.total.worker_cpu_ns = clockNs(.THREAD_CPUTIME_ID);
    state.last_coord_stime_us = threadStimeUs();
    state.at_summary = state.total;
    openJournal();
    publish();
}

pub fn detach() void {
    if (!attached) return;
    startupPhase(null);
    publish();
    summarize(state.timer.read());
    if (state.journal) |fd| {
        writeLine("{\"type\":\"stop\"}\n");
        sys.close(fd);
        state.journal = null;
    }
    attached = false;
}

// Does:  Ends recording on the startup thread with a summary of startup and leaves the journal open for the next attach.
// Holds: It runs before the next recording thread is spawned, so the spawn orders every write here before that thread's attach.
pub fn handOff() void {
    if (!attached) return;
    startupPhase(null);
    publish();
    summarize(state.timer.read());
    attached = false;
}

// Does:  Closes the open startup phase span and opens the next phase's; null closes it and opens none.
// Holds: Called only while no other span is open, so a phase span is always the outermost and spans stay nested.
pub fn startupPhase(next: ?Section) void {
    if (!attached) return;
    if (startup_span) |span| leave(span);
    startup_span = if (next) |section| enter(section) else null;
}

fn openJournal() void {
    const dir = sys.getenv("FAIL2ZIG_DIAG_DIR") orelse return;
    var path_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintSentinel(&path_buffer, "{s}/" ++ journal_name, .{dir}, 0) catch {
        std.log.err("diag: FAIL2ZIG_DIAG_DIR is too long; no event journal", .{});
        writeFailed();
        return;
    };
    const fd = sys.openZ(path, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true, .NOFOLLOW = true, .NONBLOCK = true }, 0o600) catch |err| {
        std.log.err("diag: cannot open {s}: {s}; no event journal", .{ path, @errorName(err) });
        writeFailed();
        return;
    };
    const stat = sys.fstat(fd) catch {
        sys.close(fd);
        return writeFailed();
    };
    if (!posix.S.ISREG(stat.mode)) {
        sys.close(fd);
        std.log.err("diag: event journal must be a regular file", .{});
        return writeFailed();
    }
    sys.fchmod(fd, 0o600) catch {
        sys.close(fd);
        return writeFailed();
    };
    state.journal = fd;
    std.log.info("diag: event journal {s}", .{path});
    var line: [512]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&line);
    stream.print("{{\"ts_ms\":{d},\"type\":\"start\",\"version\":\"{s}\",\"pid\":{d}}}\n", .{ shared.clock.milliTimestamp(), build_options.version, std.os.linux.getpid() }) catch return;
    writeLine(stream.buffered());
}

pub fn count(counter: Counter, amount: u64) void {
    if (attached) state.total.counters[@backingInt(counter)] +|= amount;
}

pub fn gauge(which: Gauge, value: u64) void {
    if (attached) state.total.gauges[@backingInt(which)] = value;
}

pub fn readback(start_ns: ?u64, last_verified_ns: ?u64, verify_interval_ns: u64, wake_interval_ns: u64, clock_rate: u32) void {
    if (!attached) return;
    count(.readback_attempts, 1);
    gauge(.readback_interval_ms, verify_interval_ns / std.time.ns_per_ms);
    gauge(.readback_real_interval_ms, verify_interval_ns / @max(clock_rate, 1) / std.time.ns_per_ms);
    const start = start_ns orelse return;
    const last = last_verified_ns orelse return;
    const late_ns = start -| (last +| verify_interval_ns);
    gauge(.readback_late_ms, late_ns / std.time.ns_per_ms);
    if (late_ns > wake_interval_ns) event(.readback_stale, .{ .value = late_ns / std.time.ns_per_ms });
}

pub fn readbackSucceeded() void {
    if (!attached) return;
    count(.readbacks, 1);
    state.total.readback_at = shared.clock.Instant.now() catch null;
}

pub fn verified() void {
    if (!attached) return;
    count(.verifications, 1);
    state.total.verified_at = shared.clock.Instant.now() catch null;
}

pub fn limit(which: Limit, used: u64, max: u64) void {
    if (!attached) return;
    const index = @backingInt(which);
    state.total.limit_used[index] = used;
    state.total.limit_max[index] = max;
    state.total.limit_peak[index] = @max(state.total.limit_peak[index], used);
    state.total.limit_available[index] = true;
    state.total.limit_sampled_at[index] = shared.clock.Instant.now() catch null;
    if (max == 0) return;
    if (used *| 100 >= max *| headroom_alert_percent) {
        if (state.headroom_alerted[index]) return;
        state.headroom_alerted[index] = true;
        event(.headroom_low, .{ .cause = @tagName(which), .value = used });
    } else if (used *| 100 < max *| headroom_rearm_percent) state.headroom_alerted[index] = false;
}

pub fn limitUnavailable(which: Limit) void {
    if (!attached) return;
    state.total.limit_available[@backingInt(which)] = false;
    count(.limit_samples_failed, 1);
}

pub fn startupReady() void {
    if (!attached) return;
    const ready_ms = processAgeMs() orelse return;
    gauge(.startup_ready_ms, ready_ms);
    if (ready_ms > slow_startup_ms) event(.slow_startup, .{ .value = ready_ms });
}

// Does:  Gauges the process age when every standing set is first confirmed; later calls leave the first reading.
pub fn standingConfirmed() void {
    if (!attached or state.total.gauges[@backingInt(Gauge.standing_confirmed_ms)] != 0) return;
    // Why: A zero gauge reads as not yet set, so the first reading is never stored as zero.
    gauge(.standing_confirmed_ms, @max(1, processAgeMs() orelse return));
}

fn processAgeMs() ?u64 {
    var buffer: [1024]u8 = undefined;
    const stat = readProc("/proc/self/stat", &buffer) orelse return null;
    // Why: The command name may itself contain ')' and spaces, so fields are counted from the last ')'.
    const close = std.mem.lastIndexOfScalar(u8, stat, ')') orelse return null;
    var fields = std.mem.tokenizeScalar(u8, stat[close + 1 ..], ' ');
    // Why: starttime is field 22 of proc_pid_stat(5), and the first token after the last ')' is field 3.
    var field: usize = 3;
    while (field < 22) : (field += 1) _ = fields.next() orelse return null;
    const start_ticks = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    const ticks_per_s: u64 = std.c.getauxval(std.elf.AT.CLKTCK);
    if (ticks_per_s == 0) return null;
    const boot_ns = clockNs(.BOOTTIME);
    if (boot_ns == 0) return null;
    return (boot_ns -| start_ticks *| (std.time.ns_per_s / ticks_per_s)) / std.time.ns_per_ms;
}

pub fn ingestBacklog(jails: anytype) void {
    if (!attached) return;
    const now_ns = state.timer.read();
    if (state.last_backlog_ns) |last| if (now_ns -| last < publish_interval_ns) return;
    state.last_backlog_ns = now_ns;
    var bytes: u64 = 0;
    for (jails) |jail| {
        const session = jail.session orelse continue;
        if (session != .file) continue;
        for (session.file.sources.sources.items) |source| {
            const file = source.file orelse continue;
            const saved = source.committed orelse continue;
            const stat = sys.fstat(file.handle) catch continue;
            if (stat.ino != saved.inode) continue;
            bytes +|= (std.math.cast(u64, stat.size) orelse 0) -| saved.offset;
        }
    }
    gauge(.ingest_backlog_bytes, bytes);
}

pub fn enter(section: Section) Span {
    return open(section, true);
}

pub fn enterContinued(section: Section) Span {
    return open(section, false);
}

fn open(section: Section, counted: bool) Span {
    if (!attached) return .{ .section = section, .active = false };
    if (counted) state.total.sections[@backingInt(section)].entries += 1;
    const span: Span = .{
        .section = section,
        .active = true,
        .counted = counted,
        .wall_start_ns = state.timer.read(),
        .cpu_start_ns = clockNs(.THREAD_CPUTIME_ID),
        .outer_child_wall_ns = state.child_wall_ns,
        .outer_child_cpu_ns = state.child_cpu_ns,
    };
    state.child_wall_ns = 0;
    state.child_cpu_ns = 0;
    return span;
}

// Why: clockNs returns 0 on a failed read, so subtractions here saturate instead of trapping in ReleaseSafe.
pub fn leave(span: Span) void {
    if (!span.active) return;
    const wall_ns = state.timer.read() -| span.wall_start_ns;
    const cpu_ns = clockNs(.THREAD_CPUTIME_ID) -| span.cpu_start_ns;
    const index = @backingInt(span.section);
    const totals = &state.total.sections[index];
    totals.wall_ns += wall_ns -| state.child_wall_ns;
    totals.cpu_ns += cpu_ns -| state.child_cpu_ns;
    if (span.counted) {
        totals.buckets[bucketIndex(wall_ns)] += 1;
        totals.sum_ns +|= wall_ns;
        state.total.max_ns[index] = @max(state.total.max_ns[index], wall_ns);
        state.window_max_ns[index] = @max(state.window_max_ns[index], wall_ns);
    }
    state.child_wall_ns = span.outer_child_wall_ns + wall_ns;
    state.child_cpu_ns = span.outer_child_cpu_ns + cpu_ns;
}

fn bucketIndex(ns: u64) usize {
    for (bucket_bounds_ns, 0..) |bound, i| if (ns <= bound) return i;
    return bucket_bounds_ns.len;
}

pub fn event(kind: Event, detail: EventDetail) void {
    if (!attached) return;
    const index = @backingInt(kind);
    state.total.events[index] += 1;
    if (state.window_event_lines[index] >= event_lines_per_window) {
        state.total.events_suppressed += 1;
        return;
    }
    state.window_event_lines[index] += 1;
    if (state.journal == null) return;
    var line: [1024]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&line);
    const w = &stream;
    const subject = detail.subject[0..@min(detail.subject.len, max_subject_bytes)];
    w.print("{{\"ts_ms\":{d},\"t_s\":{d},\"type\":\"event\",\"kind\":\"{s}\",\"subject\":", .{ shared.clock.milliTimestamp(), elapsedS(), @tagName(kind) }) catch return writeFailed();
    std.json.Stringify.encodeJsonString(subject, .{}, w) catch return writeFailed();
    if (detail.cause.len != 0) {
        w.writeAll(",\"cause\":") catch return writeFailed();
        std.json.Stringify.encodeJsonString(detail.cause, .{}, w) catch return writeFailed();
    }
    if (detail.detail.len != 0) {
        w.writeAll(",\"detail\":") catch return writeFailed();
        std.json.Stringify.encodeJsonString(detail.detail[0..@min(detail.detail.len, max_subject_bytes)], .{}, w) catch return writeFailed();
    }
    if (detail.value) |value| w.print(",\"value\":{d}", .{value}) catch return writeFailed();
    w.writeAll("}\n") catch return writeFailed();
    writeLine(stream.buffered());
}

// Does:  Stops the process at the occurrence F2Z_DIAG_STOP_AFTER (default 1) of the point F2Z_DIAG_STOP_AT names, after one event line.
// Holds: Each point counts its own occurrences, so one point stops the process at most once.
pub fn stopPoint(point: StopPoint) void {
    const named = sys.getenv("F2Z_DIAG_STOP_AT") orelse return;
    if (!std.mem.eql(u8, named, @tagName(point))) return;
    const wanted: u32 = if (sys.getenv("F2Z_DIAG_STOP_AFTER")) |text| std.fmt.parseInt(u32, text, 10) catch {
        std.log.err("diag: F2Z_DIAG_STOP_AFTER={s} is not an occurrence number; not stopping at {s}", .{ text, @tagName(point) });
        return;
    } else 1;
    const seen = stop_occurrences[@backingInt(point)].fetchAdd(1, .monotonic) +| 1;
    if (seen != wanted) return;
    event(.stop_point, .{ .subject = @tagName(point), .value = seen });
    // Why: SIGSTOP cannot be caught or ignored (signal(7)), so the process halts here until it is continued or killed.
    posix.raise(.STOP) catch |failure| std.log.err("diag: stop at {s} failed: {s}", .{ @tagName(point), @errorName(failure) });
}

fn elapsedS() u64 {
    return (state.timer.read() -| state.started_wall_ns) / std.time.ns_per_s;
}

fn writeFailed() void {
    state.total.write_failures += 1;
}

fn writeLine(bytes: []const u8) void {
    const fd = state.journal orelse return;
    var written: usize = 0;
    while (written < bytes.len) {
        const n = sys.write(fd, bytes[written..]) catch return writeFailed();
        if (n == 0) return writeFailed();
        written += n;
    }
}

pub fn emitIfDue(resources: anytype) void {
    if (!attached) return;
    const now_ns = state.timer.read();
    if (now_ns -| state.last_publish_ns >= publish_interval_ns) {
        state.last_publish_ns = now_ns;
        const memory = resources.snapshot();
        limit(.memory_reservations, memory.used_bytes, resources.limit_bytes);
        gauge(.memory_reserved_peak_bytes, memory.peak_bytes);
        publish();
    }
    if (now_ns -| state.last_summary_ns < summary_interval_ns) return;
    summarize(now_ns);
}

fn publish() void {
    const span = enter(.diagnostics);
    state.total.process_cpu_ns = clockNs(.PROCESS_CPUTIME_ID);
    state.total.worker_cpu_ns = clockNs(.THREAD_CPUTIME_ID);
    state.total.children_cpu_ns = childrenCpuNs();
    foldLockTotals();
    if (residentBytes()) |bytes| state.total.gauges[@backingInt(Gauge.rss_bytes)] = bytes;
    sampleDescriptors();
    leave(span);
    state.total.published_at = shared.clock.Instant.now() catch null;
    state.total.journal_enabled = state.journal != null;
    published_mutex.lockUncancelable(shared.runtime.io());
    defer published_mutex.unlock(shared.runtime.io());
    published = state.total;
}

fn readProc(path: [:0]const u8, buffer: []u8) ?[]const u8 {
    const io = shared.runtime.io();
    var file = std.Io.Dir.openFileAbsolute(io, path, .{}) catch return null;
    defer file.close(io);
    const len = file.readStreaming(io, &.{buffer}) catch |err| switch (err) {
        error.EndOfStream => 0,
        else => return null,
    };
    return buffer[0..len];
}

fn residentBytes() ?u64 {
    var buffer: [128]u8 = undefined;
    var fields = std.mem.tokenizeAny(u8, readProc("/proc/self/statm", &buffer) orelse return null, " \n");
    _ = fields.next() orelse return null;
    const pages = std.fmt.parseInt(u64, fields.next() orelse return null, 10) catch return null;
    return pages *| std.heap.pageSize();
}

fn sampleDescriptors() void {
    const soft = (posix.getrlimit(.NOFILE) catch return).cur;
    const io = shared.runtime.io();
    var directory = std.Io.Dir.openDirAbsolute(io, "/proc/self/fd", .{ .iterate = true }) catch return;
    defer directory.close(io);
    var descriptors: u64 = 0;
    var entries = directory.iterate();
    while (entries.next(io) catch return) |entry| {
        const fd = std.fmt.parseInt(posix.fd_t, entry.name, 10) catch continue;
        // Why: The handle opened to list /proc/self/fd appears in its own listing and is not counted.
        if (fd != directory.handle) descriptors += 1;
    }
    limit(.fds, descriptors, soft);
}

fn ms(ns: u64) u64 {
    return ns / std.time.ns_per_ms;
}

fn percentileUs(buckets: [bucket_count]u64, entries: u64, max_ns: u64, numerator: u64) u64 {
    if (entries == 0) return 0;
    const rank = (entries * numerator + 99) / 100;
    var seen: u64 = 0;
    for (buckets, 0..) |n, i| {
        seen += n;
        if (seen >= rank) return @min(if (i < bucket_bounds_ns.len) bucket_bounds_ns[i] else max_ns, max_ns) / std.time.ns_per_us;
    }
    return max_ns / std.time.ns_per_us;
}

fn summarize(now_ns: u64) void {
    defer {
        state.last_summary_ns = now_ns;
        state.at_summary = state.total;
        state.window_max_ns = @as([section_count]u64, @splat(0));
        state.window_event_lines = @as([event_count]u8, @splat(0));
    }
    if (state.journal == null) return;
    const total = &state.total;
    const prior = &state.at_summary;
    const coord_stime_us = threadStimeUs();
    defer state.last_coord_stime_us = coord_stime_us;
    total.process_cpu_ns = clockNs(.PROCESS_CPUTIME_ID);
    total.worker_cpu_ns = clockNs(.THREAD_CPUTIME_ID);
    total.children_cpu_ns = childrenCpuNs();
    foldLockTotals();
    const proc_ns = total.process_cpu_ns -| prior.process_cpu_ns;
    const coord_ns = total.worker_cpu_ns -| prior.worker_cpu_ns;
    var attributed_ns: u64 = 0;
    for (total.sections, prior.sections) |now, before| attributed_ns += now.cpu_ns -| before.cpu_ns;
    var line: [16 * 1024]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&line);
    const w = &stream;
    writeSummary(w, now_ns, proc_ns, coord_ns, attributed_ns, (coord_stime_us -| state.last_coord_stime_us) / std.time.us_per_ms) catch return writeFailed();
    writeLine(stream.buffered());
}

fn writeSummary(w: *std.Io.Writer, now_ns: u64, proc_ns: u64, coord_ns: u64, attributed_ns: u64, stime_ms: u64) !void {
    const total = &state.total;
    const prior = &state.at_summary;
    try w.print("{{\"ts_ms\":{d},\"t_s\":{d},\"type\":\"summary\",\"window_ms\":{d},\"proc_cpu_ms\":{d},\"coord_cpu_ms\":{d},\"coord_stime_ms\":{d},\"other_thr_cpu_ms\":{d},\"unattributed_coord_cpu_ms\":{d},\"children_cpu_ms\":{d}", .{
        shared.clock.milliTimestamp(),
        (now_ns -| state.started_wall_ns) / std.time.ns_per_s,
        ms(now_ns -| state.last_summary_ns),
        ms(proc_ns),
        ms(coord_ns),
        stime_ms,
        ms(proc_ns -| coord_ns),
        @as(i64, @intCast(ms(coord_ns))) - @as(i64, @intCast(ms(attributed_ns))),
        ms(total.children_cpu_ns -| prior.children_cpu_ns),
    });
    try w.writeAll(",\"sections\":{");
    var first = true;
    for (total.sections, prior.sections, 0..) |now, before, i| {
        const entries = now.entries -| before.entries;
        const wall_ns = now.wall_ns -| before.wall_ns;
        if (entries == 0 and wall_ns == 0) continue;
        var window: [bucket_count]u64 = undefined;
        for (&window, now.buckets, before.buckets) |*slot, a, b| slot.* = a -| b;
        var observed: u64 = 0;
        for (window) |n| observed += n;
        const max_ns = state.window_max_ns[i];
        try w.print("{s}\"{s}\":{{\"n\":{d},\"wall_ms\":{d},\"cpu_ms\":{d},\"p50_us\":{d},\"p95_us\":{d},\"max_us\":{d}}}", .{
            if (first) "" else ",",
            @tagName(@as(Section, @fromBackingInt(@intCast(i)))),
            entries,
            ms(wall_ns),
            ms(now.cpu_ns -| before.cpu_ns),
            percentileUs(window, observed, max_ns, 50),
            percentileUs(window, observed, max_ns, 95),
            max_ns / std.time.ns_per_us,
        });
        first = false;
    }
    try w.writeAll("},\"counters\":{");
    for (total.counters, prior.counters, 0..) |now, before, i| try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", @tagName(@as(Counter, @fromBackingInt(@intCast(i)))), now -| before });
    try w.writeAll("},\"gauges\":{");
    for (total.gauges, 0..) |value, i| try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", @tagName(@as(Gauge, @fromBackingInt(@intCast(i)))), value });
    try w.writeAll("},\"limits\":{");
    var first_limit = true;
    for (total.limit_used, total.limit_max, 0..) |used, max, i| {
        if (max == 0 or !total.limit_available[i]) continue;
        try w.print("{s}\"{s}\":[{d},{d}]", .{ if (first_limit) "" else ",", @tagName(@as(Limit, @fromBackingInt(@intCast(i)))), used, max });
        first_limit = false;
    }
    try w.writeAll("},\"events\":{");
    for (total.events, prior.events, 0..) |now, before, i| try w.print("{s}\"{s}\":{d}", .{ if (i == 0) "" else ",", @tagName(@as(Event, @fromBackingInt(@intCast(i)))), now -| before });
    try w.print("}},\"events_suppressed\":{d},\"clock_failures\":{d},\"write_failures\":{d}}}\n", .{ total.events_suppressed -| prior.events_suppressed, total.clock_failures, total.write_failures });
}

pub fn writeMetrics(w: *std.Io.Writer) !void {
    const snapshot = snap: {
        published_mutex.lockUncancelable(shared.runtime.io());
        defer published_mutex.unlock(shared.runtime.io());
        break :snap published orelse return;
    };
    try w.print("f2z_diag_build_info{{version=\"{s}\"}} 1\n", .{build_options.version});
    const now = shared.clock.Instant.now() catch null;
    try writeAge(w, "snapshot", now, snapshot.published_at);
    try writeAge(w, "readback", now, snapshot.readback_at);
    try writeAge(w, "verification", now, snapshot.verified_at);
    try w.print("f2z_diag_journal_enabled {d}\n", .{@intFromBool(snapshot.journal_enabled)});
    try w.writeAll("# TYPE f2z_diag_section_seconds histogram\n");
    for (snapshot.sections, 0..) |totals, i| {
        const name = @tagName(@as(Section, @fromBackingInt(@intCast(i))));
        var cumulative: u64 = 0;
        for (bucket_labels, 0..) |label, b| {
            cumulative += totals.buckets[b];
            try w.print("f2z_diag_section_seconds_bucket{{section=\"{s}\",le=\"{s}\"}} {d}\n", .{ name, label, cumulative });
        }
        cumulative += totals.buckets[bucket_labels.len];
        try w.print(
            "f2z_diag_section_seconds_bucket{{section=\"{s}\",le=\"+Inf\"}} {d}\nf2z_diag_section_seconds_sum{{section=\"{s}\"}} {d}\nf2z_diag_section_seconds_count{{section=\"{s}\"}} {d}\n",
            .{ name, cumulative, name, seconds(totals.sum_ns), name, cumulative },
        );
    }
    for (snapshot.sections, snapshot.max_ns, 0..) |totals, max_ns, i| {
        const name = @tagName(@as(Section, @fromBackingInt(@intCast(i))));
        try w.print(
            "f2z_diag_section_entries_total{{section=\"{s}\"}} {d}\nf2z_diag_section_self_wall_seconds_total{{section=\"{s}\"}} {d}\nf2z_diag_section_self_cpu_seconds_total{{section=\"{s}\"}} {d}\nf2z_diag_section_max_seconds{{section=\"{s}\"}} {d}\n",
            .{ name, totals.entries, name, seconds(totals.wall_ns), name, seconds(totals.cpu_ns), name, seconds(max_ns) },
        );
    }
    for (snapshot.counters, 0..) |value, i| try w.print("f2z_diag_{s}_total {d}\n", .{ @tagName(@as(Counter, @fromBackingInt(@intCast(i)))), value });
    for (snapshot.gauges, 0..) |value, i| try w.print("f2z_diag_{s} {d}\n", .{ @tagName(@as(Gauge, @fromBackingInt(@intCast(i)))), value });
    for (snapshot.limit_used, snapshot.limit_max, snapshot.limit_peak, 0..) |used, max, peak, i| {
        const name = @tagName(@as(Limit, @fromBackingInt(@intCast(i))));
        try w.print("f2z_diag_limit_available{{limit=\"{s}\"}} {d}\n", .{ name, @intFromBool(snapshot.limit_available[i]) });
        if (now) |current| if (snapshot.limit_sampled_at[i]) |sampled| {
            try w.print("f2z_diag_limit_age_seconds{{limit=\"{s}\"}} {d}\n", .{ name, seconds(current.since(sampled)) });
        };
        if (max == 0 or !snapshot.limit_available[i]) continue;
        try w.print("f2z_diag_limit_used{{limit=\"{s}\"}} {d}\nf2z_diag_limit_max{{limit=\"{s}\"}} {d}\nf2z_diag_limit_peak{{limit=\"{s}\"}} {d}\n", .{ name, used, name, max, name, peak });
    }
    for (snapshot.events, 0..) |value, i| try w.print("f2z_diag_events_total{{kind=\"{s}\"}} {d}\n", .{ @tagName(@as(Event, @fromBackingInt(@intCast(i)))), value });
    try w.print(
        "f2z_diag_events_suppressed_total {d}\nf2z_diag_clock_failures_total {d}\nf2z_diag_journal_write_failures_total {d}\nf2z_diag_process_cpu_seconds_total {d}\nf2z_diag_worker_cpu_seconds_total {d}\nf2z_diag_children_cpu_seconds_total {d}\n",
        .{ snapshot.events_suppressed, snapshot.clock_failures, snapshot.write_failures, seconds(snapshot.process_cpu_ns), seconds(snapshot.worker_cpu_ns), seconds(snapshot.children_cpu_ns) },
    );
}

fn writeAge(w: *std.Io.Writer, comptime name: []const u8, now: ?shared.clock.Instant, sampled: ?shared.clock.Instant) !void {
    try w.print("f2z_diag_" ++ name ++ "_available {d}\n", .{@intFromBool(sampled != null and now != null)});
    if (now) |current| if (sampled) |previous| {
        try w.print("f2z_diag_" ++ name ++ "_age_seconds {d}\n", .{seconds(current.since(previous))});
    };
}

fn seconds(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_s;
}
