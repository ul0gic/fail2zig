// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs one client command: checks its arguments, sends the daemon the requests it needs and maps the outcome to an exit code.
// Holds: Without --force, a ban covering loopback, a host or SSH peer address, or made while host discovery is incomplete, is refused.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const build_options = @import("build_options");

pub const args = @import("args.zig");
pub const socket = @import("socket.zig");
pub const format = @import("format.zig");
pub const completions = @import("completions.zig");
pub const exclusive_file = @import("exclusive_file.zig");
const export_records = @import("export.zig");
const blocklist = @import("blocklist.zig");
const guard = @import("guard.zig");
const ignore_format = @import("format/ignore.zig");
const list_order = @import("list_order.zig");

pub const client_version = build_options.version;
// Why: The daemon waits up to 10 s for a withdrawal outcome, so 15 s lets its answer arrive before the socket times out.
const firewall_withdraw_timeout_ms: u64 = 15_000;

pub const ExitCode = enum(u8) {
    success = 0,
    daemon_error = 1,
    client_error = 2,
    connection_failed = 3,
    partial_effect = 4,
    uncertain_effect = 5,
};

// Does:  Returns the stdout file's own write error behind a WriteFailed, so a closed pipe still reads as BrokenPipe.
fn outputError(err: anyerror, stdout: *std.Io.Writer) anyerror {
    if (err != error.WriteFailed or stdout.vtable != std.Io.File.Writer.initInterface(&.{}).vtable) return err;
    const file_writer: *std.Io.File.Writer = @alignCast(@fieldParentPtr("interface", stdout));
    return file_writer.err orelse err;
}

pub fn run(
    allocator: std.mem.Allocator,
    argv: []const []const u8,
    configured_socket: ?[]const u8,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
) ExitCode {
    var diag: args.ParseDiag = .{};
    var parsed = args.parse(argv, &diag) catch |err| {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        if (err != error.UnknownCommand) stderr.writeAll("try 'fail2zig --help' for usage\n") catch {};
        return .client_error;
    };

    if (!parsed.globals.socket_set) if (configured_socket) |path| {
        parsed.globals.socket_path = path;
    };
    const color = format.Color{ .enabled = format.shouldColor(parsed.globals.color) };

    switch (parsed.command) {
        .help => |topic| {
            const name = topic orelse {
                stdout.writeAll(args.help_top) catch {};
                return .success;
            };
            const text = args.helpFor(name) orelse {
                var echo: [format.diagnostic_max_bytes]u8 = undefined;
                stderr.print("error: unknown help topic '{s}' (try 'fail2zig help')\n", .{format.escapeArgument(&echo, name)}) catch {};
                return .client_error;
            };
            stdout.writeAll(text) catch {};
            return .success;
        },
        .version => {
            stdout.print("fail2zig {s}\n", .{client_version}) catch {};
            return .success;
        },
        .completions => |shell| {
            const script = switch (shell) {
                .bash => completions.generateBash(),
                .zsh => completions.generateZsh(),
                .fish => completions.generateFish(),
            };
            stdout.writeAll(script) catch {};
            return .success;
        },

        .status => |options| {
            if (options.details) return doStatusDetails(allocator, parsed.globals, stdout, stderr, color);
            return doRequest(allocator, parsed.globals, .{ .status = {} }, stdout, stderr, color, formatStatusCmd);
        },
        .stats => |options| {
            if (options.details) return doQuery(allocator, parsed.globals, stdout, stderr, color, .{ .kind = "stats" }, format.formatStatsDetailed);
            return doQuery(allocator, parsed.globals, stdout, stderr, color, .{ .kind = "stats" }, format.formatStats);
        },
        .list => |l| {
            _ = parseJailId(l.jail, stderr) catch return .client_error;
            if (l.sort) {
                if (l.details) return doList(allocator, parsed.globals, l.jail, l.origin, l.details, stdout, stderr, color, formatSortedListDetailsCmd);
                return doList(allocator, parsed.globals, l.jail, l.origin, l.details, stdout, stderr, color, formatSortedListCmd);
            }
            if (l.details) return doList(allocator, parsed.globals, l.jail, l.origin, l.details, stdout, stderr, color, formatListDetailsCmd);
            return doList(allocator, parsed.globals, l.jail, l.origin, l.details, stdout, stderr, color, formatListCmd);
        },
        .jails => |options| {
            if (options.details) return doRequest(allocator, parsed.globals, .{ .list_jails = {} }, stdout, stderr, color, formatJailsDetailsCmd);
            return doRequest(allocator, parsed.globals, .{ .list_jails = {} }, stdout, stderr, color, formatJailsCmd);
        },
        .reload => return doReload(allocator, parsed.globals, stdout, stderr),
        .config => return doQuery(allocator, parsed.globals, stdout, stderr, color, .{ .kind = "config" }, format.formatConfig),
        .history => |q| {
            if (q.jail) |jail_str| _ = parseJailIdRequired(jail_str, stderr) catch return .client_error;
            if (q.address) |address| _ = parseIp(address, stderr) catch return .client_error;
            const spec: QuerySpec = .{ .kind = "history", .jail = q.jail, .address = q.address, .limit = q.limit, .cursor = q.cursor, .details = q.details };
            if (q.details) return doQuery(allocator, parsed.globals, stdout, stderr, color, spec, format.formatHistoryDetailed);
            return doQuery(allocator, parsed.globals, stdout, stderr, color, spec, format.formatHistory);
        },
        .activity => |a| return doActivity(allocator, parsed.globals, stdout, stderr, color, a),
        .@"export" => |e| return export_records.run(allocator, parsed.globals, stdout, stderr, e),
        .firewall => |q| return doFirewallQuery(allocator, parsed.globals, stdout, stderr, color, q),
        .jail_admin => |j| {
            _ = parseJailIdRequired(j.name, stderr) catch return .client_error;
            const kind: []const u8 = switch (j.action) {
                .enable => "group_enable",
                .disable => "group_disable",
                .pause => "group_pause",
                .@"resume" => "group_resume",
            };
            return doAdmin(allocator, parsed.globals, stdout, stderr, .{ .kind = kind, .jail = j.name });
        },
        .firewall_withdraw => {
            var globals = parsed.globals;
            globals.timeout_ms = @max(globals.timeout_ms, firewall_withdraw_timeout_ms);
            return doAdmin(allocator, globals, stdout, stderr, .{ .kind = "firewall_withdraw" });
        },
        .history_reset => |h| {
            if (h.jail) |jail_str| _ = parseJailIdRequired(jail_str, stderr) catch return .client_error;
            _ = parseIp(h.address, stderr) catch return .client_error;
            return doAdmin(allocator, parsed.globals, stdout, stderr, .{ .kind = "history_reset", .jail = h.jail, .address = h.address, .all = h.all, .target = h.address });
        },
        .ignore => |g| return doIgnore(allocator, parsed.globals, stdout, stderr, color, g),
        .diag_clock => |d| return doDiagClock(allocator, parsed.globals, stdout, stderr, color, d),
        .remote_version => return doRequest(allocator, parsed.globals, .{ .version = {} }, stdout, stderr, color, formatVersionCmd),
        .ban => |b| {
            if (b.permanent) return doStandingMutation(allocator, parsed.globals, stdout, stderr, .ban_permanent, b.ip, !b.force);
            const scope = scopeSpec(b.ip, b.scope, stderr) catch return .client_error;
            const jail_str = b.jail orelse {
                stderr.writeAll("error: ban requires --jail <name>\n") catch {};
                return .client_error;
            };
            _ = parseJailIdRequired(jail_str, stderr) catch return .client_error;
            const target_text = if (b.scope) |requested| requested.cidr orelse b.ip else b.ip;
            if (b.duration_s) |duration| if (duration > shared.types.max_active_term_s) {
                stderr.print("error: a ban lasts at most 7 days; for a permanent ban: fail2zig ban {s} --permanent\n", .{target_text}) catch {};
                return .client_error;
            };
            if (!b.force) {
                if (refuseProtectedBan(allocator, target_text, stderr)) |refused| return refused;
            }
            return doAdmin(allocator, parsed.globals, stdout, stderr, .{ .kind = "ban", .jail = jail_str, .address = scope.address, .prefix = scope.prefix, .duration_s = b.duration_s });
        },
        .unban => |u| {
            const scope = scopeSpec(u.ip, u.scope, stderr) catch return .client_error;
            if (u.jail) |jail_str| _ = parseJailIdRequired(jail_str, stderr) catch return .client_error;
            const target_text = if (u.scope) |requested| requested.cidr orelse u.ip else u.ip;
            return doAdmin(allocator, parsed.globals, stdout, stderr, .{ .kind = "unban", .jail = u.jail, .address = scope.address, .prefix = scope.prefix, .target = target_text });
        },
        .promote => |p| return doStandingMutation(allocator, parsed.globals, stdout, stderr, .promote, p.target, !p.force),
        .release => |r| return doStandingMutation(allocator, parsed.globals, stdout, stderr, .release, r.target, false),
        .lookup => |address| {
            if (std.mem.indexOfScalar(u8, address, '/') != null) {
                var echo: [format.diagnostic_max_bytes]u8 = undefined;
                stderr.print("error: lookup takes one address, not a network: {s}\n", .{format.escapeArgument(&echo, address)}) catch {};
                return .client_error;
            }
            _ = parseIp(address, stderr) catch return .client_error;
            return doQuery(allocator, parsed.globals, stdout, stderr, color, .{ .kind = "lookup", .address = address }, format.formatLookup);
        },
        .standing => |request| return doStanding(allocator, parsed.globals, stdout, stderr, color, request),
        .blocklist => |request| return blocklist.run(allocator, parsed.globals, stdout, stderr, color, request),
    }
}

// Does:  Sends a permanent ban, promote or release of one address or network, after the lockout guard when guarded is true.
fn doStandingMutation(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, kind: format.StandingKind, target: []const u8, guarded: bool) ExitCode {
    const scope = scopeSpec(target, null, stderr) catch return .client_error;
    const entry = shared.types.IgnoreEntry.parse(target) catch {
        var echo: [format.diagnostic_max_bytes]u8 = undefined;
        stderr.print("error: invalid address or network '{s}'\n", .{format.escapeArgument(&echo, target)}) catch {};
        return .client_error;
    };
    if (guarded) {
        if (refuseProtectedBan(allocator, target, stderr)) |refused| return refused;
    }
    var canonical_buffer: [shared.types.IgnoreEntry.max_text_bytes]u8 = undefined;
    return doAdmin(allocator, globals, stdout, stderr, .{ .kind = @tagName(kind), .address = scope.address, .prefix = scope.prefix, .target = entry.canonical(&canonical_buffer) });
}

const ScopeSpec = struct { address: []const u8, prefix: ?u8 };

// Does:  Resolves a ban or unban target; a positional CIDR with no --scope is the net scope, as --scope net <cidr> is.
fn scopeSpec(ip: []const u8, scope: ?args.Command.ScopeArgs, stderr: *std.Io.Writer) !ScopeSpec {
    const positional_cidr = scope == null and std.mem.indexOfScalar(u8, ip, '/') != null;
    if (!positional_cidr) _ = try parseIp(ip, stderr);
    const value = scope orelse if (positional_cidr) args.Command.ScopeArgs{ .kind = .net, .cidr = ip } else return .{ .address = ip, .prefix = null };
    switch (value.kind) {
        .host => return .{ .address = ip, .prefix = null },
        .net => {
            const cidr = value.cidr orelse {
                stderr.writeAll("error: --scope net requires a <cidr>\n") catch {};
                return error.InvalidScope;
            };
            const slash = std.mem.indexOfScalar(u8, cidr, '/') orelse {
                stderr.writeAll("error: --scope net requires <address>/<prefix>\n") catch {};
                return error.InvalidScope;
            };
            const base = cidr[0..slash];
            const prefix = std.fmt.parseInt(u8, cidr[slash + 1 ..], 10) catch {
                stderr.writeAll("error: invalid network prefix\n") catch {};
                return error.InvalidScope;
            };
            const parsed = shared.IpAddress.parse(base) catch {
                stderr.writeAll("error: invalid network address\n") catch {};
                return error.InvalidScope;
            };
            const max: u8 = if (parsed == .ipv4) 32 else 128;
            if (prefix == 0 or prefix > max) {
                stderr.writeAll("error: network prefix out of range\n") catch {};
                return error.InvalidScope;
            }
            const network = shared.types.IgnoreEntry.parse(cidr) catch {
                stderr.writeAll("error: invalid network address\n") catch {};
                return error.InvalidScope;
            };
            _ = shared.types.IgnoreEntry.parseStrict(cidr) catch |err| {
                switch (err) {
                    error.HostBitsSet => {
                        var text: [64]u8 = undefined;
                        stderr.print("error: {s} has host bits set; write {s}\n", .{ cidr, network.canonical(&text) }) catch {};
                    },
                    error.InvalidAddress, error.InvalidPrefix => stderr.writeAll("error: invalid network address\n") catch {},
                }
                return error.InvalidScope;
            };
            return .{ .address = base, .prefix = prefix };
        },
    }
}

fn refuseProtectedBan(allocator: std.mem.Allocator, target_text: []const u8, stderr: *std.Io.Writer) ?ExitCode {
    const target = shared.types.IgnoreEntry.parse(target_text) catch {
        stderr.print("error: invalid ban target '{s}'\n", .{target_text}) catch {};
        return .client_error;
    };
    var self: ?shared.self_addresses.SelfAddresses = shared.self_addresses.read(allocator) catch |err| switch (err) {
        error.KernelUnavailable => null,
        error.OutOfMemory => {
            stderr.writeAll("error: out of memory while reading this host's addresses\n") catch {};
            return .client_error;
        },
    };
    defer if (self) |*list| list.deinit(allocator);
    switch (guard.check(target, self, sys.getenv("SSH_CONNECTION"))) {
        .allowed => return null,
        .protected => |protected| {
            stderr.print("error: refusing to ban {s}: {s} {f}; use --force to override\n", .{ target_text, guard.reasonText(protected.reason), protected.matched }) catch {};
            return .daemon_error;
        },
        .unverified => |unverified| {
            stderr.print("error: refusing to ban {s}: host address discovery was incomplete ({s}), so the target may cover an address of this host; use --force to override\n", .{ target_text, guard.unverifiedText(unverified) }) catch {};
            return .daemon_error;
        },
    }
}

pub const QuerySpec = struct {
    kind: []const u8,
    jail: ?[]const u8 = null,
    address: ?[]const u8 = null,
    limit: ?u32 = null,
    cursor: ?[]const u8 = null,
    details: bool = false,
    since_us: ?i64 = null,
    until_us: ?i64 = null,
    origin: ?[]const u8 = null,
};

pub fn queryCommand(spec: QuerySpec) !shared.Command {
    var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    try std.json.Stringify.value(.{
        .schema_version = @as(u32, 1),
        .kind = spec.kind,
        .jail = spec.jail,
        .address = spec.address,
        .since_us = spec.since_us,
        .until_us = spec.until_us,
        .limit = spec.limit,
        .cursor = spec.cursor,
        .details = @as(?bool, if (spec.details) true else null),
        .origin = spec.origin,
    }, .{ .emit_null_optional_fields = false }, &stream);
    return .{ .query_v1 = try shared.Command.Body.init(stream.buffered()) };
}

pub const unsupported_command = "the running daemon does not support this command; upgrade and restart fail2zig";

pub fn doQuery(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, spec: QuerySpec, comptime formatter: anytype) ExitCode {
    const command = queryCommand(spec) catch return .client_error;
    const stats = std.mem.eql(u8, spec.kind, "stats");
    const added = std.mem.startsWith(u8, spec.kind, "activity") or std.mem.eql(u8, spec.kind, "lookup") or std.mem.startsWith(u8, spec.kind, "blocklist");
    return doRequestWithHint(
        allocator,
        globals,
        command,
        stdout,
        stderr,
        color,
        formatter,
        if (stats) "daemon does not support stats; upgrade and restart the fail2zig daemon" else if (added) unsupported_command else null,
    );
}

// Does:  Sends one query on its own connection and returns the reply, or prints why there is none and returns the exit code instead.
fn fetchQuery(allocator: std.mem.Allocator, globals: args.Globals, stderr: *std.Io.Writer, color: format.Color, spec: QuerySpec) union(enum) { payload: shared.Response, exit: ExitCode } {
    const command = queryCommand(spec) catch return .{ .exit = .client_error };
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .{ .exit = .connection_failed };
    };
    defer client.close();
    const response = client.sendCommand(command) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .{ .exit = .connection_failed };
    };
    switch (response) {
        .ok => return .{ .payload = response },
        .err => |e| {
            const unsupported = e.code == 400 and std.mem.eql(u8, e.message, "unknown query kind");
            format.formatError(stderr, e.code, if (unsupported) unsupported_command else e.message, globals.output, color) catch {};
            if (spec.cursor != null and std.mem.indexOf(u8, e.message, "cursor") != null) stderr.writeAll("run the command again without --cursor\n") catch {};
            response.deinit(allocator);
            return .{ .exit = .daemon_error };
        },
    }
}

fn doActivity(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: args.Command.ActivityArgs) ExitCode {
    if (request.list) |list| {
        const spec: QuerySpec = .{ .limit = request.limit, .cursor = request.cursor, .kind = switch (list) {
            .offenders => "activity_offenders",
            .candidates => "activity_candidates",
        } };
        return switch (list) {
            .offenders => doQuery(allocator, globals, stdout, stderr, color, spec, format.formatActivityOffenders),
            .candidates => doQuery(allocator, globals, stdout, stderr, color, spec, format.formatActivityCandidates),
        };
    }
    if (globals.output != .table) return doQuery(allocator, globals, stdout, stderr, color, .{ .kind = "activity" }, format.formatActivityWindows);
    const windows = switch (fetchQuery(allocator, globals, stderr, color, .{ .kind = "activity" })) {
        .payload => |response| response,
        .exit => |code| return code,
    };
    defer windows.deinit(allocator);
    const offenders = switch (fetchQuery(allocator, globals, stderr, color, .{ .kind = "activity_offenders", .limit = format.activity_section_rows })) {
        .payload => |response| response,
        .exit => |code| return code,
    };
    defer offenders.deinit(allocator);
    const candidates = switch (fetchQuery(allocator, globals, stderr, color, .{ .kind = "activity_candidates", .limit = format.activity_section_rows })) {
        .payload => |response| response,
        .exit => |code| return code,
    };
    defer candidates.deinit(allocator);
    format.formatActivity(allocator, stdout, .{ windows.ok.payload, offenders.ok.payload, candidates.ok.payload }, color) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e == error.BrokenPipe) return .success;
        stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
        return .client_error;
    };
    return .success;
}

fn doStanding(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: args.Command.StandingArgs) ExitCode {
    const origin: ?[]const u8 = if (request.origin) |value| @tagName(value) else null;
    const response = switch (fetchQuery(allocator, globals, stderr, color, .{ .kind = "standing", .origin = origin, .limit = request.limit, .cursor = request.cursor })) {
        .payload => |reply| reply,
        .exit => |code| return code,
    };
    defer response.deinit(allocator);
    format.formatStanding(allocator, stdout, response.ok.payload, globals.output, color, .{ .origin = origin, .limit = request.limit }) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e == error.BrokenPipe) return .success;
        stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
        return .client_error;
    };
    return .success;
}

// Does:  Reads the count of standing entries from status for the last line of the list table; null when the daemon reports none.
fn readStandingEntries(allocator: std.mem.Allocator, globals: args.Globals, stderr: *std.Io.Writer, color: format.Color) union(enum) { entries: ?u64, exit: ExitCode } {
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .{ .exit = .connection_failed };
    };
    defer client.close();
    const response = client.sendCommand(.{ .status = {} }) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .{ .exit = .connection_failed };
    };
    defer response.deinit(allocator);
    const payload = switch (response) {
        .ok => |ok| ok.payload,
        .err => |e| {
            format.formatError(stderr, e.code, e.message, globals.output, color) catch {};
            return .{ .exit = .daemon_error };
        },
    };
    const Head = struct { standing: ?struct { entries: ?u64 = null } = null };
    const head = std.json.parseFromSlice(Head, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        stderr.writeAll("error: malformed status response from daemon\n") catch {};
        return .{ .exit = .daemon_error };
    };
    defer head.deinit();
    const standing = head.value.standing orelse return .{ .entries = null };
    return .{ .entries = standing.entries };
}

const max_continuity_pages: usize = 512;
const continuity_page_limit: u32 = 256;
const continuity_unsupported = "daemon does not support continuity events; upgrade and restart the fail2zig daemon";

const ContinuityPage = struct {
    items: []const format.LossEvent = &.{},
    next_cursor: ?[]const u8 = null,
};

const ContinuityResult = struct { report: format.LossReport, exit: ExitCode };

fn continuityUnavailable(arena: std.mem.Allocator, exit: ExitCode, message: []const u8) ContinuityResult {
    return .{ .report = .{ .unavailable = arena.dupe(u8, message) catch "out of memory" }, .exit = exit };
}

fn doStatusDetails(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color) ExitCode {
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    const resp = client.sendCommand(.{ .status = {} }) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        client.close();
        return .connection_failed;
    };
    client.close();
    defer resp.deinit(allocator);
    const payload = switch (resp) {
        .ok => |ok| ok.payload,
        .err => |e| {
            format.formatError(stderr, e.code, e.message, globals.output, color) catch {};
            return .daemon_error;
        },
    };

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const result = pageContinuity(allocator, arena.allocator(), globals);
    format.formatStatusWithLoss(allocator, stdout, payload, globals.output, color, result.report) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e == error.BrokenPipe) return .success;
        stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
        return .client_error;
    };
    return result.exit;
}

fn pageContinuity(allocator: std.mem.Allocator, arena: std.mem.Allocator, globals: args.Globals) ContinuityResult {
    var events: std.ArrayListUnmanaged(format.LossEvent) = .empty;
    var cursor: ?[]const u8 = null;
    var pages: usize = 0;
    while (pages < max_continuity_pages) : (pages += 1) {
        var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&body_bytes);
        std.json.Stringify.value(.{ .schema_version = @as(u32, 1), .kind = "continuity", .limit = continuity_page_limit, .cursor = cursor }, .{ .emit_null_optional_fields = false }, &stream) catch
            return continuityUnavailable(arena, .client_error, "could not encode the continuity request");
        const body = shared.Command.Body.init(stream.buffered()) catch
            return continuityUnavailable(arena, .client_error, "could not encode the continuity request");

        var diag: socket.DiagBuf = .{};
        var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch
            return continuityUnavailable(arena, .connection_failed, diag.message());
        const resp = client.sendCommand(.{ .query_v1 = body }) catch {
            const failed = continuityUnavailable(arena, .connection_failed, client.errorMessage());
            client.close();
            return failed;
        };
        client.close();
        defer resp.deinit(allocator);

        const payload = switch (resp) {
            .ok => |ok| ok.payload,
            .err => |e| {
                const unsupported = e.code == 400 and std.mem.eql(u8, e.message, "unknown query kind");
                return continuityUnavailable(arena, .daemon_error, if (unsupported) continuity_unsupported else e.message);
            },
        };
        const page = std.json.parseFromSliceLeaky(ContinuityPage, arena, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch
            return continuityUnavailable(arena, .daemon_error, "malformed continuity response from daemon");
        events.appendSlice(arena, page.items) catch return continuityUnavailable(arena, .client_error, "out of memory");
        cursor = page.next_cursor orelse return .{ .report = .{ .events = events.items }, .exit = .success };
    }
    return continuityUnavailable(arena, .daemon_error, "continuity events exceed 512 pages");
}

const max_list_pages: usize = 512;
const list_page_limit: u32 = 256;
const max_list_payload_bytes: usize = 64 * 1024 * 1024;

const ListScopeView = struct {
    address: ?[]const u8 = null,
    prefix: ?u8 = null,
    subject_kind: ?[]const u8 = null,
};

const ListScopeItem = struct {
    jail: ?[]const u8 = null,
    scope: ?ListScopeView = null,
    lease: ?[]const u8 = null,
    deadline_us: ?i64 = null,
    confirmed: ?bool = null,
    ban_count: ?u32 = null,
    origin: ?[]const u8 = null,
    expired: ?bool = null,
    matches: ?[]const []const u8 = null,
    id: ?[]const u8 = null,
    strike: ?u8 = null,
    held: ?[]const u8 = null,
};

const ListScopePage = struct {
    generation: ?[]const u8 = null,
    items: []const ListScopeItem = &.{},
    next_cursor: ?[]const u8 = null,
};

fn doList(allocator: std.mem.Allocator, globals: args.Globals, jail: ?[]const u8, origin_filter: ?shared.types.Origin, details: bool, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, comptime formatter: anytype) ExitCode {
    // Why: The table ends with the standing count, which the active list does not carry, so status is read once before the walk.
    const standing_entries: ?u64 = if (globals.output == .table) switch (readStandingEntries(allocator, globals, stderr, color)) {
        .entries => |count| count,
        .exit => |code| return code,
    } else null;
    var page_arena = std.heap.ArenaAllocator.init(allocator);
    defer page_arena.deinit();
    var payload: std.ArrayListUnmanaged(u8) = .empty;
    defer payload.deinit(allocator);
    payload.append(allocator, '[') catch return walkOutOfMemory(stderr);
    var cursor_buffer: [128]u8 = undefined;
    var generation_buffer: [64]u8 = undefined;
    var generation_len: usize = 0;
    var cursor: ?[]const u8 = null;
    var first_entry = true;
    const now_us = shared.clock.microTimestamp();
    const page_limit = if (details) @as(u32, 64) else list_page_limit;
    // Why: Detail pages hold fewer rows, so the page bound grows in proportion and the row ceiling stays the same.
    const page_bound = max_list_pages * (list_page_limit / page_limit);
    var pages: usize = 0;
    while (pages < page_bound) : (pages += 1) {
        _ = page_arena.reset(.retain_capacity);
        const arena = page_arena.allocator();
        var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&body_bytes);
        std.json.Stringify.value(
            .{ .schema_version = @as(u32, 1), .kind = "scopes", .jail = jail, .limit = page_limit, .cursor = cursor, .details = @as(?bool, if (details) true else null) },
            .{ .emit_null_optional_fields = false },
            &stream,
        ) catch return .client_error;
        const body = shared.Command.Body.init(stream.buffered()) catch return .client_error;

        var diag: socket.DiagBuf = .{};
        var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
            stderr.print("error: {s}\n", .{diag.message()}) catch {};
            return .connection_failed;
        };
        const resp = client.sendCommand(.{ .query_v1 = body }) catch {
            stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
            client.close();
            return .connection_failed;
        };
        client.close();
        defer resp.deinit(allocator);
        const page_payload = switch (resp) {
            .ok => |ok| ok.payload,
            .err => |e| {
                if (pages == 0) {
                    if (e.code == 404 and std.mem.eql(u8, e.message, "unknown jail") and globals.output == .table) if (jail) |name| {
                        format.formatUnknownJail(stderr, name, globals.output, color) catch {};
                        return .daemon_error;
                    };
                    format.formatError(stderr, e.code, e.message, globals.output, color) catch {};
                } else {
                    stderr.print(
                        "error: list stopped at page {d}: {s} (code {d}){s}\n",
                        .{ pages + 1, e.message, e.code, if (e.code == 409) "; the ban set changed during the walk, rerun the command" else "" },
                    ) catch {};
                }
                return .daemon_error;
            },
        };
        const page = std.json.parseFromSliceLeaky(ListScopePage, arena, page_payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
            stderr.print("error: malformed scopes response from daemon at page {d}\n", .{pages + 1}) catch {};
            return .daemon_error;
        };
        const page_generation = page.generation orelse "";
        if (pages == 0) {
            if (page_generation.len > generation_buffer.len) {
                stderr.writeAll("error: daemon returned an oversized generation\n") catch {};
                return .daemon_error;
            }
            @memcpy(generation_buffer[0..page_generation.len], page_generation);
            generation_len = page_generation.len;
        } else if (!std.mem.eql(u8, generation_buffer[0..generation_len], page_generation)) {
            stderr.print("error: list stopped at page {d}: the daemon generation changed during the walk (restart or configuration change), rerun the command\n", .{pages + 1}) catch {};
            return .daemon_error;
        }
        {
            var payload_writer: std.Io.Writer.Allocating = .fromArrayList(allocator, &payload);
            defer payload = payload_writer.toArrayList();
            const writer = &payload_writer.writer;
            for (page.items) |item| {
                const scope = item.scope orelse continue;
                const address = scope.address orelse continue;
                if (origin_filter) |wanted| {
                    const origin = item.origin orelse continue;
                    if (!std.mem.eql(u8, origin, @tagName(wanted))) continue;
                }
                const expired = item.expired orelse false;
                const permanent = if (item.lease) |lease| std.mem.eql(u8, lease, "permanent") else false;
                if (!permanent and !expired) if (item.deadline_us) |deadline| if (deadline <= now_us) continue;
                var subject_buffer: [64]u8 = undefined;
                const network = if (scope.subject_kind) |kind| std.mem.eql(u8, kind, "network") else false;
                const subject = (if (network)
                    std.fmt.bufPrint(&subject_buffer, "{s}/{d}", .{ address, scope.prefix orelse 0 })
                else
                    std.fmt.bufPrint(&subject_buffer, "{s}", .{address})) catch continue;
                const expiry_us: ?i64 = if (permanent) null else item.deadline_us;
                if (!first_entry) writer.writeByte(',') catch return walkOutOfMemory(stderr);
                first_entry = false;
                const entry = .{
                    .ip = subject,
                    .jail = item.jail,
                    .origin = item.origin,
                    .expired = expired,
                    .expiry_us = expiry_us,
                    .ban_expiry = if (expiry_us) |value| @divFloor(value, 1_000_000) else null,
                    .permanent = permanent,
                    .ban_count = item.ban_count,
                    .enforced = item.confirmed,
                    .confirmed = item.confirmed,
                    .id = item.id,
                    .strike = item.strike,
                    .held = item.held,
                };
                if (details) {
                    var json: std.json.Stringify = .{ .writer = writer, .options = .{} };
                    json.beginObject() catch return walkOutOfMemory(stderr);
                    inline for (@typeInfo(@TypeOf(entry)).@"struct".field_names) |field_name| {
                        json.objectField(field_name) catch return walkOutOfMemory(stderr);
                        json.write(@field(entry, field_name)) catch return walkOutOfMemory(stderr);
                    }
                    json.objectField("matches") catch return walkOutOfMemory(stderr);
                    json.write(item.matches orelse &.{}) catch return walkOutOfMemory(stderr);
                    json.endObject() catch return walkOutOfMemory(stderr);
                } else std.json.Stringify.value(entry, .{}, writer) catch return walkOutOfMemory(stderr);
                if (payload_writer.written().len > max_list_payload_bytes) {
                    stderr.writeAll("error: list exceeds its 64 MiB client bound; narrow it with --jail or --origin\n") catch {};
                    return .client_error;
                }
            }
        }
        const next = page.next_cursor orelse {
            payload.append(allocator, ']') catch return walkOutOfMemory(stderr);
            formatter(allocator, stdout, payload.items, globals.output, color) catch |format_err| {
                const e = outputError(format_err, stdout);
                if (e == error.BrokenPipe) return .success;
                stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
                return .client_error;
            };
            if (standing_entries) |count| if (count > 0) {
                var count_buffer: [32]u8 = undefined;
                stdout.print("Standing entries: {s}. See: fail2zig standing\n", .{format.formatGrouped(&count_buffer, count)}) catch |write_err| {
                    const e = outputError(write_err, stdout);
                    if (e == error.BrokenPipe) return .success;
                    stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
                    return .client_error;
                };
            };
            return .success;
        };
        if (next.len > cursor_buffer.len) {
            stderr.print("error: list stopped at page {d}: daemon returned an oversized cursor\n", .{pages + 1}) catch {};
            return .daemon_error;
        }
        @memcpy(cursor_buffer[0..next.len], next);
        cursor = cursor_buffer[0..next.len];
    }
    stderr.print("error: list exceeds {d} pages; narrow it with --jail\n", .{page_bound}) catch {};
    return .client_error;
}

fn walkOutOfMemory(stderr: *std.Io.Writer) ExitCode {
    stderr.writeAll("error: out of memory while collecting bans\n") catch {};
    return .client_error;
}

fn doFirewallQuery(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, query: args.Command.FirewallArgs) ExitCode {
    var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    std.json.Stringify.value(
        .{ .schema_version = @as(u32, 1), .kind = "firewall", .limit = query.limit, .cursor = query.cursor },
        .{ .emit_null_optional_fields = false },
        &stream,
    ) catch return .client_error;
    const body = shared.Command.Body.init(stream.buffered()) catch return .client_error;

    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    defer client.close();
    const response = client.sendCommand(.{ .query_v1 = body }) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .connection_failed;
    };
    defer response.deinit(allocator);
    return renderFirewallResponse(allocator, response, globals.output, stdout, stderr, color, query.details);
}

fn renderFirewallResponse(allocator: std.mem.Allocator, response: shared.Response, output: format.OutputFormat, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, details: bool) ExitCode {
    if (response == .err and response.err.code == 400 and std.mem.indexOf(u8, response.err.message, "unknown query kind") != null) {
        format.formatError(stderr, response.err.code, "daemon does not support firewall inspection; upgrade and restart the fail2zig daemon", output, color) catch {};
        return .daemon_error;
    }
    if (details) return renderResponse(allocator, response, output, stdout, stderr, color, formatFirewallDetailsCmd);
    return renderResponse(allocator, response, output, stdout, stderr, color, format.formatFirewall);
}

pub const AdminSpec = struct {
    kind: []const u8,
    jail: ?[]const u8 = null,
    address: ?[]const u8 = null,
    prefix: ?u8 = null,
    duration_s: ?u64 = null,
    all: bool = false,
    unban: bool = false,
    run_id: ?[]const u8 = null,
    name: ?[]const u8 = null,
    entries: ?u64 = null,
    sha256: ?[]const u8 = null,
    allow_wide: ?bool = null,
    load_id: ?u64 = null,
    entries_sent: ?u64 = null,
    // Does:  The target named in the lines an unban, a history reset or a standing mutation prints; never sent.
    target: ?[]const u8 = null,
};

const StatusHead = struct { generation: []const u8 = "", mutation_revision: u64 = 0 };

pub const AdminSent = union(enum) {
    response: shared.Response,
    // Does:  The caller can exit without printing any further diagnostic.
    exit: ExitCode,
    // Does:  The caller's buffer holds the transport diagnostic so a list operation can give its own recovery advice.
    lost,
};

fn sendChange(client: *socket.SocketClient, comptime tag: shared.protocol.CommandId, body: shared.Command.Body, lost: *socket.DiagBuf, stderr: *std.Io.Writer, output: format.OutputFormat) AdminSent {
    var request_id: [shared.protocol.request_id_bytes]u8 = undefined;
    shared.runtime.io().random(&request_id);
    const cmd = @unionInit(shared.Command, @tagName(tag), .{ .request_id = request_id, .body = body });
    const resp = client.sendCommand(cmd) catch |failure| {
        if (failure == error.ReplyLost) {
            unknownOutcome(lost, request_id, client.errorMessage());
        } else lost.set("{s}", .{client.errorMessage()});
        return .lost;
    };
    // Why: A handler error can follow a committed change when rendering the reply fails.
    if (resp == .err and resp.err.code == 500) {
        defer resp.deinit(client.allocator);
        unknownOutcome(lost, request_id, resp.err.message);
        format.formatError(stderr, resp.err.code, lost.message(), output, .{ .enabled = false }) catch {};
        return .{ .exit = adminExit(resp) };
    }
    return .{ .response = resp };
}

fn unknownOutcome(diag: *socket.DiagBuf, id: [shared.protocol.request_id_bytes]u8, reason: []const u8) void {
    const text = "Outcome unknown. Check the daemon audit for request=";
    const advice = " and verify state before repeating. ";
    const hex = std.fmt.bytesToHex(id, .lower);
    const available = diag.buf.len - text.len - hex.len - advice.len;
    const detail = if (reason.len == 0) "No usable reply." else reason;
    diag.set(text ++ "{s}" ++ advice ++ "{s}", .{ &hex, detail[0..@min(available, detail.len)] });
}

// Does:  Reads the generation and mutation revision from status, then sends one admin_v1 request with its own fresh request id.
pub fn sendAdmin(allocator: std.mem.Allocator, globals: args.Globals, stderr: *std.Io.Writer, spec: AdminSpec, lost: *socket.DiagBuf) AdminSent {
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .{ .exit = .connection_failed };
    };
    defer client.close();
    // Why: The daemon refuses an admin request whose expected mutation revision is stale, so the current one is read first.
    const status_resp = client.sendCommand(.{ .status = {} }) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .{ .exit = .connection_failed };
    };
    defer status_resp.deinit(allocator);
    const head_json = switch (status_resp) {
        .ok => |o| o.payload,
        .err => |e| {
            format.formatError(stderr, e.code, e.message, globals.output, .{ .enabled = false }) catch {};
            return .{ .exit = .daemon_error };
        },
    };
    const head = std.json.parseFromSlice(StatusHead, allocator, head_json, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        stderr.writeAll("error: daemon status did not carry a generation\n") catch {};
        return .{ .exit = .client_error };
    };
    defer head.deinit();
    client.close();
    client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .{ .exit = .connection_failed };
    };
    var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    std.json.Stringify.value(
        .{
            .schema_version = @as(u32, 1),
            .kind = spec.kind,
            .jail = spec.jail,
            .address = spec.address,
            .prefix = spec.prefix,
            .duration_s = spec.duration_s,
            .all = spec.all,
            .unban = @as(?bool, if (spec.unban) true else null),
            .run_id = spec.run_id,
            .name = spec.name,
            .entries = spec.entries,
            .sha256 = spec.sha256,
            .allow_wide = spec.allow_wide,
            .load_id = spec.load_id,
            .entries_sent = spec.entries_sent,
            .expected_generation = head.value.generation,
            .expected_mutation_revision = head.value.mutation_revision,
        },
        .{ .emit_null_optional_fields = false },
        &stream,
    ) catch return .{ .exit = .client_error };
    const body = shared.Command.Body.init(stream.buffered()) catch return .{ .exit = .client_error };
    return sendChange(&client, .admin_v1, body, lost, stderr, globals.output);
}

pub fn doAdmin(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, spec: AdminSpec) ExitCode {
    var lost: socket.DiagBuf = .{};
    const resp = switch (sendAdmin(allocator, globals, stderr, spec, &lost)) {
        .response => |response| response,
        .exit => |code| return code,
        .lost => {
            stderr.print("error: {s}\n", .{lost.message()}) catch {};
            return .connection_failed;
        },
    };
    defer resp.deinit(allocator);
    if (std.mem.startsWith(u8, spec.kind, "ignore_")) return finishIgnoreAdmin(allocator, globals, stdout, stderr, resp);
    const payload: []const u8 = switch (resp) {
        .ok => |o| o.payload,
        .err => |e| e.message,
    };
    if (resp == .err and !isAdminOutcome(allocator, payload)) {
        const unsupported = resp.err.code == 400 and std.mem.eql(u8, payload, "unknown admin kind");
        format.formatError(stderr, resp.err.code, if (unsupported) unsupported_command else payload, globals.output, .{ .enabled = false }) catch {};
        return adminExit(resp);
    }
    const color = format.Color{ .enabled = format.shouldColor(globals.color) };
    writeAdminOutcome(allocator, stdout, payload, globals.output, color, spec) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e != error.BrokenPipe) stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
    };
    return adminExit(resp);
}

fn isAdminOutcome(allocator: std.mem.Allocator, payload: []const u8) bool {
    const parsed = std.json.parseFromSlice(AdminOutcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return false;
    parsed.deinit();
    return true;
}

fn adminExit(resp: shared.Response) ExitCode {
    return switch (resp) {
        .ok => .success,
        .err => |e| switch (shared.Response.exitClassForCode(e.code)) {
            .partial => .partial_effect,
            .uncertain => .uncertain_effect,
            else => .daemon_error,
        },
    };
}

const ignore_unsupported = "daemon does not support ignore commands; upgrade and restart the fail2zig daemon";

fn finishIgnoreAdmin(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, resp: shared.Response) ExitCode {
    const payload: []const u8 = switch (resp) {
        .ok => |o| o.payload,
        .err => |e| if (ignore_format.isIgnoreOutcome(allocator, e.message)) e.message else {
            const message = if (e.code == 400 and std.mem.eql(u8, e.message, "unknown admin kind")) ignore_unsupported else e.message;
            format.formatError(stderr, e.code, message, globals.output, .{ .enabled = false }) catch {};
            return adminExit(resp);
        },
    };
    format.formatIgnoreOutcome(allocator, stdout, payload, globals.output) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e != error.BrokenPipe) stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
    };
    return adminExit(resp);
}

fn doIgnore(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, ignore: args.Command.IgnoreArgs) ExitCode {
    if (ignore.jail) |name| _ = parseJailIdRequired(name, stderr) catch return .client_error;
    if (ignore.action == .list) return doIgnoreList(allocator, globals, stdout, stderr, color, ignore.jail);
    const jail = ignore.jail orelse {
        stderr.writeAll("error: ignore requires --jail <name>\n") catch {};
        return .client_error;
    };
    const address = ignore.address orelse {
        stderr.writeAll("error: ignore requires an address\n") catch {};
        return .client_error;
    };
    const entry = shared.types.IgnoreEntry.parse(address) catch {
        stderr.writeAll("error: invalid address for ignore\n") catch {};
        return .client_error;
    };
    var canonical_buffer: [shared.types.IgnoreEntry.max_text_bytes]u8 = undefined;
    const canonical = entry.canonical(&canonical_buffer);
    const slash = std.mem.indexOfScalar(u8, canonical, '/');
    return doAdmin(allocator, globals, stdout, stderr, .{
        .kind = if (ignore.action == .add) "ignore_add" else "ignore_remove",
        .jail = jail,
        .address = canonical[0 .. slash orelse canonical.len],
        .prefix = if (slash != null) entry.prefix else null,
        .duration_s = if (ignore.action == .add) ignore.for_s else null,
        .unban = ignore.unban,
    });
}

fn doIgnoreList(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, jail: ?[]const u8) ExitCode {
    var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    std.json.Stringify.value(.{ .schema_version = @as(u32, 1), .kind = "ignore", .jail = jail }, .{ .emit_null_optional_fields = false }, &stream) catch return .client_error;
    const body = shared.Command.Body.init(stream.buffered()) catch return .client_error;
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    defer client.close();
    const resp = client.sendCommand(.{ .query_v1 = body }) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .connection_failed;
    };
    defer resp.deinit(allocator);
    switch (resp) {
        .ok => |o| format.formatIgnoreList(allocator, stdout, o.payload, globals.output, color, jail) catch |format_err| {
            const e = outputError(format_err, stdout);
            if (e == error.BrokenPipe) return .success;
            stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
            return .client_error;
        },
        .err => |e| {
            if (e.code == 404 and std.mem.eql(u8, e.message, "unknown jail")) if (jail) |name| {
                format.formatUnknownJail(stderr, name, globals.output, color) catch {};
                return .daemon_error;
            };
            const message = if (e.code == 400 and std.mem.eql(u8, e.message, "unknown query kind")) ignore_unsupported else e.message;
            format.formatError(stderr, e.code, message, globals.output, color) catch {};
            return .daemon_error;
        },
    }
    return .success;
}

const AdminOutcome = struct {
    schema_version: u32 = 0,
    kind: []const u8 = "",
    outcome: []const u8 = "",
    generation: []const u8 = "",
    mutation_revision: u64 = 0,
    enforced: bool = false,
    reasons: []const []const u8 = &.{},
    warning: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    refusal: ?[]const u8 = null,
    strikes_cleared: ?bool = null,
    remaining: []const format.Record = &.{},
    remaining_total: ?u64 = null,
};

// Why: The keys an unban, a standing mutation or a history reset adds to an outcome, printed in plain output after the common keys.
const outcome_plain_keys = [_][]const u8{
    "refusal",  "changed",          "record",  "strikes_cleared", "released", "remaining", "remaining_total",
    "covering", "standing_entries", "ceiling", "ceiling_setting",
};

fn writeAdminOutcome(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color, spec: AdminSpec) !void {
    if (fmt == .json) {
        try writer.writeAll(payload);
        if (payload.len == 0 or payload[payload.len - 1] != '\n') try writer.writeAll("\n");
        return;
    }
    if (fmt == .table) if (std.meta.stringToEnum(format.StandingKind, spec.kind)) |kind| {
        if (try format.writeStandingOutcome(allocator, writer, payload, kind, spec.target orelse "", color, shared.clock.microTimestamp())) return;
    };
    const parsed = std.json.parseFromSlice(AdminOutcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        try writer.writeAll("outcome\tunparseable\n");
        try format.writeEscaped(writer, payload);
        try writer.writeAll("\n");
        return;
    };
    defer parsed.deinit();
    const outcome = parsed.value;
    try writeOutcomeLine(writer, "kind\t", outcome.kind);
    try writeOutcomeLine(writer, "outcome\t", outcome.outcome);
    try writer.print("enforced\t{}\n", .{outcome.enforced});
    try writeOutcomeLine(writer, "generation\t", outcome.generation);
    try writer.print("mutation_revision\t{d}\n", .{outcome.mutation_revision});
    if (outcome.request_id) |id| try writeOutcomeLine(writer, "request_id\t", id);
    for (outcome.reasons) |reason| try writeOutcomeLine(writer, "reason\t", reason);
    if (outcome.warning) |warning| try writeOutcomeLine(writer, if (fmt == .plain) "warning\t" else "warning: ", warning);
    if (fmt == .plain) {
        const value = try std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always });
        defer value.deinit();
        if (value.value != .object) return;
        for (outcome_plain_keys) |key| if (value.value.object.get(key)) |member| try format.plainValue(writer, key, member);
        return;
    }
    const target = spec.target orelse return;
    const applied = std.mem.eql(u8, outcome.outcome, "applied");
    const refusal = outcome.refusal orelse "";
    if (std.mem.eql(u8, spec.kind, "unban")) {
        if (std.mem.eql(u8, refusal, "standing_only")) {
            try writeRefusal(writer, color, "Not unbanned: ");
            try writer.print("{s} holds no active ban; it is a standing entry. To end that: fail2zig release {s}\n", .{ target, target });
        } else if (std.mem.eql(u8, refusal, "config_owned")) {
            try writeRefusal(writer, color, "Not unbanned: ");
            try writer.writeAll("banned by config: edit banip\n");
        }
        if (!applied) return;
        if (outcome.strikes_cleared == true) try writer.writeAll("Strikes cleared.\n");
        try format.writeStillBlocked(writer, outcome.remaining, outcome.remaining_total);
        return;
    }
    if (std.mem.eql(u8, spec.kind, "history_reset") and applied) {
        if (outcome.strikes_cleared) |cleared| {
            if (cleared) {
                try writer.print("Strikes for {s} cleared. Its records are kept.\n", .{target});
            } else {
                try writer.print("{s} had no strikes to clear. Its records are kept.\n", .{target});
            }
        }
        if (spec.jail != null) try writer.writeAll("note: strikes are counted per address, so --jail does not narrow the reset.\n");
    }
}

fn writeRefusal(writer: *std.Io.Writer, color: format.Color, words: []const u8) !void {
    try color.on(writer, format.Color.red);
    try writer.writeAll(words);
    try color.off(writer);
}

fn writeOutcomeLine(writer: *std.Io.Writer, label: []const u8, value: []const u8) !void {
    try writer.writeAll(label);
    try format.writeEscaped(writer, value);
    try writer.writeAll("\n");
}

fn doReload(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitCode {
    const body = shared.Command.Body.init("{\"schema_version\":1}") catch return .client_error;
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    defer client.close();
    const resp = switch (sendChange(&client, .reload_v1, body, &diag, stderr, globals.output)) {
        .response => |response| response,
        .exit => |code| return code,
        .lost => {
            stderr.print("error: {s}\n", .{diag.message()}) catch {};
            return .connection_failed;
        },
    };
    defer resp.deinit(allocator);
    const payload: []const u8 = switch (resp) {
        .ok => |o| o.payload,
        .err => |e| e.message,
    };
    if (resp == .err and !isReloadOutcome(allocator, payload)) {
        format.formatError(stderr, resp.err.code, payload, globals.output, .{ .enabled = false }) catch {};
        return adminExit(resp);
    }
    writeReloadOutcome(allocator, stdout, payload, globals.output) catch |format_err| {
        const e = outputError(format_err, stdout);
        if (e != error.BrokenPipe) stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
    };
    return adminExit(resp);
}

const ReloadOutcome = struct { schema_version: u32 = 0, outcome: []const u8 = "", generation: []const u8 = "", request_id: ?[]const u8 = null, reasons: []const []const u8 = &.{} };

fn isReloadOutcome(allocator: std.mem.Allocator, payload: []const u8) bool {
    const parsed = std.json.parseFromSlice(ReloadOutcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return false;
    parsed.deinit();
    return true;
}

fn writeReloadOutcome(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat) !void {
    if (fmt == .json) {
        try writer.writeAll(payload);
        if (payload.len == 0 or payload[payload.len - 1] != '\n') try writer.writeAll("\n");
        return;
    }
    const parsed = std.json.parseFromSlice(ReloadOutcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        try writer.print("outcome\tunparseable\n", .{});
        return;
    };
    defer parsed.deinit();
    try writeOutcomeLine(writer, "outcome\t", parsed.value.outcome);
    try writeOutcomeLine(writer, "generation\t", parsed.value.generation);
    if (parsed.value.request_id) |id| try writeOutcomeLine(writer, "request_id\t", id);
    for (parsed.value.reasons) |reason| try writeOutcomeLine(writer, "reason\t", reason);
}

fn doRequest(
    allocator: std.mem.Allocator,
    globals: args.Globals,
    cmd: shared.Command,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    color: format.Color,
    comptime formatter: anytype,
) ExitCode {
    return doRequestWithHint(allocator, globals, cmd, stdout, stderr, color, formatter, null);
}

fn doRequestWithHint(
    allocator: std.mem.Allocator,
    globals: args.Globals,
    cmd: shared.Command,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    color: format.Color,
    comptime formatter: anytype,
    unsupported_hint: ?[]const u8,
) ExitCode {
    var diag: socket.DiagBuf = .{};
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    defer client.close();

    const resp = client.sendCommand(cmd) catch {
        stderr.print("error: {s}\n", .{client.errorMessage()}) catch {};
        return .connection_failed;
    };
    defer resp.deinit(allocator);

    if (unsupported_hint) |hint| {
        if (resp == .err and resp.err.code == 400 and std.mem.eql(u8, resp.err.message, "unknown query kind")) {
            format.formatError(stderr, resp.err.code, hint, globals.output, color) catch {};
            return .daemon_error;
        }
    }
    return renderResponse(allocator, resp, globals.output, stdout, stderr, color, formatter);
}

fn renderResponse(
    allocator: std.mem.Allocator,
    resp: shared.Response,
    output: format.OutputFormat,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    color: format.Color,
    comptime formatter: anytype,
) ExitCode {
    switch (resp) {
        .ok => |o| {
            formatter(allocator, stdout, o.payload, output, color) catch |format_err| {
                const e = outputError(format_err, stdout);
                if (e == error.BrokenPipe) return .success;
                stderr.print("error: failed to format response: {s}\n", .{@errorName(e)}) catch {};
                return .client_error;
            };
            return .success;
        },
        .err => |e| {
            format.formatError(stderr, e.code, e.message, output, color) catch {};
            return .daemon_error;
        },
    }
}

fn formatStatusCmd(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    payload: []const u8,
    fmt: format.OutputFormat,
    color: format.Color,
) !void {
    return format.formatStatus(allocator, writer, payload, fmt, color);
}

fn formatListCmd(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    payload: []const u8,
    fmt: format.OutputFormat,
    color: format.Color,
) !void {
    return format.formatList(allocator, writer, payload, fmt, color);
}

fn formatListDetailsCmd(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color) !void {
    return format.formatListDetailed(allocator, writer, payload, fmt, color);
}

fn formatSortedListCmd(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color) !void {
    const sorted = try list_order.sortPayload(allocator, payload);
    defer allocator.free(sorted);
    try format.formatList(allocator, writer, sorted, fmt, color);
}

fn formatSortedListDetailsCmd(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color) !void {
    const sorted = try list_order.sortPayload(allocator, payload);
    defer allocator.free(sorted);
    try format.formatListDetailed(allocator, writer, sorted, fmt, color);
}

fn formatJailsCmd(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    payload: []const u8,
    fmt: format.OutputFormat,
    color: format.Color,
) !void {
    return format.formatJails(allocator, writer, payload, fmt, color);
}

fn formatJailsDetailsCmd(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color) !void {
    return format.formatJailsDetailed(allocator, writer, payload, fmt, color);
}

fn formatFirewallDetailsCmd(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, fmt: format.OutputFormat, color: format.Color) !void {
    return format.formatFirewallDetailed(allocator, writer, payload, fmt, color);
}

fn doDiagClock(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: args.Command.DiagClockArgs) ExitCode {
    var body_bytes: [128]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    const written = switch (request) {
        .show => std.json.Stringify.value(.{ .op = "show" }, .{}, &stream),
        .rate => |value| std.json.Stringify.value(.{ .op = "rate", .rate = value }, .{}, &stream),
        .advance => |seconds| std.json.Stringify.value(.{ .op = "advance", .us = seconds * std.time.us_per_s }, .{}, &stream),
    };
    written catch return .client_error;
    const body = shared.Command.Body.init(stream.buffered()) catch return .client_error;
    return doRequest(allocator, globals, .{ .diag_v1 = body }, stdout, stderr, color, formatDiagClockCmd);
}

const DiagClockPayload = struct {
    mode: enum { real, accelerated, step },
    rate: u32,
    wall_us: i64,
    monotonic_ns: u64,
    real_wall_us: i64,
    regressions: u64,
};

fn formatDiagClockCmd(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    payload: []const u8,
    fmt: format.OutputFormat,
    _: format.Color,
) !void {
    const parsed = try std.json.parseFromSlice(DiagClockPayload, allocator, payload, .{});
    defer parsed.deinit();
    const clock = parsed.value;
    switch (fmt) {
        .json => try std.json.Stringify.value(clock, .{}, writer),
        .plain => try writer.print(
            "mode\t{s}\nrate\t{d}\nwall_us\t{d}\nreal_wall_us\t{d}\nmonotonic_ns\t{d}\nregressions\t{d}",
            .{ @tagName(clock.mode), clock.rate, clock.wall_us, clock.real_wall_us, clock.monotonic_ns, clock.regressions },
        ),
        .table => try writer.print(
            "Mode:          {s}\nRate:          {d}\nVirtual wall:  {d} us\nReal wall:     {d} us\nMonotonic:     {d} ns\nRegressions:   {d}",
            .{ @tagName(clock.mode), clock.rate, clock.wall_us, clock.real_wall_us, clock.monotonic_ns, clock.regressions },
        ),
    }
    try writer.writeByte('\n');
}

fn formatVersionCmd(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    payload: []const u8,
    fmt: format.OutputFormat,
    color: format.Color,
) !void {
    return format.formatVersion(allocator, writer, client_version, payload, fmt, color);
}

fn parseIp(s: []const u8, stderr: *std.Io.Writer) !shared.IpAddress {
    return shared.IpAddress.parse(s) catch {
        stderr.print(
            "error: Invalid IP address: '{s}'. Expected IPv4 (1.2.3.4) or IPv6 (::1).\n",
            .{s},
        ) catch {};
        return error.InvalidIp;
    };
}

fn parseJailId(opt: ?[]const u8, stderr: *std.Io.Writer) !?shared.JailId {
    const s = opt orelse return null;
    return try parseJailIdRequired(s, stderr);
}

fn parseJailIdRequired(s: []const u8, stderr: *std.Io.Writer) !shared.JailId {
    return shared.JailId.fromSlice(s) catch |e| {
        switch (e) {
            error.JailIdEmpty => stderr.writeAll("error: jail name cannot be empty\n") catch {},
            error.JailIdTooLong => stderr.print(
                "error: jail name too long (max 64 bytes): '{s}'\n",
                .{s},
            ) catch {},
        }
        return error.InvalidJail;
    };
}
