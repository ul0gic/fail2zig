// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Collects daemon, configuration, state, firewall, standing, memory, log and host diagnostics into one redacted JSON support bundle.
// Holds: A root run parses nothing as root, every string is redacted before it is written, and the named output appears only whole.

const std = @import("std");
const builtin = @import("builtin");
const shared = @import("shared");
const client = @import("cli");
const config_mod = @import("../config/config.zig");
const durable = @import("../store/store.zig");
const files = @import("../source/durable_file_source.zig");
const reload = @import("../runtime/reload.zig");
const ipc_auth = @import("../net/ipc_auth.zig");

pub const ExitClass = shared.ExitClass;
pub const default_config = "/etc/fail2zig/config.toml";
pub const bundle_schema: i64 = 1;
const default_log_lines: u16 = 200;
const max_log_lines: u16 = 2000;
const max_log_line_bytes = 1024;
const log_tail_bytes: u64 = 1024 * 1024;
const max_config_bytes = 16 * 1024 * 1024;
const max_pages: usize = 512;
const page_limit: u32 = 256;
const max_glob_matches = 4096;
// Why: A bundle holds at most 512 continuity pages and 6 other daemon replies of one IPC payload each, plus the log; 4x covers indenting.
const max_bundle_bytes: u64 = 4 * ((max_pages + 6) * @as(u64, shared.protocol.max_payload_size) + @as(u64, max_log_lines) * max_log_line_bytes);
// Why: An absolute path keeps a root caller's PATH from choosing the program; Debian's nftables package installs nft here.
const nft_path = "/usr/sbin/nft";
// Why: The shipped unit runs the daemon as User=fail2zig, and the installer creates that account and gives it the state directory.
const service_account = "fail2zig";

pub const Options = struct {
    config: []const u8 = default_config,
    socket: ?[]const u8 = null,
    out: ?[]const u8 = null,
    include_addresses: bool = false,
    log_lines: u16 = default_log_lines,
    timeout_ms: u64 = 5000,
};

pub fn run(allocator: std.mem.Allocator, args: []const []const u8, version: []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitClass {
    for (args) |arg| if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
        stdout.writeAll(usage_text) catch return .rejected;
        return .success;
    };
    const options = parseArgs(args, stderr) orelse return usage(stderr);
    var arena_state = std.heap.ArenaAllocator.init(allocator);
    defer arena_state.deinit();
    return execute(arena_state.allocator(), options, version, stdout, stderr);
}

fn parseArgs(args: []const []const u8, stderr: *std.Io.Writer) ?Options {
    var options: Options = .{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "--include-addresses")) {
            options.include_addresses = true;
            continue;
        }
        const Flag = enum { config, socket, out, log_lines, timeout };
        const flag: Flag = if (std.mem.eql(u8, arg, "--config")) .config else if (std.mem.eql(u8, arg, "--socket")) .socket else if (std.mem.eql(u8, arg, "--out")) .out else if (std.mem.eql(u8, arg, "--log-lines")) .log_lines else if (std.mem.eql(u8, arg, "--timeout")) .timeout else {
            stderr.print("support-bundle: unknown argument '{s}'\n", .{arg[0..@min(arg.len, 64)]}) catch {};
            return null;
        };
        i += 1;
        if (i >= args.len) return null;
        const value = args[i];
        switch (flag) {
            .config => options.config = value,
            .socket => options.socket = value,
            .out => options.out = value,
            .log_lines => {
                const lines = std.fmt.parseInt(u16, value, 10) catch return null;
                if (lines > max_log_lines) {
                    stderr.print("support-bundle: --log-lines must be 0..{d}\n", .{max_log_lines}) catch {};
                    return null;
                }
                options.log_lines = lines;
            },
            .timeout => options.timeout_ms = std.fmt.parseInt(u64, value, 10) catch return null,
        }
    }
    return options;
}

const usage_text = client.args.help_support_bundle;

fn usage(stderr: *std.Io.Writer) ExitClass {
    stderr.writeAll(usage_text) catch {};
    return .usage;
}

const Value = std.json.Value;
const ObjectMap = std.json.ObjectMap;

const Bundle = struct {
    arena: std.mem.Allocator,
    socket_path: []const u8,
    timeout_ms: u64,
    failures: std.ArrayListUnmanaged([]const u8) = .empty,

    fn failed(self: *Bundle, name: []const u8, message: []const u8) !Value {
        try self.failures.append(self.arena, try std.fmt.allocPrint(self.arena, "{s}: {s}", .{ name, message }));
        var object: ObjectMap = .empty;
        try object.put(self.arena, "error", .{ .string = message });
        return .{ .object = object };
    }
};

const Reply = union(enum) { value: Value, failed: []const u8 };

fn execute(arena: std.mem.Allocator, options: Options, version: []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) ExitClass {
    return collectAndWrite(arena, options, version, stdout, stderr) catch |err| {
        stderr.print("support-bundle: {s}\n", .{@errorName(err)}) catch {};
        return .rejected;
    };
}

fn collectAndWrite(arena: std.mem.Allocator, options: Options, version: []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !ExitClass {
    if (std.os.linux.geteuid() == 0) return collectAsAccount(arena, options, version, stdout, stderr);
    const collected = try collect(arena, options, version, null, stderr);
    if (!try emit(arena, try outPath(arena, options), collected, stdout, stderr)) return .rejected;
    return collected.finish(stderr);
}

// Does:  Runs a root invocation: reads the journal as root, then forks a child that drops to the service account to collect the rest.
// Holds: The root process reads no configuration, state or log file and parses nothing; it runs journalctl and copies the child's bytes.
fn collectAsAccount(arena: std.mem.Allocator, options: Options, version: []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !ExitClass {
    const account = std.process.getUserInfo(shared.runtime.io(), service_account) catch |err| {
        stderr.print("support-bundle: run as root, the bundle is collected as the {s} account, which cannot be found ({s}); run it as an account that can read the state file\n", .{ service_account, @errorName(err) }) catch {};
        return .rejected;
    };
    // Why: Choosing journal or file needs the configuration, which root does not parse, so root reads the journal whenever lines are asked.
    const journal: ?Journal = if (options.log_lines == 0) null else try readJournal(arena, options.log_lines);
    const out_path = try outPath(arena, options);
    // Why: Close-on-exec keeps the write end out of the programs the child runs, so the parent sees end of file when the child exits.
    const fds = try shared.sys.pipe2(.{ .CLOEXEC = true });
    const pid = shared.sys.fork() catch |err| {
        shared.sys.close(fds[0]);
        shared.sys.close(fds[1]);
        return err;
    };
    if (pid == 0) {
        shared.sys.close(fds[0]);
        std.process.exit(collectInChild(arena, options, version, account, journal, fds[1], stderr).code());
    }
    shared.sys.close(fds[1]);
    var collector: Collector = .{ .pid = pid, .fd = fds[0] };
    defer _ = collector.reap();
    const written = emit(arena, out_path, &collector, stdout, stderr) catch |err| {
        if (err != error.BundleTooLarge) return err;
        stderr.print("support-bundle: the collector sent more than {d} bytes, more than any bundle can hold; it was stopped and no complete bundle was written\n", .{max_bundle_bytes}) catch {};
        return .rejected;
    };
    if (!written) return .rejected;
    return collector.reap();
}

// Does:  Runs in the forked child: drops to the account, collects and redacts the bundle, and writes its bytes to the pipe at fd.
fn collectInChild(arena: std.mem.Allocator, options: Options, version: []const u8, account: std.process.UserInfo, journal: ?Journal, fd: std.posix.fd_t, stderr: *std.Io.Writer) ExitClass {
    dropTo(account) catch |err| {
        stderr.print("support-bundle: cannot drop to the {s} account: {s}\n", .{ service_account, @errorName(err) }) catch {};
        return .rejected;
    };
    const collected = collect(arena, options, version, journal, stderr) catch |err| {
        stderr.print("support-bundle: {s}\n", .{@errorName(err)}) catch {};
        return .rejected;
    };
    const io = shared.runtime.io();
    const pipe: std.Io.File = .{ .handle = fd, .flags = .{ .nonblocking = false } };
    defer pipe.close(io);
    client.exclusive_file.writeContent(io, pipe, collected) catch |err| {
        stderr.print("support-bundle: {s}\n", .{@errorName(err)}) catch {};
        return .rejected;
    };
    return collected.finish(stderr);
}

// Does:  Moves the process to the account's uid and gid for good, and fails unless root can no longer be regained.
fn dropTo(account: std.process.UserInfo) !void {
    const linux = std.os.linux;
    const errno = shared.sys.linuxErrno;
    const no_groups = [0]linux.gid_t{};
    // Why: These are per-thread kernel calls (setresuid(2)), and after fork(2) the child has one thread, so they cover the whole process.
    if (errno(linux.setgroups(0, &no_groups)) != .SUCCESS) return error.ClearGroupsFailed;
    // Why: setgroups(2) and setresgid(2) need CAP_SETGID, which leaving uid 0 clears (capabilities(7)), so groups and gid change first.
    if (errno(linux.setresgid(account.gid, account.gid, account.gid)) != .SUCCESS) return error.SetGidFailed;
    if (errno(linux.setresuid(account.uid, account.uid, account.uid)) != .SUCCESS) return error.SetUidFailed;
    // Why: With real, effective and saved uid all changed no root uid is left to return to, so setuid(2) to 0 must fail with EPERM.
    if (errno(linux.setuid(0)) == .SUCCESS) return error.RootRegained;
    var real: linux.uid_t = undefined;
    var effective: linux.uid_t = undefined;
    var saved: linux.uid_t = undefined;
    if (errno(linux.getresuid(&real, &effective, &saved)) != .SUCCESS) return error.UidUnreadable;
    if (real != account.uid or effective != account.uid or saved != account.uid) return error.UidNotDropped;
}

// Does:  Streams the child's bundle bytes, then reaps it; a child past the cap is killed, or one not exiting success or partial fails it.
const Collector = struct {
    pid: std.posix.pid_t,
    fd: ?std.posix.fd_t,
    status: ?u32 = null,

    pub fn writeTo(self: *Collector, writer: *std.Io.Writer) !void {
        var buffer: [4096]u8 = undefined;
        const file: std.Io.File = .{ .handle = self.fd.?, .flags = .{ .nonblocking = false } };
        var reader = file.readerStreaming(shared.runtime.io(), &buffer);
        var room: u64 = max_bundle_bytes + 1;
        while (room != 0) room -= reader.interface.stream(writer, .limited64(room)) catch |err| switch (err) {
            error.EndOfStream => break,
            else => |e| return e,
        };
        if (room == 0) {
            try std.posix.kill(self.pid, std.posix.SIG.KILL);
            _ = self.reap();
            return error.BundleTooLarge;
        }
        const class = self.reap();
        if (class != .success and class != .partial) return error.CollectorFailed;
    }

    // Why: Closing the read end first stops a child still writing (EPIPE, pipe(7)), so the wait cannot block on a full pipe.
    fn reap(self: *Collector) ExitClass {
        if (self.fd) |fd| {
            shared.sys.close(fd);
            self.fd = null;
        }
        const status = self.status orelse shared.sys.waitpid(self.pid, 0).status;
        self.status = status;
        if (!std.posix.W.IFEXITED(status)) return .rejected;
        return std.enums.fromInt(ExitClass, std.posix.W.EXITSTATUS(status)) orelse .rejected;
    }
};

const Collected = struct {
    tree: Value,
    failures: []const []const u8,

    pub fn writeTo(self: Collected, writer: *std.Io.Writer) !void {
        try std.json.Stringify.value(self.tree, .{ .whitespace = .indent_2 }, writer);
        try writer.writeByte('\n');
    }

    fn finish(self: Collected, stderr: *std.Io.Writer) ExitClass {
        for (self.failures) |message| stderr.print("support-bundle: incomplete section {s}\n", .{message}) catch {};
        return if (self.failures.len == 0) .success else .partial;
    }
};

fn outPath(arena: std.mem.Allocator, options: Options) ![]const u8 {
    return options.out orelse try std.fmt.allocPrint(arena, "fail2zig-support-{s}.json", .{try utcStamp(arena, shared.clock.timestamp(), .compact)});
}

// Does:  Writes the bundle to stdout when out_path is "-", or else to out_path and prints the path; false means stderr says why.
fn emit(arena: std.mem.Allocator, out_path: []const u8, content: anytype, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !bool {
    if (std.mem.eql(u8, out_path, "-")) {
        try stdout.flush();
        var buffer: [4096]u8 = undefined;
        var stdout_writer = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &buffer);
        try content.writeTo(&stdout_writer.interface);
        try stdout_writer.interface.flush();
        return true;
    }
    if (!try writeFile(arena, out_path, content, stderr)) return false;
    try stdout.print("{s}\n", .{out_path});
    return true;
}

// Does:  Collects every section and redacts the whole tree; journal is the root parent's journalctl read, or null to read it here.
fn collect(arena: std.mem.Allocator, options: Options, version: []const u8, journal: ?Journal, stderr: *std.Io.Writer) !Collected {
    const loaded: ?config_mod.Config = config_mod.Config.loadFile(arena, options.config) catch |err| blk: {
        stderr.print("support-bundle: config {s}: {s}; continuing with the daemon's view\n", .{ options.config, @errorName(err) }) catch {};
        break :blk null;
    };
    const socket_path = options.socket orelse if (loaded) |cfg| cfg.global.socket_path else client.socket.default_socket_path;
    var bundle = Bundle{ .arena = arena, .socket_path = socket_path, .timeout_ms = options.timeout_ms };

    var root: ObjectMap = .empty;
    try root.put(arena, "bundle_schema", .{ .integer = bundle_schema });
    try root.put(arena, "created_utc", .{ .string = try utcStamp(arena, shared.clock.timestamp(), .iso) });
    try root.put(arena, "addresses", .{ .string = if (options.include_addresses) "included" else "hashed_per_bundle" });
    try root.put(arena, "client", try clientSection(arena, version));

    var daemon: ObjectMap = .empty;
    try daemon.put(arena, "version", try section(&bundle, "daemon.version", request(&bundle, .{ .version = {} })));
    var status = request(&bundle, .{ .status = {} });
    const standing_status = takeStandingStatus(&status);
    try daemon.put(arena, "status", try section(&bundle, "daemon.status", status));
    try daemon.put(arena, "jails", try section(&bundle, "daemon.jails", request(&bundle, .{ .list_jails = {} })));
    const stats = request(&bundle, try queryCommand("stats", null));
    try daemon.put(arena, "continuity", try continuitySection(&bundle));
    const effective = request(&bundle, try queryCommand("config", null));
    try root.put(arena, "daemon", .{ .object = daemon });

    try root.put(arena, "config", try configSection(&bundle, options.config, loaded, effective));
    try root.put(arena, "state", try stateSection(&bundle, loaded));
    var standing_sets: ?Value = null;
    try root.put(arena, "kernel_readback", try readbackSection(&bundle, stats, &standing_sets));
    try root.put(arena, "standing", try standingSection(&bundle, standing_status, standing_sets));
    try root.put(arena, "memory", try memorySection(&bundle, loaded, status));
    try root.put(arena, "log", try logSection(&bundle, loaded, options.log_lines, journal));
    try root.put(arena, "host", try hostSection(&bundle));

    const uts = std.posix.uname();
    var redactor = Redactor{
        .include_addresses = options.include_addresses,
        .log_paths = try logPaths(arena, loaded, effective),
        .host_name = try arena.dupe(u8, std.mem.sliceTo(&uts.nodename, 0)),
    };
    // Why: A fresh key per bundle keeps an address's label from matching its label in any other bundle.
    shared.runtime.io().random(&redactor.key);
    var tree: Value = .{ .object = root };
    try redactor.value(arena, &tree);
    return .{ .tree = tree, .failures = bundle.failures.items };
}

// Does:  Writes the bundle to out_path through the client's exclusive writer; false means stderr says why.
fn writeFile(arena: std.mem.Allocator, out_path: []const u8, content: anytype, stderr: *std.Io.Writer) !bool {
    const failure = try client.exclusive_file.writeNew(arena, out_path, content) orelse return true;
    if (failure.cleanup) |err| stderr.print("support-bundle: cannot remove {s}: {s}\n", .{ failure.temp_path, @errorName(err) }) catch {};
    switch (failure.step) {
        .create => stderr.print("support-bundle: cannot create {s}: {s}\n", .{ failure.temp_path, @errorName(failure.err) }) catch {},
        .content => return failure.err,
        .rename => stderr.print("support-bundle: cannot create {s}: {s}\n", .{ out_path, @errorName(failure.err) }) catch {},
    }
    return false;
}

fn section(bundle: *Bundle, name: []const u8, reply: Reply) !Value {
    return switch (reply) {
        .value => |value| value,
        .failed => |message| bundle.failed(name, message),
    };
}

fn queryCommand(kind: []const u8, cursor: ?[]const u8) !shared.Command {
    var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
    var stream: std.Io.Writer = .fixed(&body_bytes);
    const limit: ?u32 = if (std.mem.eql(u8, kind, "continuity") or std.mem.eql(u8, kind, "firewall")) page_limit else null;
    try std.json.Stringify.value(.{ .schema_version = @as(u32, 1), .kind = kind, .limit = limit, .cursor = cursor }, .{ .emit_null_optional_fields = false }, &stream);
    return .{ .query_v1 = try shared.Command.Body.init(stream.buffered()) };
}

fn request(bundle: *Bundle, cmd: shared.Command) Reply {
    const arena = bundle.arena;
    var diag: client.socket.DiagBuf = .{};
    var connection = client.socket.connect(arena, bundle.socket_path, bundle.timeout_ms, &diag) catch
        return .{ .failed = arena.dupe(u8, diag.message()) catch "out of memory" };
    defer connection.close();
    const response = connection.sendCommand(cmd) catch
        return .{ .failed = arena.dupe(u8, connection.errorMessage()) catch "out of memory" };
    switch (response) {
        .ok => |ok| {
            const parsed = std.json.parseFromSliceLeaky(Value, arena, ok.payload, .{ .allocate = .alloc_always }) catch
                return .{ .failed = "malformed response from daemon" };
            return .{ .value = parsed };
        },
        .err => |e| return .{ .failed = std.fmt.allocPrint(arena, "daemon error {d}: {s}", .{ e.code, e.message }) catch "out of memory" },
    }
}

fn nextCursor(arena: std.mem.Allocator, page: Value) !?[]const u8 {
    if (page != .object) return error.MalformedPage;
    const next = page.object.get("next_cursor") orelse return null;
    return switch (next) {
        .null => null,
        .string => |text| try arena.dupe(u8, text),
        else => error.MalformedPage,
    };
}

fn pageItems(page: Value) ![]Value {
    if (page != .object) return error.MalformedPage;
    const items = page.object.get("items") orelse return error.MalformedPage;
    if (items != .array) return error.MalformedPage;
    return items.array.items;
}

fn continuitySection(bundle: *Bundle) !Value {
    var events = std.json.Array.init(bundle.arena);
    var cursor: ?[]const u8 = null;
    var pages: usize = 0;
    while (pages < max_pages) : (pages += 1) {
        const page = switch (request(bundle, try queryCommand("continuity", cursor))) {
            .value => |value| value,
            .failed => |message| return bundle.failed("daemon.continuity", message),
        };
        const items = pageItems(page) catch return bundle.failed("daemon.continuity", "malformed continuity page");
        try events.appendSlice(items);
        cursor = nextCursor(bundle.arena, page) catch return bundle.failed("daemon.continuity", "malformed continuity cursor");
        if (cursor == null) {
            var object: ObjectMap = .empty;
            try object.put(bundle.arena, "events", .{ .array = events });
            return .{ .object = object };
        }
    }
    return bundle.failed("daemon.continuity", "continuity events exceed 512 pages");
}

fn hexValue(arena: std.mem.Allocator, bytes: [32]u8) !Value {
    return .{ .string = try arena.dupe(u8, &std.fmt.bytesToHex(bytes, .lower)) };
}

fn configSection(bundle: *Bundle, path: []const u8, loaded: ?config_mod.Config, effective: Reply) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    try object.put(arena, "effective", try section(bundle, "config.effective", effective));
    var file_digest: ?[32]u8 = null;
    if (std.Io.Dir.cwd().readFileAlloc(shared.runtime.io(), path, arena, .limited(max_config_bytes + 1))) |bytes| {
        file_digest = reload.digestBytes(bytes);
        try object.put(arena, "file_sha256", try hexValue(arena, file_digest.?));
    } else |err| try object.put(arena, "file_sha256", try bundle.failed("config.file_sha256", if (err == error.StreamTooLong) "FileTooBig" else @errorName(err)));
    const cfg = loaded orelse {
        try object.put(arena, "loaded", try bundle.failed("config.loaded", "configuration file could not be loaded"));
        return .{ .object = object };
    };
    var store = durable.Store.openReadOnly(arena, cfg.global.state_file) catch |err| {
        try object.put(arena, "loaded", try bundle.failed("config.loaded", @errorName(err)));
        return .{ .object = object };
    };
    defer store.close();
    const head = store.latestConfigGeneration() catch |err| {
        try object.put(arena, "loaded", try bundle.failed("config.loaded", @errorName(err)));
        return .{ .object = object };
    };
    if (head) |generation| {
        var loaded_object: ObjectMap = .empty;
        try loaded_object.put(arena, "sha256", try hexValue(arena, generation.config_digest));
        try loaded_object.put(arena, "generation", try hexValue(arena, generation.generation));
        try loaded_object.put(arena, "published", .{ .bool = generation.published });
        try loaded_object.put(arena, "committed_us", .{ .integer = generation.committed_us });
        if (file_digest) |digest| try loaded_object.put(arena, "matches_file", .{ .bool = std.mem.eql(u8, &digest, &generation.config_digest) });
        try object.put(arena, "loaded", .{ .object = loaded_object });
    } else try object.put(arena, "loaded", .null);
    return .{ .object = object };
}

fn unsignedValue(arena: std.mem.Allocator, value: u64) !Value {
    if (std.math.cast(i64, value)) |fits| return .{ .integer = fits };
    return .{ .number_string = try std.fmt.allocPrint(arena, "{d}", .{value}) };
}

fn stateSection(bundle: *Bundle, loaded: ?config_mod.Config) !Value {
    const arena = bundle.arena;
    const cfg = loaded orelse return bundle.failed("state", "configuration file could not be loaded");
    var diagnostic: durable.OpenDiagnostic = .{};
    var store = durable.Store.openReadOnlyDetailed(arena, cfg.global.state_file, &diagnostic) catch |err| {
        const stage = if (diagnostic.stage) |stage| @tagName(stage) else "open";
        return bundle.failed("state", try std.fmt.allocPrint(arena, "{s} at {s}", .{ @errorName(err), stage }));
    };
    defer store.close();
    const footprint = store.footprint(arena) catch |err| return bundle.failed("state", @errorName(err));
    var object: ObjectMap = .empty;
    try object.put(arena, "schema_version", .{ .integer = store.schema_version });
    try object.put(arena, "page_size", try unsignedValue(arena, footprint.page_size));
    try object.put(arena, "page_count", try unsignedValue(arena, footprint.page_count));
    try object.put(arena, "freelist_count", try unsignedValue(arena, footprint.freelist_count));
    try object.put(arena, "file_bytes", try unsignedValue(arena, footprint.page_size * footprint.page_count));
    var tables = std.json.Array.init(arena);
    for (footprint.tables) |table| {
        var row: ObjectMap = .empty;
        try row.put(arena, "name", .{ .string = table.name });
        try row.put(arena, "rows", try unsignedValue(arena, table.rows));
        try row.put(arena, "bytes", try unsignedValue(arena, table.bytes));
        try tables.append(.{ .object = row });
    }
    try object.put(arena, "tables", .{ .array = tables });
    return .{ .object = object };
}

const StandingStatus = struct { standing: ?Value, records: ?Value };

// Does:  Moves the standing and records objects out of the status reply, so the standing section holds them and they appear once.
fn takeStandingStatus(status: *Reply) ?StandingStatus {
    switch (status.*) {
        .value => |*value| {
            if (value.* != .object) return null;
            return .{
                .standing = if (value.object.fetchOrderedRemove("standing")) |entry| entry.value else null,
                .records = if (value.object.fetchOrderedRemove("records")) |entry| entry.value else null,
            };
        },
        .failed => return null,
    }
}

// Why: A list's name says what the operator blocks and its SHA-256 names a published list, so a list appears only under its label.
fn standingSection(bundle: *Bundle, status: ?StandingStatus, standing_sets: ?Value) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    const rows = listRows(bundle);
    if (status) |moved| {
        if (moved.standing) |standing| try labelLoad(arena, standing, switch (rows) {
            .rows => |items| items,
            .failed => &.{},
        });
        try object.put(arena, "standing", moved.standing orelse try bundle.failed("standing.standing", "the daemon's status carries no standing object"));
        try object.put(arena, "records", moved.records orelse try bundle.failed("standing.records", "the daemon's status carries no records object"));
    } else {
        try object.put(arena, "standing", try bundle.failed("standing.standing", "daemon status unavailable"));
        try object.put(arena, "records", try bundle.failed("standing.records", "daemon status unavailable"));
    }
    try object.put(arena, "standing_sets", standing_sets orelse try bundle.failed("standing.standing_sets", "the firewall reply carries no standing sets"));
    try object.put(arena, "lists", switch (rows) {
        .rows => |items| try labelledLists(arena, items),
        .failed => |message| try bundle.failed("standing.lists", message),
    });
    return .{ .object = object };
}

const ListRow = struct { name: []const u8, object: ObjectMap };

// Does:  The rows of the blocklists reply in the daemon's order with their names, or why they could not be read.
fn listRows(bundle: *Bundle) union(enum) { rows: []const ListRow, failed: []const u8 } {
    const command = queryCommand("blocklists", null) catch return .{ .failed = "could not encode the blocklists request" };
    const reply = switch (request(bundle, command)) {
        .value => |value| value,
        .failed => |message| return .{ .failed = message },
    };
    const malformed = "malformed blocklists response from daemon";
    if (reply != .object) return .{ .failed = malformed };
    const items = switch (reply.object.get("items") orelse return .{ .failed = malformed }) {
        .array => |array| array.items,
        else => return .{ .failed = malformed },
    };
    const rows = bundle.arena.alloc(ListRow, items.len) catch return .{ .failed = "out of memory" };
    for (items, rows) |item, *row| {
        if (item != .object) return .{ .failed = malformed };
        const name = item.object.get("name") orelse return .{ .failed = malformed };
        if (name != .string) return .{ .failed = malformed };
        row.* = .{ .name = name.string, .object = item.object };
    }
    return .{ .rows = rows };
}

// Holds: Each list is keyed list-1, list-2 in reply order and keeps only its state, entries and loaded_us: no name and no SHA-256.
fn labelledLists(arena: std.mem.Allocator, rows: []const ListRow) !Value {
    var lists: ObjectMap = .empty;
    for (rows, 1..) |row, number| {
        var kept: ObjectMap = .empty;
        for ([_][]const u8{ "state", "entries", "loaded_us" }) |key| if (row.object.get(key)) |value| try kept.put(arena, key, value);
        try lists.put(arena, try std.fmt.allocPrint(arena, "list-{d}", .{number}), .{ .object = kept });
    }
    return .{ .object = lists };
}

// Does:  Replaces the list name in status's running load with that list's label, and drops it when no listed row matches.
fn labelLoad(arena: std.mem.Allocator, standing: Value, rows: []const ListRow) !void {
    if (standing != .object) return;
    const load = standing.object.getPtr("load") orelse return;
    if (load.* != .object) return;
    const name = load.object.get("name") orelse return;
    for (rows, 1..) |row, number| if (name == .string and std.mem.eql(u8, row.name, name.string)) {
        try load.object.put(arena, "name", .{ .string = try std.fmt.allocPrint(arena, "list-{d}", .{number}) });
        return;
    };
    _ = load.object.orderedRemove("name");
}

fn readbackSection(bundle: *Bundle, stats: Reply, standing_sets: *?Value) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    try object.put(arena, "stats", try section(bundle, "kernel_readback.stats", stats));
    var v4: u64 = 0;
    var v6: u64 = 0;
    var observation: Value = .null;
    var cursor: ?[]const u8 = null;
    var pages: usize = 0;
    while (pages < max_pages) : (pages += 1) {
        const page = switch (request(bundle, try queryCommand("firewall", cursor))) {
            .value => |value| value,
            .failed => |message| {
                try object.put(arena, "observation", try bundle.failed("kernel_readback.observation", message));
                return .{ .object = object };
            },
        };
        const items = pageItems(page) catch {
            try object.put(arena, "observation", try bundle.failed("kernel_readback.observation", "malformed firewall page"));
            return .{ .object = object };
        };
        for (items) |item| switch (familyOf(item)) {
            .v4 => v4 += 1,
            .v6 => v6 += 1,
            .unknown => {},
        };
        cursor = nextCursor(arena, page) catch {
            try object.put(arena, "observation", try bundle.failed("kernel_readback.observation", "malformed firewall cursor"));
            return .{ .object = object };
        };
        if (pages == 0) {
            observation = page;
            _ = observation.object.orderedRemove("items");
            _ = observation.object.orderedRemove("next_cursor");
            if (observation.object.fetchOrderedRemove("standing_sets")) |entry| standing_sets.* = entry.value;
        }
        if (cursor == null) {
            try object.put(arena, "observation", observation);
            var counts: ObjectMap = .empty;
            try counts.put(arena, "v4", try unsignedValue(arena, v4));
            try counts.put(arena, "v6", try unsignedValue(arena, v6));
            try object.put(arena, "sampled_elements_by_family", .{ .object = counts });
            return .{ .object = object };
        }
    }
    try object.put(arena, "observation", try bundle.failed("kernel_readback.observation", "firewall observation exceeds 512 pages"));
    return .{ .object = object };
}

fn familyOf(item: Value) enum { v4, v6, unknown } {
    if (item != .object) return .unknown;
    const scope = item.object.get("scope") orelse return .unknown;
    if (scope != .object) return .unknown;
    const family = scope.object.get("family") orelse return .unknown;
    if (family != .string) return .unknown;
    if (std.mem.eql(u8, family.string, "v4")) return .v4;
    if (std.mem.eql(u8, family.string, "v6")) return .v6;
    return .unknown;
}

fn daemonPid(bundle: *Bundle) !i32 {
    var diag: client.socket.DiagBuf = .{};
    var connection = client.socket.connect(bundle.arena, bundle.socket_path, bundle.timeout_ms, &diag) catch return error.DaemonUnreachable;
    defer connection.close();
    var cred: ipc_auth.PeerCred = undefined;
    var len: std.posix.socklen_t = @sizeOf(ipc_auth.PeerCred);
    const rc = std.os.linux.getsockopt(connection.fd, std.os.linux.SOL.SOCKET, std.os.linux.SO.PEERCRED, @ptrCast(&cred), &len);
    if (shared.sys.linuxErrno(rc) != .SUCCESS or len != @sizeOf(ipc_auth.PeerCred)) return error.PeerCredentialsUnavailable;
    if (cred.pid <= 0) return error.PeerOutsidePidNamespace;
    return cred.pid;
}

fn procFields(arena: std.mem.Allocator, path: []const u8, names: []const []const u8, object: *ObjectMap) !void {
    const bytes = std.Io.Dir.cwd().readFileAlloc(shared.runtime.io(), path, arena, .limited(64 * 1024 + 1)) catch |err| return if (err == error.StreamTooLong) error.FileTooBig else err;
    var lines = std.mem.splitScalar(u8, bytes, '\n');
    while (lines.next()) |line| {
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
        const key = line[0..colon];
        for (names) |name| if (std.mem.eql(u8, key, name)) {
            var words = std.mem.tokenizeAny(u8, line[colon + 1 ..], " \t");
            const number = words.next() orelse return error.MalformedProcFile;
            const amount = std.fmt.parseInt(u64, number, 10) catch return error.MalformedProcFile;
            const field_name = if (words.next()) |unit| if (std.mem.eql(u8, unit, "kB")) try std.fmt.allocPrint(arena, "{s}_kib", .{name}) else return error.MalformedProcFile else name;
            try object.put(arena, field_name, try unsignedValue(arena, amount));
        };
    }
}

fn memorySection(bundle: *Bundle, loaded: ?config_mod.Config, status: Reply) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    if (loaded) |cfg| {
        try object.put(arena, "native_memory_ceiling_mb", .{ .integer = cfg.global.native_memory_ceiling_mb });
        try object.put(arena, "native_fd_ceiling", .{ .integer = cfg.global.native_fd_ceiling });
    }
    if (status == .value and status.value == .object) if (status.value.object.get("memory_admission_bytes")) |planned| try object.put(arena, "memory_admission_bytes", planned);
    const pid = daemonPid(bundle) catch |err| {
        try object.put(arena, "daemon_process", try bundle.failed("memory.daemon_process", @errorName(err)));
        return .{ .object = object };
    };
    var process: ObjectMap = .empty;
    const path = try std.fmt.allocPrint(arena, "/proc/{d}/status", .{pid});
    procFields(arena, path, &.{ "VmRSS", "VmHWM", "VmSize", "Threads" }, &process) catch |err| {
        try object.put(arena, "daemon_process", try bundle.failed("memory.daemon_process", @errorName(err)));
        return .{ .object = object };
    };
    try object.put(arena, "daemon_process", .{ .object = process });
    return .{ .object = object };
}

// Does:  Recognises a warning or error line in either file log format, text or JSON, whatever log_format is set to now.
fn isLevelLine(arena: std.mem.Allocator, line: []const u8) !bool {
    if (std.mem.startsWith(u8, line, "warning:") or std.mem.startsWith(u8, line, "warning(") or
        std.mem.startsWith(u8, line, "error:") or std.mem.startsWith(u8, line, "error(")) return true;
    if (line[0] != '{') return false;
    // Why: A JSON log line carries std.log's level tag name (warn, err) in its level field, not the text form's warning or error.
    const fields = std.json.parseFromSliceLeaky(struct { level: []const u8 }, arena, line, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    return std.mem.eql(u8, fields.level, "warn") or std.mem.eql(u8, fields.level, "err");
}

fn keepLast(arena: std.mem.Allocator, bytes: []const u8, limit: u16, filter: bool, skip_first: bool) !Value {
    var lines = std.json.Array.init(arena);
    var split = std.mem.splitScalar(u8, bytes, '\n');
    if (skip_first) _ = split.next();
    var selected = std.ArrayListUnmanaged([]const u8).empty;
    while (split.next()) |line| {
        if (line.len == 0) continue;
        if (filter and !try isLevelLine(arena, line)) continue;
        try selected.append(arena, line[0..@min(line.len, max_log_line_bytes)]);
    }
    const start = selected.items.len -| limit;
    for (selected.items[start..]) |line| try lines.append(.{ .string = line });
    return .{ .array = lines };
}

const Journal = union(enum) { read: std.process.RunResult, failed: []const u8 };

fn readJournal(arena: std.mem.Allocator, limit: u16) !Journal {
    const lines_arg = try std.fmt.allocPrint(arena, "--lines={d}", .{limit});
    // Why: journalctl(1) --no-hostname drops the host name field that every short output line otherwise carries.
    const result = runCapped(
        arena,
        &.{ config_mod.journalctl_path, "--unit=fail2zig.service", "--priority=warning", lines_arg, "--output=short-iso", "--no-hostname", "--no-pager", "--quiet" },
        @as(usize, max_log_lines) * max_log_line_bytes * 2,
    ) catch |err| return .{ .failed = @errorName(err) };
    return .{ .read = result };
}

fn logSection(bundle: *Bundle, loaded: ?config_mod.Config, limit: u16, journal: ?Journal) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    const cfg = loaded orelse return bundle.failed("log", "configuration file could not be loaded");
    if (limit == 0) {
        try object.put(arena, "lines", .{ .array = std.json.Array.init(arena) });
        return .{ .object = object };
    }
    if (std.mem.eql(u8, cfg.global.log_target, "stderr")) {
        try object.put(arena, "source", .{ .string = "journal" });
        const result = switch (journal orelse try readJournal(arena, limit)) {
            .read => |read| read,
            .failed => |message| return bundle.failed("log", message),
        };
        if (result.term != .exited or result.term.exited != 0) {
            const reason = std.mem.trim(u8, result.stderr, &std.ascii.whitespace);
            const first = reason[0 .. std.mem.indexOfScalar(u8, reason, '\n') orelse reason.len];
            return bundle.failed("log", if (first.len == 0) "journalctl did not exit cleanly" else try std.fmt.allocPrint(arena, "journalctl: {s}", .{first}));
        }
        try object.put(arena, "lines", try keepLast(arena, result.stdout, limit, false, false));
        return .{ .object = object };
    }
    try object.put(arena, "source", .{ .string = "file" });
    const io = shared.runtime.io();
    const file = std.Io.Dir.openFileAbsolute(io, cfg.global.log_target, .{}) catch |err| return bundle.failed("log", @errorName(err));
    defer file.close(io);
    const size = file.length(io) catch |err| return bundle.failed("log", @errorName(err));
    const start = size -| log_tail_bytes;
    const buffer = try arena.alloc(u8, @intCast(size - start));
    const read = file.readPositionalAll(io, buffer, start) catch |err| return bundle.failed("log", @errorName(err));
    // Why: A tail read that starts past offset 0 begins mid-line, so its first partial line is dropped.
    try object.put(arena, "lines", try keepLast(arena, buffer[0..read], limit, true, start != 0));
    return .{ .object = object };
}

fn hostSection(bundle: *Bundle) !Value {
    const arena = bundle.arena;
    var object: ObjectMap = .empty;
    const uts = std.posix.uname();
    try object.put(arena, "kernel", .{ .string = try arena.dupe(u8, std.mem.sliceTo(&uts.release, 0)) });
    try object.put(arena, "machine", .{ .string = try arena.dupe(u8, std.mem.sliceTo(&uts.machine, 0)) });
    if (std.Thread.getCpuCount()) |count| {
        try object.put(arena, "cpus", try unsignedValue(arena, count));
    } else |err| try object.put(arena, "cpus", try bundle.failed("host.cpus", @errorName(err)));
    var memory: ObjectMap = .empty;
    if (procFields(arena, "/proc/meminfo", &.{ "MemTotal", "MemAvailable" }, &memory)) {
        try object.put(arena, "memory", .{ .object = memory });
    } else |err| try object.put(arena, "memory", try bundle.failed("host.memory", @errorName(err)));
    const nft = runCapped(arena, &.{ nft_path, "--version" }, 4096) catch |err| {
        // Why: A host that enforces through ipset or iptables has no nft, and the other diagnostics stand without it.
        const recorded: Value = if (err == error.FileNotFound) .{ .string = "not installed" } else try bundle.failed("host.nft", @errorName(err));
        try object.put(arena, "nft", recorded);
        return .{ .object = object };
    };
    if (nft.term != .exited or nft.term.exited != 0) {
        try object.put(arena, "nft", try bundle.failed("host.nft", "nft --version did not exit cleanly"));
    } else try object.put(arena, "nft", .{ .string = std.mem.trim(u8, nft.stdout, " \t\r\n") });
    return .{ .object = object };
}

// Does:  Runs argv with stdout and stderr captured, each capped at limit bytes, and names the stream that overflowed in its error.
fn runCapped(arena: std.mem.Allocator, argv: []const []const u8, limit: usize) !std.process.RunResult {
    const io = shared.runtime.io();
    var child = try std.process.spawn(io, .{ .argv = argv, .stdin = .ignore, .stdout = .pipe, .stderr = .pipe });
    defer child.kill(io);
    var streams: std.Io.File.MultiReader.Buffer(2) = undefined;
    var output: std.Io.File.MultiReader = undefined;
    output.init(arena, io, streams.toStreams(), &.{ child.stdout.?, child.stderr.? });
    defer output.deinit();
    while (output.fill(64, .none)) |_| {
        if (output.reader(0).buffered().len > limit) return error.StdoutStreamTooLong;
        if (output.reader(1).buffered().len > limit) return error.StderrStreamTooLong;
    } else |err| switch (err) {
        error.EndOfStream => {},
        else => |e| return e,
    }
    try output.checkAnyError();
    const term = try child.wait(io);
    return .{ .term = term, .stdout = try output.toOwnedSlice(0), .stderr = try output.toOwnedSlice(1) };
}

fn clientSection(arena: std.mem.Allocator, version: []const u8) !Value {
    var object: ObjectMap = .empty;
    try object.put(arena, "version", .{ .string = version });
    try object.put(arena, "target", .{ .string = try std.fmt.allocPrint(arena, "{s}-{s}-{s}", .{ @tagName(builtin.cpu.arch), @tagName(builtin.os.tag), @tagName(builtin.abi) }) });
    try object.put(arena, "optimize", .{ .string = @tagName(builtin.mode) });
    return .{ .object = object };
}

const StampStyle = enum { iso, compact };

fn utcStamp(arena: std.mem.Allocator, seconds: i64, style: StampStyle) ![]const u8 {
    const epoch = std.time.epoch.EpochSeconds{ .secs = std.math.cast(u64, seconds) orelse return error.ClockBeforeEpoch };
    const day = epoch.getEpochDay().calculateYearDay();
    const month = day.calculateMonthDay();
    const clock = epoch.getDaySeconds();
    const values = .{ day.year, month.month.numeric(), month.day_index + 1, clock.getHoursIntoDay(), clock.getMinutesIntoHour(), clock.getSecondsIntoMinute() };
    return switch (style) {
        .iso => std.fmt.allocPrint(arena, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", values),
        .compact => std.fmt.allocPrint(arena, "{d:0>4}{d:0>2}{d:0>2}T{d:0>2}{d:0>2}{d:0>2}Z", values),
    };
}

fn logPaths(arena: std.mem.Allocator, loaded: ?config_mod.Config, effective: Reply) ![]const []const u8 {
    var paths: std.ArrayListUnmanaged([]const u8) = .empty;
    if (loaded) |cfg| for (cfg.jails) |jail| for (jail.logpath) |pattern| try appendPattern(arena, &paths, pattern);
    if (effective == .value and effective.value == .object) if (effective.value.object.get("jails")) |jails| if (jails == .array) for (jails.array.items) |jail| {
        if (jail != .object) continue;
        const patterns = jail.object.get("logpath") orelse continue;
        if (patterns != .array) continue;
        for (patterns.array.items) |pattern| if (pattern == .string) try appendPattern(arena, &paths, pattern.string);
    };
    return paths.items;
}

fn appendPattern(arena: std.mem.Allocator, paths: *std.ArrayListUnmanaged([]const u8), pattern: []const u8) !void {
    try paths.append(arena, pattern);
    const expanded = files.expandGlob(arena, pattern, max_glob_matches) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return,
    };
    for (expanded) |path| try paths.append(arena, path);
}

const FieldKind = enum { text, path, address };

// Does:  Names the JSON fields whose whole value is a path or an address, so the redactor replaces it instead of scanning it as text.
fn fieldKind(name: []const u8) FieldKind {
    const path_fields = [_][]const u8{ "path", "logpath", "socket_path", "state_file", "timezone_root", "ignore_file" };
    const address_fields = [_][]const u8{ "address", "ignoreip", "dns_server", "metrics_bind" };
    for (path_fields) |field| if (std.mem.eql(u8, name, field)) return .path;
    for (address_fields) |field| if (std.mem.eql(u8, name, field)) return .address;
    return .text;
}

const AddressAt = struct { ip: shared.IpAddress, end: usize };

const Redactor = struct {
    key: [32]u8 = undefined,
    include_addresses: bool,
    log_paths: []const []const u8,
    host_name: []const u8,

    fn value(self: *const Redactor, arena: std.mem.Allocator, node: *Value) !void {
        try self.walk(arena, .text, node);
    }

    fn walk(self: *const Redactor, arena: std.mem.Allocator, kind: FieldKind, node: *Value) !void {
        switch (node.*) {
            .string => |original| node.* = .{ .string = switch (kind) {
                .text => try self.redactText(arena, original),
                .path => self.redactPath(original),
                .address => try self.redactAddress(arena, original),
            } },
            .array => |*array| for (array.items) |*item| try self.walk(arena, kind, item),
            .object => |*object| for (object.keys(), object.values()) |name, *item| try self.walk(arena, fieldKind(name), item),
            else => {},
        }
    }

    fn redactPath(self: *const Redactor, path: []const u8) []const u8 {
        if (path.len == 0) return path;
        for (self.log_paths) |log_path| if (std.mem.eql(u8, log_path, path)) return path;
        return "<path>";
    }

    // Does:  Labels a field value that is an address and turns any other non-empty value, such as a host name, into <host>.
    fn redactAddress(self: *const Redactor, arena: std.mem.Allocator, text: []const u8) ![]const u8 {
        const found = addressAt(text) orelse return if (text.len == 0) text else "<host>";
        return self.addressWord(arena, text, found);
    }

    fn isDelimiter(byte: u8) bool {
        return std.ascii.isWhitespace(byte) or std.mem.indexOfScalar(u8, "\"'`,;()[]{}<>=|@", byte) != null;
    }

    fn redactText(self: *const Redactor, arena: std.mem.Allocator, input: []const u8) ![]const u8 {
        var out: std.ArrayListUnmanaged(u8) = .empty;
        var i: usize = 0;
        while (i < input.len) {
            if (isDelimiter(input[i])) {
                try out.append(arena, input[i]);
                i += 1;
                continue;
            }
            const start = i;
            while (i < input.len and !isDelimiter(input[i])) i += 1;
            const word = input[start..i];
            try out.appendSlice(arena, try self.redactWord(arena, word) orelse word);
        }
        return out.items;
    }

    fn redactWord(self: *const Redactor, arena: std.mem.Allocator, word: []const u8) !?[]const u8 {
        if (word[0] == '/') {
            for (self.log_paths) |path| if (std.mem.eql(u8, path, word)) return null;
            return "<path>";
        }
        const core = std.mem.trimEnd(u8, word, ".,:");
        if (self.host_name.len != 0 and std.mem.eql(u8, core, self.host_name)) return try std.mem.concat(arena, u8, &.{ "<host>", word[core.len..] });
        const found = addressAt(word) orelse return null;
        return try self.addressWord(arena, word, found);
    }

    fn addressAt(word: []const u8) ?AddressAt {
        const end = if (shared.IpAddress.parse(word)) |_| word.len else |_| addressEnd(std.mem.trimEnd(u8, word, ".,:")) orelse return null;
        const ip = shared.IpAddress.parse(word[0..end]) catch return null;
        return .{ .ip = ip, .end = end };
    }

    fn addressWord(self: *const Redactor, arena: std.mem.Allocator, word: []const u8, found: AddressAt) ![]const u8 {
        if (self.include_addresses or found.ip.isUnenforceable()) return word;
        var label_buffer: [16]u8 = undefined;
        return std.mem.concat(arena, u8, &.{ self.label(found.ip, &label_buffer), word[found.end..] });
    }

    fn addressEnd(core: []const u8) ?usize {
        if (core.len == 0) return null;
        if (shared.IpAddress.parse(core)) |_| return core.len else |_| {}
        const split = std.mem.lastIndexOfScalar(u8, core, '/') orelse blk: {
            const colon = std.mem.indexOfScalar(u8, core, ':') orelse return null;
            // Why: An IPv6 address holds several colons, so only a lone colon can separate an address from a port.
            if (std.mem.lastIndexOfScalar(u8, core, ':') != colon) return null;
            break :blk colon;
        };
        const suffix = core[split + 1 ..];
        if (suffix.len == 0 or suffix.len > 5) return null;
        for (suffix) |byte| if (!std.ascii.isDigit(byte)) return null;
        return split;
    }

    fn label(self: *const Redactor, ip: shared.IpAddress, buffer: *[16]u8) []const u8 {
        var material: [17]u8 = undefined;
        const bytes: []const u8 = switch (ip) {
            .ipv4 => |bits| blk: {
                material[0] = 4;
                std.mem.writeInt(u32, material[1..5], bits, .big);
                break :blk material[0..5];
            },
            .ipv6 => |bits| blk: {
                material[0] = 6;
                std.mem.writeInt(u128, material[1..17], bits, .big);
                break :blk material[0..17];
            },
        };
        var mac: [std.crypto.auth.hmac.sha2.HmacSha256.mac_length]u8 = undefined;
        std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, bytes, &self.key);
        @memcpy(buffer[0..2], if (ip == .ipv4) "v4" else "v6");
        buffer[2] = '-';
        @memcpy(buffer[3..15], &std.fmt.bytesToHex(mac[0..6].*, .lower));
        return buffer[0..15];
    }
};
