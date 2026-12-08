// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Routes the one executable's arguments to the daemon, the administrative client or an offline tool, and starts the daemon.
// Holds: The daemon runs only after its configuration loads and validates, its paths do not collide and the socket directory exists.

const std = @import("std");
const linux = std.os.linux;

const shared = @import("shared");
const sys = shared.sys;
const build_options = @import("build_options");
const cli = @import("cli");

const log_level = @import("platform/log_level.zig");
pub const std_options: std.Options = .{ .log_level = .debug, .logFn = configuredLog };
pub const panic = std.debug.FullPanic(std.debug.defaultPanic);

fn configuredLog(comptime level: std.log.Level, comptime scope: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    if (!log_level.enabled(level)) return;
    @import("platform/log_target.zig").logFn(level, scope, format, args);
}

pub const event_loop_mod = @import("platform/event_loop.zig");
pub const firewall = @import("firewall/backend.zig");
pub const config_mod = @import("config/config.zig");
const migration_mod = @import("config/migration.zig");

pub const version = build_options.version;

pub const CliError = error{
    MissingValue,
    UnknownFlag,
    AllocFailure,
};

pub const CliAction = enum {
    run,
    print_version,
    print_help,
    test_config,
    validate_config,
    import_config,
};

pub const CliOptions = struct {
    action: CliAction = .run,
    config_path: []const u8 = "/etc/fail2zig/config.toml",
    import_path: ?[]const u8 = null,
    import_output: []const u8 = "/etc/fail2zig/config.toml",
    foreground: bool = true,
};

pub const EntryMode = enum { daemon, operator, migrate, rule_test, repair_source, support_bundle, upgrade_check };

const operator_words = [_][]const u8{ "status", "jails", "list", "ban", "unban", "reload", "version", "help", "completions", "config", "history", "jail", "firewall", "stats", "ignore", "diag" };
const operator_globals = [_][]const u8{ "--socket", "--output", "--no-color", "--timeout" };

pub fn classifyEntry(args: []const []const u8) EntryMode {
    if (args.len == 0) return .daemon;
    const first = args[0];
    if (std.mem.eql(u8, first, "migrate")) return .migrate;
    if (std.mem.eql(u8, first, "rule-test")) return .rule_test;
    if (std.mem.eql(u8, first, "repair-source")) return .repair_source;
    if (std.mem.eql(u8, first, "support-bundle")) return .support_bundle;
    if (std.mem.eql(u8, first, "upgrade-check")) return .upgrade_check;
    for (operator_words) |w| if (std.mem.eql(u8, first, w)) return .operator;
    if (first.len > 0 and first[0] != '-' and !std.mem.eql(u8, first, "daemon")) return .operator;
    for (operator_globals) |g| {
        if (std.mem.eql(u8, first, g)) return .operator;
        if (first.len > g.len and std.mem.startsWith(u8, first, g) and first[g.len] == '=') return .operator;
    }
    return .daemon;
}

// Does:  Reads the socket path from the default configuration file; null when --socket is given or that file cannot be loaded.
fn configuredSocket(arena: std.mem.Allocator, args: []const []const u8, stderr: *std.Io.Writer) ?[]const u8 {
    for (args) |a| if (std.mem.eql(u8, a, "--socket")) return null;
    const path = (CliOptions{}).config_path;
    log_level.set(.err);
    const cfg = config_mod.Config.loadFile(arena, path) catch |err| switch (err) {
        error.FileNotFound, error.AccessDenied => return null,
        else => {
            stderr.print("warning: config {s}: {s}; using the default socket (pass --socket)\n", .{ path, @errorName(err) }) catch {};
            return null;
        },
    };
    return cfg.global.socket_path;
}

pub fn exitClassForClient(code: cli.ExitCode) shared.ExitClass {
    return switch (code) {
        .success => .success,
        .daemon_error => .rejected,
        .client_error => .usage,
        .connection_failed => .unavailable,
        .partial_effect => .partial,
        .uncertain_effect => .uncertain,
    };
}

pub fn parseArgs(args: []const []const u8) CliError!CliOptions {
    var out: CliOptions = .{};
    var i: usize = 1;
    if (args.len > 1 and std.mem.eql(u8, args[1], "daemon")) i = 2;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--help") or std.mem.eql(u8, a, "-h")) {
            out.action = .print_help;
        } else if (std.mem.eql(u8, a, "--version") or std.mem.eql(u8, a, "-V")) {
            out.action = .print_version;
        } else if (std.mem.eql(u8, a, "--test-config")) {
            out.action = .test_config;
        } else if (std.mem.eql(u8, a, "--validate-config")) {
            out.action = .validate_config;
        } else if (std.mem.eql(u8, a, "--foreground")) {
            out.foreground = true;
        } else if (std.mem.eql(u8, a, "--config")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            out.config_path = args[i];
        } else if (std.mem.startsWith(u8, a, "--config=")) {
            out.config_path = a["--config=".len..];
        } else if (std.mem.eql(u8, a, "--import-config")) {
            if (i + 1 < args.len and !std.mem.startsWith(u8, args[i + 1], "--")) {
                i += 1;
                out.import_path = args[i];
            } else {
                out.import_path = "/etc/fail2ban";
            }
            out.action = .import_config;
        } else if (std.mem.startsWith(u8, a, "--import-config=")) {
            out.import_path = a["--import-config=".len..];
            out.action = .import_config;
        } else if (std.mem.eql(u8, a, "--import-output")) {
            i += 1;
            if (i >= args.len) return error.MissingValue;
            out.import_output = args[i];
        } else if (std.mem.startsWith(u8, a, "--import-output=")) {
            out.import_output = a["--import-output=".len..];
        } else {
            return error.UnknownFlag;
        }
    }
    return out;
}

fn printHelp(w: *std.Io.Writer) !void {
    try w.print(
        \\fail2zig {s} — modern intrusion prevention
        \\
        \\USAGE:
        \\  fail2zig [daemon] [OPTIONS]                 start the daemon (installed service entry)
        \\  fail2zig [GLOBALS] <command> [args]         administer a running daemon
        \\
        \\COMMANDS:
        \\  status                    Protection, storage and source health (--details)
        \\  stats                     Retained enforcement statistics snapshot
        \\  jails                     Configured jails with source health (--details)
        \\  list                      Active bans (--jail, --origin detection|manual|config)
        \\  ban <address|cidr>        Ban for 1 hour, or --duration up to 7 days (--jail <name> required)
        \\  unban <address|cidr>      End an address's active bans and clear its strikes (--jail)
        \\  ignore add|remove|list    Per-jail exclusions; ignore add --for <duration> sets an expiry
        \\  history                   Page through ended bans, newest first
        \\  history reset <address>   Clear an address's strikes; its records are kept
        \\  activity                  Bans placed per window, repeat offenders, promotion candidates
        \\  export --out <path>       Write every ban record as JSON Lines
        \\  firewall show|withdraw    Inspect owned kernel protection, or remove it until restart
        \\  jail <action> <name>      enable, disable, pause or resume a jail
        \\  reload                    Apply supported configuration changes live
        \\  config                    The daemon's effective configuration
        \\  version                   Client and daemon versions
        \\  completions <shell>       Shell completion script (bash|zsh|fish)
        \\  help [command]            Help for a command; <command> --help does the same
        \\
        \\OFFLINE TOOLS (no daemon needed):
        \\  rule-test                 Evaluate a log, one line or the journal against a rule
        \\  migrate <sub>             Inspect, plan and carry out a fail2ban migration
        \\  repair-source             Acknowledge a truncated or replaced file source
        \\  support-bundle            Write a redacted diagnostic bundle for a bug report
        \\  upgrade-check             Preview the upgrade of the configured state file
        \\
        \\GLOBALS (administration): --socket <path> --output table|json|plain --no-color --timeout <ms>
        \\
        \\OPTIONS:
        \\  --config <path>           Config file (default: /etc/fail2zig/config.toml)
        \\  --foreground              Run in foreground (only mode)
        \\  --test-config             Alias for --validate-config
        \\  --validate-config         Load + validate config, print result, exit
        \\  --import-config [<dir>]   Import fail2ban config (default: /etc/fail2ban)
        \\  --import-output <path>    Where to write imported config (default: /etc/fail2zig/config.toml)
        \\  --version, -V             Print version and exit
        \\  --help, -h                Print this help and exit
        \\
        \\EXIT CLASSES:
        \\  0   success
        \\  1   valid request rejected by the daemon or local operation (fail-closed startup,
        \\      zero enabled jails imported)
        \\  2   usage, argument, config parse/validation or import parse failure
        \\  3   daemon/transport unavailable
        \\  4   partial durable effect              5   uncertain durable effect
        \\
    , .{version});
}

pub fn runImport(
    heap: std.mem.Allocator,
    source: []const u8,
    output: []const u8,
    stderr: *std.Io.Writer,
) u8 {
    var arena = std.heap.ArenaAllocator.init(heap);
    defer arena.deinit();

    const report = migration_mod.importConfig(arena.allocator(), source, output) catch |err| {
        stderr.print("import: failed: {s}\n", .{@errorName(err)}) catch {};
        return 2;
    };
    migration_mod.printReport(report, stderr) catch {};
    if (report.jails_enabled == 0) return 1;
    return 0;
}

pub fn main(init: std.process.Init) !void {
    shared.runtime.set(init.io);
    const heap = init.gpa;

    const argv = try init.minimal.args.toSlice(init.arena.allocator());
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &.{});
    var stderr_writer = std.Io.File.stderr().writerStreaming(init.io, &.{});
    const stdout = &stdout_writer.interface;
    const stderr = &stderr_writer.interface;

    const rest: []const []const u8 = if (argv.len > 0) argv[1..] else argv;
    switch (classifyEntry(rest)) {
        .operator => {
            var arena = std.heap.ArenaAllocator.init(heap);
            const code = cli.run(heap, rest, configuredSocket(arena.allocator(), rest, stderr), stdout, stderr);
            std.process.exit(exitClassForClient(code).code());
        },
        .migrate => {
            var arena = std.heap.ArenaAllocator.init(heap);
            std.process.exit(@import("cli/migrate.zig").run(
                heap,
                rest[1..],
                version,
                configuredSocket(arena.allocator(), rest, stderr),
                stdout,
                stderr,
            ).code());
        },
        .rule_test => std.process.exit(@import("cli/rule_test.zig").run(heap, rest[1..], stdout, stderr).code()),
        .repair_source => std.process.exit(@import("cli/repair_source.zig").run(heap, rest[1..], stdout, stderr).code()),
        .support_bundle => std.process.exit(@import("cli/support_bundle.zig").run(heap, rest[1..], version, stdout, stderr).code()),
        .upgrade_check => std.process.exit((try @import("cli/upgrade_check.zig").run(heap, rest[1..], stdout, stderr)).code()),
        .daemon => {},
    }

    const opts = parseArgs(argv) catch |err| {
        switch (err) {
            error.MissingValue => try stderr.print("error: missing value for flag\n", .{}),
            error.UnknownFlag => try stderr.print("error: unknown flag or command (use --help)\n", .{}),
            error.AllocFailure => try stderr.print("error: allocation failure\n", .{}),
        }
        std.process.exit(shared.ExitClass.usage.code());
    };

    switch (opts.action) {
        .print_version => {
            try stdout.print("fail2zig {s}\n", .{version});
            return;
        },
        .print_help => {
            try printHelp(stdout);
            return;
        },
        .import_config => {
            const source = opts.import_path orelse "/etc/fail2ban";
            const rc = runImport(heap, source, opts.import_output, stderr);
            std.process.exit(rc);
        },
        .test_config, .validate_config, .run => {},
    }

    var cfg_arena = std.heap.ArenaAllocator.init(heap);
    defer cfg_arena.deinit();
    var cfg_diag: config_mod.Diagnostic = .{};
    var cfg = config_mod.Config.loadFileDiag(cfg_arena.allocator(), opts.config_path, &cfg_diag) catch |err| {
        try printConfigLoadError(stderr, opts.config_path, err, &cfg_diag);
        std.process.exit(shared.ExitClass.usage.code());
    };
    cfg.retained_capacity = cfg_arena.queryCapacity();

    if (cfg.legacy_banaction_used) std.log.warn("config: banaction is deprecated; use defaults/jail enforce; global.firewall selects the backend", .{});
    for (cfg.ignored) |setting| {
        const section = shared.types.fmtEscapes(setting.section);
        const key = shared.types.fmtEscapes(setting.key);
        if (setting.entry) |entry| {
            const value = shared.types.fmtEscapes(entry);
            const note = setting.note orelse "";
            if (std.mem.eql(u8, setting.key, "history_retention"))
                std.log.warn("config: {f}.{f}={f} {s}", .{ section, key, value, note })
            else
                std.log.warn("config: {f}.{f}: '{f}' {s}", .{ section, key, value, note });
        } else if (setting.note) |note| std.log.warn("config: {f}.{f} is ignored: {s}", .{ section, key, note }) else std.log.warn("config: {f}.{f} is ignored", .{ section, key });
    }

    const is_validate_only = opts.action == .test_config or opts.action == .validate_config;
    var validation_diag: config_mod.ValidationDiagnostic = .{};
    config_mod.validateDiag(&cfg, &validation_diag) catch |err| {
        var detail: [160]u8 = undefined;
        try stderr.print("config: validation failed: {s}; {s}\n", .{ @errorName(err), validation_diag.render(&detail) });
        std.process.exit(shared.ExitClass.usage.code());
    };
    if (!is_validate_only) {
        ensureSocketDir(cfg.global.socket_path) catch |err| {
            try stderr.print("config: cannot prepare socket directory: {s}\n", .{@errorName(err)});
            @import("daemon/daemon.zig").logSandboxHint(err, cfg.global.socket_path, .socket);
            std.process.exit(shared.ExitClass.rejected.code());
        };
    }

    warnIfVolatileStateDir(cfg.global.state_file);
    if (is_validate_only) {
        try printValidateSummary(stdout, &cfg);
        return;
    }

    @import("store/sqlite_page_allocator.zig").install() catch |err|
        std.log.warn("SQLite page allocator unavailable, using the default allocator: {s}", .{@errorName(err)});
    try runDaemon(heap, &cfg, opts.config_path);
}

pub fn printConfigLoadError(
    w: *std.Io.Writer,
    path: []const u8,
    err: config_mod.Error,
    diag: *const config_mod.Diagnostic,
) !void {
    switch (err) {
        error.ConfigWorldWritable => {
            try w.print(
                "config: {s}: world-writable (mode {o:0>4}); refusing to start — fix: chmod 0640 {s}\n",
                .{ path, diag.mode, path },
            );
            return;
        },
        error.ConfigGroupWritable => {
            try w.print(
                "config: {s}: writable by a non-root group (mode {o:0>4}); refusing to start — fix: chmod 0640 {s}\n",
                .{ path, diag.mode, path },
            );
            return;
        },
        error.ConfigNotRegularFile => {
            try w.print("config: {s}: not a regular file; refusing to start\n", .{path});
            return;
        },
        error.ConfigSymlink => {
            try w.print("config: {s}: symbolic link; refusing to start — fix: pass --config the link's target\n", .{path});
            return;
        },
        else => {},
    }
    if (diag.line == 0) {
        try w.print("config: {s}: {s}\n", .{ path, @errorName(err) });
        return;
    }
    try w.print("config: {s}:{d}:{d}: {s}", .{ path, diag.line, diag.col, @errorName(err) });
    const key = diag.key();
    const section = diag.section();
    if (key.len > 0 and section.len > 0) {
        try w.print(" (key '{s}' in [{s}])", .{ key, section });
    } else if (key.len > 0) {
        try w.print(" (key '{s}')", .{key});
    } else if (section.len > 0) {
        try w.print(" (in [{s}])", .{section});
    }
    if (diag.hint.len > 0) try w.print(" — {s}", .{diag.hint});
    try w.writeAll("\n");
}

fn printValidateSummary(w: *std.Io.Writer, cfg: *const config_mod.Config) !void {
    if (cfg.global.firewall != .auto) try w.print("config: firewall={s}\n", .{@tagName(cfg.global.firewall)});
    try w.print("config: on_no_backend={s}\n", .{@tagName(cfg.global.on_no_backend)});
    try w.print("config: state_file={s}\n", .{cfg.global.state_file});
    try w.print("config: socket_path={s}\n", .{cfg.global.socket_path});
    for (cfg.jails) |*j| {
        const r = config_mod.resolveJailFromConfig(j, cfg.defaults);
        try w.print(
            "config: jail '{s}' enabled={} filter={s} source={s} banaction={s}",
            .{ j.name, j.enabled, j.filter, @tagName(j.source), @tagName(r.banaction) },
        );
        if (j.source == .file or (j.source == .auto and j.on_truncation != null)) try w.print(" on_truncation={s}", .{@tagName(r.on_truncation)});
        try w.writeByte('\n');
    }
    try w.print("config: OK ({d} jail(s) configured)\n", .{cfg.jails.len});
}

fn failClosed(err: anytype, comptime fmt: []const u8, args: anytype) @TypeOf(err) {
    std.log.err(fmt, args);
    const any: anyerror = err;
    switch (any) {
        error.OutOfMemory => return err,
        else => {
            if (@import("daemon/daemon.zig").log_sink) |sink| sink.drain();
            std.process.exit(shared.ExitClass.rejected.code());
        },
    }
}

fn runDaemon(heap: std.mem.Allocator, cfg: *const config_mod.Config, config_path: []const u8) !void {
    const level = std.meta.stringToEnum(std.log.Level, @tagName(cfg.global.log_level)) orelse .info;
    log_level.set(level);
    const log_target = @import("platform/log_target.zig");
    var sink: ?log_target.Sink = null;
    defer if (sink) |*value| {
        log_target.install(null);
        value.drain();
        value.deinit();
    };
    var collision: @import("config/paths.zig").Collision = .{};
    // Why: The log file is opened for append before the daemon admits its paths, so a log file naming the state database is refused first.
    @import("config/paths.zig").checkCollisions(heap, cfg, &collision) catch |err| {
        if (err == error.NativePathAlias) {
            std.log.err("config: {s} and {s}{s} are the same file; refusing to start", .{ collision.first, collision.second, collision.suffix });
        } else std.log.err("config: path collision check failed: {s}; refusing to start", .{@errorName(err)});
        std.process.exit(shared.ExitClass.rejected.code());
    };
    const to_stderr = std.mem.eql(u8, cfg.global.log_target, "stderr");
    if (!to_stderr or cfg.global.log_format == .json) {
        const target: log_target.Target = if (to_stderr) .stderr else .{ .file = cfg.global.log_target };
        sink = log_target.Sink.init(heap, target, cfg.global.log_format) catch |err| {
            std.log.err("log target '{s}' unusable: {s}; refusing to start", .{ cfg.global.log_target, @errorName(err) });
            std.process.exit(shared.ExitClass.rejected.code());
        };
        @import("daemon/daemon.zig").log_sink = &sink.?;
        log_target.install(&sink.?);
    }
    return @import("daemon/daemon.zig").run(heap, cfg, config_path) catch |err|
        failClosed(err, "native: startup failed: {s}; refusing to start", .{@errorName(err)});
}

// Why: TMPFS_MAGIC from linux/magic.h, the f_type statfs(2) reports for tmpfs.
const tmpfs_magic: i64 = 0x01021994;

fn stateDirIsVolatile(state_file: []const u8, fs_magic: ?i64) bool {
    if (std.mem.startsWith(u8, state_file, "/run/")) return true;
    return if (fs_magic) |m| m == tmpfs_magic else false;
}

fn fsMagicOfDir(dir: []const u8) ?i64 {
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    if (dir.len >= path_buf.len) return null;
    @memcpy(path_buf[0..dir.len], dir);
    path_buf[dir.len] = 0;
    var statfs_buf: [256]u8 align(8) = undefined;
    const rc = linux.syscall2(.statfs, @intFromPtr(&path_buf), @intFromPtr(&statfs_buf));
    if (sys.linuxErrno(rc) != .SUCCESS) return null;
    // Why: f_type is the first field of struct statfs and is a kernel long (asm-generic/statfs.h).
    return @as(i64, std.mem.bytesToValue(c_long, statfs_buf[0..@sizeOf(c_long)]));
}

fn warnIfVolatileStateDir(state_file: []const u8) void {
    const dir = std.fs.path.dirname(state_file) orelse "/";
    if (!stateDirIsVolatile(state_file, fsMagicOfDir(dir))) return;
    std.log.warn(
        "persist: state_file '{s}' is on volatile storage (tmpfs or /run): state will not survive restart; use /var/lib/fail2zig",
        .{state_file},
    );
}

fn ensureSocketDir(socket_path: []const u8) !void {
    const dir = std.fs.path.dirname(socket_path) orelse return;
    std.Io.Dir.cwd().createDir(shared.runtime.io(), dir, .fromMode(0o710)) catch |err| switch (err) {
        // Why: An existing directory belongs to whoever made it (the unit's RuntimeDirectoryMode or the operator), so its mode is kept.
        error.PathAlreadyExists => return,
        else => {
            std.log.err(
                "ipc: failed to create socket parent dir '{s}': {s}",
                .{ dir, @errorName(err) },
            );
            return err;
        },
    };
    // Why: The unit's UMask=0077 strips the group search bit from mkdir, and members of the socket group need it to reach the socket.
    sys.fchmodat(std.posix.AT.FDCWD, dir, 0o710, 0) catch |err| {
        std.log.err("ipc: chmod of socket parent dir '{s}' failed: {s}", .{ dir, @errorName(err) });
        return err;
    };
}
