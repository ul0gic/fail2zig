// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reports the schema upgrade verdict and projected changes from the configuration and the offline state.
// Holds: The command opens state read-only and makes no socket requests or firewall changes.

const std = @import("std");
const shared = @import("shared");
const cli = @import("cli");
const cli_format = cli.format;
const main = @import("../main.zig");
const config = @import("../config/config.zig");
const banip = @import("../config/banip.zig");
const firewall = @import("../firewall/backend.zig");
const durable = @import("../store/store.zig");
const upgrade = @import("../store/upgrade30_count.zig");
const limits = @import("../ban/limits.zig");

const usage = std.mem.sliceTo(cli.args.help_upgrade_check, '\n') ++ "\n";
const Format = enum { table, json, plain };
const Verdict = enum { proceed, refuse, unknown };
const Refusal = union(enum) { ipset, unsupported_source, incompatible_development_schema, unsupported_page_layout, storage_limit, state_unreadable: anyerror, active_cap };
const Backend = struct {
    name: ?firewall.BackendTag = null,
    ipset_usable: ?bool = null,
    ipset_cause: ?[]const u8 = null,
};
const State = struct {
    path: []const u8,
    schema_version: ?i64 = null,
    readable: bool = false,
};
const Result = struct {
    state: State,
    counts: upgrade.Counts = .{},
    backend: Backend = .{},
    verdict: Verdict = .proceed,
    refusal: ?Refusal = null,
    missing: bool = false,
    config_permanent: u64,
    ceiling: u64,

    fn entries(self: Result) u64 {
        return self.counts.standing + self.config_permanent;
    }
};

pub fn run(allocator: std.mem.Allocator, args: []const []const u8, stdout: *std.Io.Writer, stderr: *std.Io.Writer) !shared.ExitClass {
    var path = (main.CliOptions{}).config_path;
    var format: Format = .table;
    var index: usize = 0;
    while (index < args.len) : (index += 1) {
        const arg = args[index];
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            try stdout.writeAll(cli.args.help_upgrade_check);
            return .success;
        }
        const separator = std.mem.indexOfScalar(u8, arg, '=');
        const key = if (separator) |at| arg[0..at] else arg;
        if (!std.mem.eql(u8, key, "--config") and !std.mem.eql(u8, key, "--output")) {
            try stderr.writeAll(usage);
            return .usage;
        }
        const value = if (separator) |at| arg[at + 1 ..] else blk: {
            index += 1;
            if (index == args.len) {
                try stderr.writeAll(usage);
                return .usage;
            }
            break :blk args[index];
        };
        if (std.mem.eql(u8, key, "--config")) path = value else format = std.meta.stringToEnum(Format, value) orelse {
            try stderr.writeAll(usage);
            return .usage;
        };
    }

    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var diagnostic: config.Diagnostic = .{};
    const cfg = config.Config.loadFileDiag(arena.allocator(), path, &diagnostic) catch |failure| {
        try main.printConfigLoadError(stderr, path, failure, &diagnostic);
        return .usage;
    };
    var validation: config.ValidationDiagnostic = .{};
    config.validateDiag(&cfg, &validation) catch |failure| {
        var detail: [160]u8 = undefined;
        try stderr.print("config: validation failed: {s}; {s}\n", .{ @errorName(failure), validation.render(&detail) });
        return .usage;
    };
    _ = cfg.enabledJailCount() catch |err| {
        if (err == error.NoEnabledJails) for (cfg.ignored) |setting| {
            if (std.mem.eql(u8, setting.section, "jails")) {
                try stderr.writeAll("config: repeat-offender jails are replaced by the strike system. Enable a file or journal jail before upgrading.\n");
                return .usage;
            }
        };
        try stderr.writeAll(main.jail_limit_error);
        return .usage;
    };
    var result = Result{ .state = .{ .path = cfg.global.state_file }, .config_permanent = banip.permanentCount(&cfg), .ceiling = cfg.global.standing_ceiling };
    readState(arena.allocator(), &cfg, &result) catch |failure| {
        result.verdict = .unknown;
        result.refusal = .{ .state_unreadable = failure };
    };

    switch (format) {
        .table => try writeTable(stdout, result, cfg.ignored),
        .json, .plain => try writeData(arena.allocator(), stdout, result, cfg.ignored, format),
    }
    return if (result.verdict == .proceed) .success else .rejected;
}

fn readState(allocator: std.mem.Allocator, cfg: *const config.Config, result: *Result) !void {
    var diagnostic: durable.OpenDiagnostic = .{};
    const authority = @import("../config/paths.zig").lockStateIfPresent(result.state.path) catch null;
    defer if (authority) |file| file.close(shared.runtime.io());
    var state = durable.Store.openBeforeStart(allocator, result.state.path, authority, .readonly, &diagnostic) catch |failure| {
        if (failure == error.IncompatibleDevelopmentSchema) {
            result.state.schema_version = durable.latest_schema;
            result.verdict = .refuse;
            result.refusal = .incompatible_development_schema;
            return;
        }
        if (diagnostic.posix_cause == .file_not_found and (diagnostic.stage == .file_stat or diagnostic.stage == .parent_open)) {
            result.missing = true;
            result.backend = inspectBackend(cfg.global.firewall, null);
            return;
        }
        return failure;
    };
    defer state.close();
    result.state.schema_version = state.schema_version;
    if (state.schema_version < upgrade.source_schema) {
        result.state.readable = true;
        result.verdict = .refuse;
        result.refusal = .unsupported_source;
        return;
    }
    state.configurePageLimit() catch |failure| {
        result.refusal = switch (failure) {
            error.UnsupportedPageLayout => .unsupported_page_layout,
            error.StorageLimit => .storage_limit,
            else => return failure,
        };
        result.verdict = .refuse;
        return;
    };
    const installation = try state.readInstallation();
    result.backend = inspectBackend(cfg.global.firewall, if (installation) |saved| saved.backend else null);
    if (state.schema_version == upgrade.source_schema) {
        result.counts = try state.countUpgradeClasses(shared.clock.microTimestamp());
        if (result.counts.temporary() > limits.active_cap) {
            result.verdict = .refuse;
            result.refusal = .active_cap;
        } else if (result.entries() != 0 and result.backend.ipset_usable == false) {
            result.verdict = .refuse;
            result.refusal = .ipset;
        }
    }
    result.state.readable = true;
}

fn inspectBackend(requested: config.FirewallSelection, installed: ?@import("../effect/effect.zig").Backend) Backend {
    const name: ?firewall.BackendTag = switch (requested) {
        .auto => if (installed) |saved| switch (saved) {
            .nftables => .nftables,
            .ipset => .ipset,
            .iptables => .iptables,
        } else null,
        .nftables => .nftables,
        .ipset => .ipset,
        .iptables => .iptables,
    };
    if (name != .iptables) return .{ .name = name };
    const usable = firewall.iptablesStanding() catch |err| return .{
        .name = name,
        .ipset_usable = false,
        .ipset_cause = firewall.causeName(err),
    };
    return .{
        .name = name,
        .ipset_usable = usable,
        .ipset_cause = if (usable) null else firewall.causeName(error.IpsetUnavailable),
    };
}

fn writeData(a: std.mem.Allocator, w: *std.Io.Writer, result: Result, ignored: []const config.IgnoredSetting, format: Format) !void {
    const Note = struct { section: []const u8, key: []const u8, note: ?[]const u8 };
    const notes = try a.alloc(Note, ignored.len);
    for (ignored, notes) |setting, *note| {
        note.* = .{ .section = setting.section, .key = setting.key, .note = setting.note };
        if (setting.entry) |entry| {
            note.note = if (setting.note) |explanation| try std.fmt.allocPrint(a, "{s}: {s}", .{ entry, explanation }) else entry;
        }
    }
    const RefusalTag = std.meta.Tag(Refusal);
    const payload = .{
        .schema_version = @as(u32, 1),
        .version = main.version,
        .admin_schemas = shared.protocol.admin_schemas,
        .state = .{
            .path = result.state.path,
            // Why: The report format includes a nullable writer field, but the database records no writer version.
            .written_by = @as(?[]const u8, null),
            .schema_version = result.state.schema_version,
            .readable = result.state.readable,
        },
        .counts = .{
            .permanent_to_standing = result.counts.standing,
            .cut_to_7_days = result.counts.cut,
            .unchanged = result.counts.kept,
            .config_permanent = result.config_permanent,
        },
        .active = .{
            .temporary = result.counts.temporary(),
            .removal_owed = result.counts.owed,
            .cap = limits.active_cap,
            .tracked = result.counts.tracked,
            .tracked_not_carried = result.counts.tracked -| limits.active_cap,
        },
        .ignored_settings = notes,
        .backend = result.backend,
        .standing = .{
            .needed = result.entries() != 0,
            .available = if (result.backend.name != null) result.backend.ipset_usable orelse true else null,
            .entries_after = result.entries(),
            .ceiling = result.ceiling,
        },
        .verdict = result.verdict,
        .refusals = if (result.refusal) |value| @as([]const RefusalTag, &.{std.meta.activeTag(value)}) else &.{},
    };
    if (format == .json) {
        try std.json.Stringify.value(payload, .{}, w);
        try w.writeByte('\n');
        return;
    }
    const encoded = try std.json.Stringify.valueAlloc(a, payload, .{});
    const value = try std.json.parseFromSliceLeaky(std.json.Value, a, encoded, .{});
    try cli_format.plainObject(w, value);
}

fn writeTable(w: *std.Io.Writer, result: Result, ignored: []const config.IgnoredSetting) !void {
    try w.print("fail2zig {s} upgrade check\n", .{main.version});
    const path = shared.types.fmtEscapes(result.state.path);
    if (result.missing) {
        try w.print("No state file at {f}: a first install, nothing to upgrade.\n", .{path});
    } else {
        try w.print("State file: {f}", .{path});
        if (result.state.schema_version) |schema| try w.print(", schema {d}", .{schema});
        try w.writeByte('\n');
    }
    if (result.state.schema_version == durable.latest_schema and result.state.readable)
        try w.writeAll("This state already uses the current schema. No schema conversion is needed.\n");
    if (result.state.schema_version == upgrade.source_schema and result.state.readable) {
        var digits: [6][32]u8 = undefined;
        const grouped = cli_format.formatGrouped;
        try w.print(
            "\nInstall and start 0.5.5 before installing this release.\nWhat the upgrade to 0.5.5 changes\n" ++
                "  Permanent bans that become standing entries: {s:>7}\n" ++
                "  Bans with more than 7 days left, cut to 7 days: {s:>6}   they end 7 days after the upgrade starts\n" ++
                "  Bans that keep their deadline: {s:>21}\n" ++
                "  Strikes: each live detection ban counts as strike 1; earlier escalation counts are not carried over.\n" ++
                "  Ban length now comes from the strike system: 1 hour, 1 day, 7 days, then permanent.\n\n" ++
                "Active\n  Temporary bans in this state: {s:>22}   0.5.5 holds at most {s}\n",
            .{ grouped(&digits[0], result.counts.standing), grouped(&digits[1], result.counts.cut), grouped(&digits[2], result.counts.kept), grouped(&digits[3], result.counts.temporary()), grouped(&digits[4], limits.active_cap) },
        );
        if (result.counts.owed != 0) try w.print("  of them ended, removal still owed: {s}\n", .{grouped(&digits[5], result.counts.owed)});
        try w.print("  Tracked addresses (failures counted, no ban): {s:>6}   ", .{grouped(&digits[5], result.counts.tracked)});
        if (result.counts.tracked > limits.active_cap) {
            try w.print("{s} carried; the {s} idle longest start their count again\n", .{ grouped(&digits[4], limits.active_cap), grouped(&digits[5], result.counts.tracked - limits.active_cap) });
        } else try w.writeAll("all carried\n");
        if (result.refusal) |refusal| if (refusal == .active_cap) {
            try w.writeAll("  Permanent bans become standing entries and are not counted.\n");
        };
    }
    if (ignored.len != 0) {
        try w.writeAll("\nSettings that are accepted and ignored\n");
        for (ignored) |setting| {
            try w.print("  [{f}] {f}", .{ shared.types.fmtEscapes(setting.section), shared.types.fmtEscapes(setting.key) });
            if (setting.entry) |entry| try w.print(" {f}", .{shared.types.fmtEscapes(entry)});
            if (setting.note) |note| try w.print(": {s}", .{note});
            try w.writeByte('\n');
        }
    }
    const refusal_tag = if (result.refusal) |refusal| std.meta.activeTag(refusal) else null;
    if (result.missing or (result.state.readable and refusal_tag != .unsupported_source)) {
        try w.writeAll("\nStanding\n");
        if (result.backend.name) |backend| {
            if (result.backend.ipset_cause) |cause| {
                try w.print("  Backend: {s}, and ipset is not usable ({s}).\n", .{ @tagName(backend), cause });
            } else try w.print("  Backend: {s}. Standing entries are supported.\n", .{@tagName(backend)});
        } else try w.writeAll("  Backend: not chosen yet; the daemon picks it at its first start.\n");
        if (refusal_tag == .ipset) try w.print("  {d} permanent bans cannot be held as standing entries without it.\n", .{result.entries()});
        var count_digits: [32]u8 = undefined;
        var ceiling_digits: [32]u8 = undefined;
        try w.print("  After the upgrade: {s} of {s} entries", .{ cli_format.formatGrouped(&count_digits, result.entries()), cli_format.formatGrouped(&ceiling_digits, result.ceiling) });
        if (result.entries() > result.ceiling) {
            try w.writeAll(", over the ceiling. Nothing is dropped; new standing entries are refused until standing_ceiling is raised.\n");
        } else try w.writeAll(".\n");
    }
    switch (result.refusal orelse {
        try w.writeAll("\nResult: the upgrade can proceed. Nothing was changed.\n");
        return;
    }) {
        .unsupported_source => try w.writeAll("\nResult: do not upgrade yet. Upgrade to 0.4.14 first, then to 0.5.5 before installing this release.\n"),
        .unsupported_page_layout => try w.writeAll("\nResult: refused (UnsupportedPageLayout). The state file needs 4 KiB pages with no reserved bytes. Keep the original file and use a compatible backup.\n"),
        .storage_limit => try w.writeAll("\nResult: refused (StorageLimit). The state file exceeds the page limit. Keep the original file and use a compatible backup.\n"),
        .incompatible_development_schema => try w.writeAll("\nResult: refused. This development database has an incompatible layout. Use its original build or restore the 0.4.14 backup.\n"),
        .ipset => try w.writeAll("\nResult: do not upgrade yet. Install ipset, then run this check again.\n"),
        .active_cap => {
            var digits: [32]u8 = undefined;
            try w.print("\nResult: do not upgrade yet. With 0.4.14 running, unban {s} temporary bans or let them expire, then run the 0.5.5 upgrade check again.\n", .{cli_format.formatGrouped(&digits, result.counts.temporary() - limits.active_cap)});
        },
        .state_unreadable => |failure| try w.print("\nerror: cannot read the state file {f}: {s}\nResult: unknown. Do not upgrade until this check passes.\n", .{ path, @errorName(failure) }),
    }
    try w.writeAll("The installed service and its bans were not touched.\n");
}
