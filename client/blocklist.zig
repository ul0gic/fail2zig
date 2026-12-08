// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs blocklist remove and list, and holds what load and export share: the name rule, the lists query, progress and the follow.
// Holds: A load or removal is followed by its own request ids and load id, never by its list's name alone.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const main = @import("main.zig");
const args = @import("args.zig");
const socket = @import("socket.zig");
const format = @import("format.zig");
const lists_format = @import("format/blocklist.zig");
const blocklist_load = @import("blocklist_load.zig");
const blocklist_export = @import("blocklist_export.zig");

pub const Row = lists_format.Row;
pub const Lists = lists_format.Lists;

pub const lists_body = "{\"schema_version\":1,\"kind\":\"blocklists\"}";
// Why: After the commit or the removal the client asks the daemon every 500 ms how far its sets have come.
const poll_interval_ns = 500 * std.time.ns_per_ms;
// Why: Three failed polls in a row, a second and a half without an answer, are lost contact.
const poll_failures_lost = 3;

pub fn run(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: args.Command.BlocklistArgs) main.ExitCode {
    return switch (request) {
        .load => |load| blocklist_load.run(allocator, globals, stdout, stderr, color, load),
        .remove => |name| remove(allocator, globals, stdout, stderr, color, name),
        .list => main.doQuery(allocator, globals, stdout, stderr, color, .{ .kind = "blocklists" }, format.formatBlocklists),
        .@"export" => |request_export| blocklist_export.run(allocator, globals, stdout, stderr, color, request_export),
    };
}

// Does:  True when a list name is 1 to list_name_bytes bytes of a-z, 0-9, ".", "_" and "-", starting with a letter or digit.
pub fn validName(name: []const u8) bool {
    if (name.len == 0 or name.len > shared.types.list_name_bytes) return false;
    if (!std.ascii.isLower(name[0]) and !std.ascii.isDigit(name[0])) return false;
    for (name) |byte| if (!nameByte(byte)) return false;
    return true;
}

pub fn nameByte(byte: u8) bool {
    return std.ascii.isLower(byte) or std.ascii.isDigit(byte) or byte == '.' or byte == '_' or byte == '-';
}

pub fn refuseName(stderr: *std.Io.Writer, name: []const u8) main.ExitCode {
    var echo: [format.diagnostic_max_bytes]u8 = undefined;
    stderr.print("error: invalid list name \"{s}\": use 1 to {d} of a-z, 0-9, \".\", \"_\", \"-\", starting with a letter or digit\n", .{
        format.escapeArgument(&echo, name),
        shared.types.list_name_bytes,
    }) catch {};
    return .client_error;
}

// Does:  Sends one query body on its own connection; a connection or transport failure leaves its reason in diag.
pub fn query(allocator: std.mem.Allocator, globals: args.Globals, body: []const u8, diag: *socket.DiagBuf) error{Transport}!shared.Response {
    const command: shared.Command = .{ .query_v1 = shared.Command.Body.init(body) catch {
        diag.set("the request is larger than a request body may be", .{});
        return error.Transport;
    } };
    var client = socket.connect(allocator, globals.socket_path, globals.timeout_ms, diag) catch return error.Transport;
    defer client.close();
    return client.sendCommand(command) catch {
        diag.set("{s}", .{client.errorMessage()});
        return error.Transport;
    };
}

// Does:  Prints a query the daemon refused, naming an older daemon that lacks the kind, and returns the refusal's exit code.
pub fn printRefused(stderr: *std.Io.Writer, globals: args.Globals, color: format.Color, refused: shared.Response.Err) main.ExitCode {
    const unsupported = refused.code == 400 and std.mem.eql(u8, refused.message, "unknown query kind");
    format.formatError(stderr, refused.code, if (unsupported) main.unsupported_command else refused.message, globals.output, color) catch {};
    return .daemon_error;
}

// Holds: A reply is accepted only with every standing number and limit a load is judged by, and a chunk size of at least one entry.
pub fn parseLists(allocator: std.mem.Allocator, payload: []const u8) ?std.json.Parsed(Lists) {
    const parsed = std.json.parseFromSlice(Lists, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch return null;
    if (parsed.value.limits.chunk_entries == 0) {
        parsed.deinit();
        return null;
    }
    return parsed;
}

// Does:  Writes what holds the one change slot: the list and its percent, or a list unnamed when the lists could not be read again.
pub fn writeRunning(writer: *std.Io.Writer, running: ?Row) void {
    const rest = "One list changes at a time; run this again when it is done.";
    const row = running orelse return writer.print("a list is loading or being removed. {s}\n", .{rest}) catch {};
    const load = row.load orelse return writer.print("a list is loading or being removed. {s}\n", .{rest}) catch {};
    var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
    writer.print("list {s} is {s} ({d}%). {s}\n", .{
        format.renderDiagnostic(&name_buffer, row.name),
        if (load.is("removing")) "being removed" else "loading",
        load.percent orelse 0,
        rest,
    }) catch {};
}

// Does:  Writes the running change named by a fresh read of the lists, for a refusal the daemon gave after the caller's own read.
pub fn writeRunningNow(allocator: std.mem.Allocator, globals: args.Globals, writer: *std.Io.Writer) void {
    var diag: socket.DiagBuf = .{};
    const response = query(allocator, globals, lists_body, &diag) catch return writeRunning(writer, null);
    defer response.deinit(allocator);
    if (response != .ok) return writeRunning(writer, null);
    const parsed = parseLists(allocator, response.ok.payload) orelse return writeRunning(writer, null);
    defer parsed.deinit();
    writeRunning(writer, parsed.value.running());
}

// Does:  The parts of an admin reply the list commands read; strings are copied, so the reply can be freed first.
pub const Outcome = struct {
    outcome: []const u8,
    refusal: ?[]const u8 = null,
    request_id: ?[]const u8 = null,
    reasons: []const []const u8 = &.{},
    load_id: ?u64 = null,

    pub fn is(self: Outcome, word: []const u8) bool {
        return std.mem.eql(u8, self.outcome, word);
    }

    pub fn refused(self: Outcome, word: []const u8) bool {
        return std.mem.eql(u8, self.refusal orelse "", word);
    }

    // Does:  The daemon's sentence for the refusal, or its word when the reply carries no sentence.
    pub fn reason(self: Outcome) []const u8 {
        return if (self.reasons.len != 0) self.reasons[0] else self.refusal orelse self.outcome;
    }
};

pub const Admin = union(enum) {
    // Does:  A decoded outcome; the raw reply is kept for json and plain output and is the caller's to free with the decoded one.
    answer: struct { response: shared.Response, parsed: std.json.Parsed(Outcome) },
    exit: main.ExitCode,
    lost,
};

// Does:  Sends one list mutation and decodes its outcome; a reply that is not an outcome is printed as the daemon sent it.
pub fn admin(allocator: std.mem.Allocator, globals: args.Globals, stderr: *std.Io.Writer, spec: main.AdminSpec, lost: *socket.DiagBuf) Admin {
    const response = switch (main.sendAdmin(allocator, globals, stderr, spec, lost)) {
        .response => |reply| reply,
        .exit => |code| return .{ .exit = code },
        .lost => return .lost,
    };
    const payload = switch (response) {
        .ok => |ok| ok.payload,
        .err => |e| e.message,
    };
    const parsed = std.json.parseFromSlice(Outcome, allocator, payload, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch {
        switch (response) {
            .ok => stderr.print("error: malformed {s} response from daemon\n", .{spec.kind}) catch {},
            .err => |refused| {
                const unsupported = refused.code == 400 and std.mem.eql(u8, refused.message, "unknown admin kind");
                format.formatError(stderr, refused.code, if (unsupported) main.unsupported_command else refused.message, globals.output, .{ .enabled = false }) catch {};
            },
        }
        response.deinit(allocator);
        return .{ .exit = .daemon_error };
    };
    return .{ .answer = .{ .response = response, .parsed = parsed } };
}

pub const ProgressMode = enum { redraw, decades, plain, none };

// Does:  Shows a load's or removal's percent: redrawn on a terminal, a line per 10 points otherwise, key lines for plain, nothing for json.
pub const Progress = struct {
    writer: *std.Io.Writer,
    mode: ProgressMode,
    label: []const u8 = "",
    last: ?u64 = null,
    open: bool = false,

    pub fn init(writer: *std.Io.Writer, output: format.OutputFormat) Progress {
        const mode: ProgressMode = switch (output) {
            .json => .none,
            .plain => .plain,
            .table => if (sys.isatty(std.Io.File.stdout().handle)) .redraw else .decades,
        };
        return .{ .writer = writer, .mode = mode };
    }

    pub fn show(self: *Progress, label: []const u8, suffix: []const u8, word: []const u8, percent: u64) void {
        if (!std.mem.eql(u8, label, self.label)) {
            self.end();
            self.label = label;
            self.last = null;
        }
        const shown = @min(percent, 100);
        const previous = self.last;
        if (previous != null and previous.? == shown) return;
        self.last = shown;
        switch (self.mode) {
            .none => {},
            .plain => self.writer.print("progress\t{d}\t{s}\n", .{ shown, word }) catch {},
            .decades => if (previous == null or previous.? / 10 != shown / 10) {
                self.writer.print("{s:<9}{d:>3}%{s}\n", .{ label, shown, suffix }) catch {};
            },
            .redraw => {
                self.writer.print("\r{s:<9}{d:>3}%{s}", .{ label, shown, suffix }) catch {};
                self.open = true;
            },
        }
    }

    // Does:  Ends a redrawn line, so what follows starts on its own line.
    pub fn end(self: *Progress) void {
        if (!self.open) return;
        self.writer.writeAll("\n") catch {};
        self.open = false;
    }
};

// Does:  What a follow watches: its list, the request ids of its own load row, and for a load the load id its commit returned.
pub const Target = struct {
    name: []const u8,
    request_ids: []const []const u8,
    load_id: ?u64,
};

pub const Followed = union(enum) {
    // Does:  The load's edition is in force; the reply holding its row is the caller's to read and free.
    published: shared.Response,
    removed,
    superseded,
    ended: EndedWord,
    lost,
};

pub const EndedWord = struct {
    buffer: [format.diagnostic_max_bytes]u8 = undefined,
    len: usize = 0,

    pub fn text(self: *const EndedWord) []const u8 {
        return self.buffer[0..self.len];
    }
};

const Verdict = union(enum) { waiting, progress: u64, published, removed, superseded, ended: EndedWord };

// Does:  Asks for the lists every 500 ms until the followed change ends, showing its percent; three failed polls in a row are lost.
pub fn follow(allocator: std.mem.Allocator, globals: args.Globals, target: Target, progress: *Progress) Followed {
    var failures: usize = 0;
    while (true) {
        shared.clock.sleep(poll_interval_ns);
        var diag: socket.DiagBuf = .{};
        const response = query(allocator, globals, lists_body, &diag) catch null;
        const reply = response orelse {
            failures += 1;
            if (failures == poll_failures_lost) return .lost;
            continue;
        };
        const parsed = switch (reply) {
            .ok => |ok| parseLists(allocator, ok.payload),
            .err => null,
        } orelse {
            reply.deinit(allocator);
            failures += 1;
            if (failures == poll_failures_lost) return .lost;
            continue;
        };
        failures = 0;
        const verdict = judge(parsed.value, target);
        parsed.deinit();
        switch (verdict) {
            .waiting => {},
            .progress => |percent| progress.show(if (target.load_id == null) "Removing" else "Loading", if (target.load_id == null) "" else "  updating the kernel sets", if (target.load_id == null) "remove" else "kernel", percent),
            .published => {
                progress.end();
                return .{ .published = reply };
            },
            .removed => {
                progress.end();
                reply.deinit(allocator);
                return .removed;
            },
            .superseded => {
                progress.end();
                reply.deinit(allocator);
                return .superseded;
            },
            .ended => |word| {
                progress.end();
                reply.deinit(allocator);
                return .{ .ended = word };
            },
        }
        reply.deinit(allocator);
    }
}

// Holds: A load is published only when the row's load id is its own; a row gone or holding another load's edition is superseded.
fn judge(lists: Lists, target: Target) Verdict {
    const row = lists.find(target.name) orelse return if (target.load_id == null) .removed else .superseded;
    if (row.load) |load| if (own(load, target)) {
        if (load.is("loading") or load.is("removing")) return .{ .progress = load.percent orelse 0 };
        var word: EndedWord = .{};
        word.len = format.renderDiagnostic(&word.buffer, load.state orelse "-").len;
        return .{ .ended = word };
    };
    const ours = target.load_id orelse return .removed;
    const in_force = row.load_id orelse return .superseded;
    if (in_force != ours) return .superseded;
    return if (row.loaded()) .published else .waiting;
}

fn own(load: lists_format.Load, target: Target) bool {
    const id = load.request_id orelse return false;
    for (target.request_ids) |mine| if (std.mem.eql(u8, id, mine)) return true;
    return false;
}

fn remove(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, name: []const u8) main.ExitCode {
    if (!validName(name)) return refuseName(stderr, name);
    // Why: The removed line names the entries of the edition in force, which the row shows only until the removal ends.
    const entries = entriesInForce(allocator, globals, name);
    var lost: socket.DiagBuf = .{};
    const answer = switch (admin(allocator, globals, stderr, .{ .kind = "blocklist_remove", .name = name }, &lost)) {
        .answer => |answer| answer,
        .exit => |code| return code,
        .lost => {
            stderr.writeAll("error: lost contact with the daemon at the removal; see fail2zig blocklist list\n") catch {};
            return .uncertain_effect;
        },
    };
    defer answer.response.deinit(allocator);
    defer answer.parsed.deinit();
    const outcome = answer.parsed.value;
    const table = globals.output == .table;
    const out = if (table) stdout else stderr;
    const out_color: format.Color = if (table) color else .{ .enabled = false };
    if (!table) writeReply(allocator, stdout, switch (answer.response) {
        .ok => |ok| ok.payload,
        .err => |e| e.message,
    }, globals.output);
    if (outcome.refused("no_list")) {
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        out.print("No list is named {s}. Lists: fail2zig blocklist list\n", .{format.renderDiagnostic(&name_buffer, name)}) catch {};
        return .daemon_error;
    }
    if (!outcome.is("pending") and !outcome.is("applied")) {
        writeRefusal(out, out_color, "Not removed:");
        if (outcome.refused("load_running")) writeRunningNow(allocator, globals, out) else writeLine(out, "", &.{outcome.reason()}, "");
        return .daemon_error;
    }
    if (outcome.is("pending")) {
        var progress: Progress = .init(stdout, globals.output);
        switch (follow(allocator, globals, .{ .name = name, .request_ids = &.{outcome.request_id orelse ""}, .load_id = null }, &progress)) {
            .removed, .superseded => {},
            .published => |reply| reply.deinit(allocator),
            .ended => |word| {
                out.print("error: the removal ended {s}; see fail2zig blocklist list\n", .{word.text()}) catch {};
                return .daemon_error;
            },
            .lost => {
                stderr.writeAll("error: lost contact with the daemon after the removal was accepted; see fail2zig blocklist list\n") catch {};
                return .uncertain_effect;
            },
        }
    }
    if (!table) return .success;
    var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
    var count_buffer: [32]u8 = undefined;
    const shown = format.renderDiagnostic(&name_buffer, name);
    if (entries) |count|
        stdout.print("Removed list {s} ({s} entries).\n", .{ shown, format.formatGrouped(&count_buffer, count) }) catch {}
    else
        stdout.print("Removed list {s}.\n", .{shown}) catch {};
    return .success;
}

// Does:  The entries of a list's edition in force, or null when the lists cannot be read; the removal's own reply carries any refusal.
fn entriesInForce(allocator: std.mem.Allocator, globals: args.Globals, name: []const u8) ?u64 {
    var diag: socket.DiagBuf = .{};
    const response = query(allocator, globals, lists_body, &diag) catch return null;
    defer response.deinit(allocator);
    if (response == .err) return null;
    const lists = parseLists(allocator, response.ok.payload) orelse return null;
    defer lists.deinit();
    const row = lists.value.find(name) orelse return null;
    return if (row.loaded()) row.entries else null;
}

// Does:  Writes a refusal's leading words in red with the space after them uncoloured.
pub fn writeRefusal(writer: *std.Io.Writer, color: format.Color, words: []const u8) void {
    color.on(writer, format.Color.red) catch {};
    writer.writeAll(words) catch {};
    color.off(writer) catch {};
    writer.writeAll(" ") catch {};
}

// Does:  Writes prefix and the daemon's first reason, escaped, or the fallback when the reply gives none.
pub fn writeLine(writer: *std.Io.Writer, prefix: []const u8, reasons: []const []const u8, fallback: []const u8) void {
    var text_buffer: [format.diagnostic_max_bytes]u8 = undefined;
    const text = format.renderDiagnostic(&text_buffer, if (reasons.len != 0) reasons[0] else fallback);
    writer.print("{s}{s}\n", .{ prefix, text }) catch {};
}

// Does:  Writes a mutation's reply as json prints it, or as plain key lines.
pub fn writeReply(allocator: std.mem.Allocator, writer: *std.Io.Writer, payload: []const u8, output: format.OutputFormat) void {
    if (output == .json) {
        writer.writeAll(payload) catch {};
        if (payload.len == 0 or payload[payload.len - 1] != '\n') writer.writeAll("\n") catch {};
        return;
    }
    const value = std.json.parseFromSlice(std.json.Value, allocator, payload, .{ .allocate = .alloc_always }) catch return;
    defer value.deinit();
    format.plainObject(writer, value.value) catch {};
}
