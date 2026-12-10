// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs blocklist load: the limits read, the checking pass, the plan, the confirm, the chunked send, the commit and the follow.
// Holds: The commit is sent only when the sending pass hashed to the checking pass's SHA-256 and sent the count the begin declared.

const std = @import("std");
const shared = @import("shared");
const sys = shared.sys;
const IgnoreEntry = shared.types.IgnoreEntry;
const IpAddress = shared.IpAddress;
const main = @import("main.zig");
const args = @import("args.zig");
const socket = @import("socket.zig");
const format = @import("format.zig");
const guard = @import("guard.zig");
const blocklist = @import("blocklist.zig");
const list_file = @import("blocklist_file.zig");
const formatSize = @import("format/blocklist.zig").formatSize;
const formatCount = @import("format/blocklist.zig").formatCount;

const ExitCode = main.ExitCode;
const Row = blocklist.Row;
const Lists = blocklist.Lists;
const LoadArgs = args.Command.BlocklistLoadArgs;

// Why: A refusal names at most eight entries with their lines and counts the rest.
const shown_hits = 8;
// Why: A chunk with no answer is sent three times in all; after that the daemon's idle limit abandons the load.
const chunk_sends = 3;

// Holds: Written only by the signal handler, read between entries; zero until SIGINT or SIGTERM arrives while the handler is set.
var caught_signal: std.atomic.Value(u32) = .init(0);

fn onSignal(signal: std.posix.SIG) callconv(.c) void {
    caught_signal.store(@intCast(@backingInt(signal)), .release);
}

const Plan = struct {
    replaces: ?struct { entries: u64, loaded_us: ?i64 = null } = null,
    entries: u64,
    standing_entries: ?u64,
    standing_after: ?u64,
    ceiling: u64,
    ceiling_setting: []const u8,
    estimate: struct { kernel_bytes: ?u64, state_bytes: u64 },
    refusal: ?[]const u8 = null,
};

// Does:  The plan reply decoded twice: typed for the lines, and as it came for the json and plain output.
const Fetched = struct {
    parsed: std.json.Parsed(Plan),
    raw: std.json.Parsed(std.json.Value),

    fn deinit(self: Fetched) void {
        self.raw.deinit();
        self.parsed.deinit();
    }
};

const ChunkReply = struct { load_id: u64, chunk: u64, received: u64 };

const GuardHit = struct { entry: IgnoreEntry, line: u64, reason: guard.GuardReason, matched: IpAddress };
const WidthHit = struct { entry: IgnoreEntry, line: u64, limit: u8 };
const Widest = struct { entry: IgnoreEntry, line: u64 };

pub fn run(allocator: std.mem.Allocator, globals: args.Globals, stdout: *std.Io.Writer, stderr: *std.Io.Writer, color: format.Color, request: LoadArgs) ExitCode {
    const guided = request.file == null or request.name == null;
    if (guided and !(sys.isatty(std.Io.File.stdin().handle) and sys.isatty(std.Io.File.stderr().handle))) {
        stderr.writeAll("error: blocklist load needs a file and --name <name>\n") catch {};
        return .client_error;
    }
    if (request.name) |name| if (!blocklist.validName(name)) return blocklist.refuseName(stderr, name);
    var diag: socket.DiagBuf = .{};
    const response = blocklist.query(allocator, globals, blocklist.lists_body, &diag) catch {
        stderr.print("error: {s}\n", .{diag.message()}) catch {};
        return .connection_failed;
    };
    defer response.deinit(allocator);
    const payload = switch (response) {
        .ok => |ok| ok.payload,
        .err => |refused| return blocklist.printRefused(stderr, globals, color, refused),
    };
    const lists = blocklist.parseLists(allocator, payload) orelse {
        stderr.writeAll("error: malformed blocklists response from daemon\n") catch {};
        return .daemon_error;
    };
    defer lists.deinit();
    const table = globals.output == .table;
    var session: Session = .{
        .allocator = allocator,
        .globals = globals,
        .stdout = stdout,
        .stderr = stderr,
        .request = request,
        .guided = guided,
        .lists = lists.value,
        .human = if (table) stdout else stderr,
        .color = if (table) color else .{ .enabled = false },
        .progress = .init(stdout, globals.output),
    };
    return session.start();
}

const Session = struct {
    allocator: std.mem.Allocator,
    globals: args.Globals,
    stdout: *std.Io.Writer,
    stderr: *std.Io.Writer,
    request: LoadArgs,
    guided: bool,
    lists: Lists,
    // Does:  Where the operator's lines go: stdout for table output, stderr when stdout carries plain keys or the json document.
    human: *std.Io.Writer,
    color: format.Color,
    progress: blocklist.Progress,
    path: []const u8 = "",
    name: []const u8 = "",
    // Does:  This list's row before the load, for the line that says which edition still holds.
    row: ?Row = null,
    plan: ?Plan = null,
    begin_id: ?[]const u8 = null,
    signals_set: bool = false,
    old_int: std.posix.Sigaction = undefined,
    old_term: std.posix.Sigaction = undefined,

    fn start(self: *Session) ExitCode {
        const limits = self.lists.limits;
        if (!self.lists.standing.available) return self.refuseWord("standing_unavailable", "");
        if (self.lists.running()) |row| {
            self.refusalWords();
            blocklist.writeRunning(self.human, row);
            return self.rejected("load_running", null);
        }
        var stdin_buffer: [list_file.max_line_bytes + 1]u8 = undefined;
        var stdin = std.Io.File.stdin().readerStreaming(shared.runtime.io(), &stdin_buffer);
        var path_buffer: [list_file.max_line_bytes]u8 = undefined;
        var name_buffer: [list_file.max_line_bytes]u8 = undefined;
        self.path = self.request.file orelse self.ask(&stdin.interface, &path_buffer, "List file: ") orelse return self.missing();
        if (self.path.len == 0) return self.missing();
        self.name = self.request.name orelse self.askName(&stdin.interface, &name_buffer) orelse return self.missing();
        if (!blocklist.validName(self.name)) return blocklist.refuseName(self.stderr, self.name);
        self.row = self.lists.find(self.name);
        if (self.row == null and self.lists.items.len >= limits.lists) return self.refuseWord("list_limit", "");

        const file = list_file.ListFile.open(self.path) catch |err| return self.openFailed(err);
        defer file.close();
        var self_addresses: ?shared.self_addresses.SelfAddresses = null;
        defer if (self_addresses) |*list| list.deinit(self.allocator);
        if (!self.request.force) self_addresses = shared.self_addresses.read(self.allocator) catch |err| switch (err) {
            error.KernelUnavailable => null,
            error.OutOfMemory => {
                self.stderr.writeAll("error: out of memory while reading this host's addresses\n") catch {};
                return .client_error;
            },
        };
        const replaced = if (self.row) |row| if (row.loaded()) row.entries orelse 0 else 0 else 0;
        var check: Check = .{
            .self_addresses = self_addresses,
            .ssh_connection = sys.getenv("SSH_CONNECTION"),
            .lockout = !self.request.force,
            .min_v4 = if (self.request.allow_wide) null else limits.min_prefix_v4,
            .min_v6 = if (self.request.allow_wide) null else limits.min_prefix_v6,
            .room = if (self.lists.standing.entries) |held| (self.lists.standing.ceiling +| replaced) -| held else null,
        };
        const summary = switch (self.checkFile(file, &check)) {
            .summary => |summary| summary,
            .exit => |code| return code,
        };
        self.writeReading(summary, &check);
        const guarded = self.writeGuard(&check);
        const wide = self.writeWidth(&check);
        if ((guarded or wide) and !self.request.dry_run) return self.rejected(if (wide and !guarded) "too_wide" else null, null);

        const plan = switch (self.fetchPlan(summary.counts)) {
            .plan => |plan| plan,
            .exit => |code| return code,
        };
        defer plan.deinit();
        self.plan = plan.parsed.value;
        self.writePlan(plan.parsed.value, plan.raw.value);
        if (plan.parsed.value.refusal) |word| self.writeDaemonRefusal(word, "");
        if (self.request.dry_run) return self.dryRun(summary, &check, plan.raw.value, guarded or wide or plan.parsed.value.refusal != null);
        if (plan.parsed.value.refusal) |word| return self.rejected(word, null);
        if (self.guided and !self.confirm(&stdin.interface, summary.counts.total())) {
            self.human.writeAll("Nothing was loaded.\n") catch {};
            return self.rejected(null, null);
        }
        return self.send(file, summary);
    }

    // Does:  Asks one question on stderr and copies the trimmed answer; null at end of input or for an answer past the buffer.
    fn ask(self: *Session, reader: *std.Io.Reader, buffer: []u8, question: []const u8) ?[]const u8 {
        self.stderr.writeAll(question) catch {};
        const line = (reader.takeDelimiter('\n') catch return null) orelse return null;
        const answer = std.mem.trim(u8, line, " \t\r");
        if (answer.len > buffer.len) return null;
        @memcpy(buffer[0..answer.len], answer);
        return buffer[0..answer.len];
    }

    // Does:  Asks for the list name, offering the file's base name made into a valid name; an empty answer takes the offer.
    fn askName(self: *Session, reader: *std.Io.Reader, buffer: []u8) ?[]const u8 {
        var suggestion_buffer: [list_file.max_line_bytes]u8 = undefined;
        var question_buffer: [list_file.max_line_bytes + 32]u8 = undefined;
        const suggestion = self.suggestName(&suggestion_buffer);
        const question = if (suggestion) |name|
            std.fmt.bufPrint(&question_buffer, "List name [{s}]: ", .{name}) catch "List name: "
        else
            "List name: ";
        const answer = self.ask(reader, buffer, question) orelse return null;
        if (answer.len != 0) return answer;
        const name = suggestion orelse return answer;
        @memcpy(buffer[0..name.len], name);
        return buffer[0..name.len];
    }

    fn suggestName(self: *Session, buffer: []u8) ?[]const u8 {
        const base = std.fs.path.basename(self.path);
        const stem = base[0 .. std.mem.indexOfScalar(u8, base, '.') orelse base.len];
        const len = @min(stem.len, shared.types.list_name_bytes, buffer.len);
        for (stem[0..len], buffer[0..len]) |byte, *out| {
            const lower = std.ascii.toLower(byte);
            out.* = if (blocklist.nameByte(lower)) lower else '-';
        }
        const name = buffer[0..len];
        return if (blocklist.validName(name)) name else null;
    }

    fn missing(self: *Session) ExitCode {
        self.stderr.writeAll("error: blocklist load needs a file and --name <name>\n") catch {};
        return .client_error;
    }

    fn confirm(self: *Session, reader: *std.Io.Reader, total: u64) bool {
        var count_buffer: [32]u8 = undefined;
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        var question_buffer: [256]u8 = undefined;
        const question = std.fmt.bufPrint(&question_buffer, "Load {s} entries into {s}? [y/N] ", .{
            format.formatGrouped(&count_buffer, total),
            format.renderDiagnostic(&name_buffer, self.name),
        }) catch return false;
        var answer_buffer: [8]u8 = undefined;
        const answer = self.ask(reader, &answer_buffer, question) orelse return false;
        return std.ascii.eqlIgnoreCase(answer, "y") or std.ascii.eqlIgnoreCase(answer, "yes");
    }

    fn openFailed(self: *Session, err: list_file.OpenError) ExitCode {
        if (err == error.NotRegularFile) {
            self.refusalWords();
            format.writeEscaped(self.human, self.path) catch {};
            self.human.writeAll(" is not a regular file.\n") catch {};
            return self.rejected("not_regular_file", null);
        }
        self.stderr.writeAll("error: cannot open ") catch {};
        format.writeEscaped(self.stderr, self.path) catch {};
        self.stderr.print(": {s}\n", .{@errorName(err)}) catch {};
        return self.rejected(null, null);
    }

    fn readOptions(self: *const Session) list_file.Options {
        return .{ .max_bytes = list_file.bytes_per_entry *| self.lists.standing.ceiling, .header = self.request.header };
    }

    fn checkFile(self: *Session, file: list_file.ListFile, check: *Check) union(enum) { summary: list_file.Summary, exit: ExitCode } {
        const outcome = file.read(self.readOptions(), check) catch |err| switch (err) {
            error.PastRoom => return .{ .exit = self.pastRoom(check.room) },
        };
        switch (outcome) {
            .done => |summary| {
                if (summary.counts.total() != 0) return .{ .summary = summary };
                var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
                self.refusalWords();
                self.human.print("the file holds no entry. To remove a list: fail2zig blocklist remove {s}\n", .{format.renderDiagnostic(&name_buffer, self.name)}) catch {};
                return .{ .exit = self.rejected("empty", null) };
            },
            .bad_line => |bad| return .{ .exit = self.badLine(&bad) },
            .too_large => |bytes| return .{ .exit = self.tooLarge(bytes) },
            .header_on_json => {
                self.stderr.writeAll("error: --header applies to a file of lines, and this file is JSON\n") catch {};
                return .{ .exit = .client_error };
            },
            .read_failed => |err| return .{ .exit = self.readFailed(err) },
        }
    }

    fn pastRoom(self: *Session, room: ?u64) ExitCode {
        var room_buffer: [32]u8 = undefined;
        var held_buffer: [32]u8 = undefined;
        var ceiling_buffer: [32]u8 = undefined;
        const room_text = formatCount(&room_buffer, room);
        self.refusalWords();
        self.human.print("this load needs more than {s} entries and standing has room for {s}: {s} of {s} held.\n", .{
            room_text,
            room_text,
            formatCount(&held_buffer, self.lists.standing.entries),
            format.formatGrouped(&ceiling_buffer, self.lists.standing.ceiling),
        }) catch {};
        self.writeRaise(self.lists.standing.ceiling_setting);
        return self.rejected("ceiling", null);
    }

    fn writeRaise(self: *Session, setting: []const u8) void {
        var setting_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        self.human.print("Raise {s} in the configuration and reload to hold more.\n", .{format.renderDiagnostic(&setting_buffer, setting)}) catch {};
    }

    fn badLine(self: *Session, bad: *const list_file.BadLine) ExitCode {
        var line_buffer: [32]u8 = undefined;
        const line = format.formatGrouped(&line_buffer, bad.line);
        self.refusalWords();
        const out = self.human;
        switch (bad.kind) {
            .not_entry => {
                out.print("line {s} is not an address or a range: \"", .{line}) catch {};
                format.writeEscaped(out, bad.text()) catch {};
                out.writeAll("\"") catch {};
                if (bad.line == 1 and bad.form == .lines and !self.request.header) out.writeAll("; pass --header if the first line is a header") catch {};
                out.writeAll("\n") catch {};
            },
            .host_bits => {
                out.print("line {s}: ", .{line}) catch {};
                format.writeEscaped(out, bad.text()) catch {};
                out.writeAll(" has host bits set") catch {};
                if (bad.network) |network| {
                    var network_buffer: [64]u8 = undefined;
                    out.print("; write {s}", .{network.canonical(&network_buffer)}) catch {};
                }
                out.writeAll("\n") catch {};
            },
            .too_long => {
                var limit_buffer: [32]u8 = undefined;
                out.print("line {s} is longer than {s} bytes\n", .{ line, format.formatGrouped(&limit_buffer, list_file.max_line_bytes) }) catch {};
            },
            .json_shape => out.print("line {s}: a JSON list must be one array of strings\n", .{line}) catch {},
        }
        return self.rejected("bad_entry", bad.line);
    }

    fn tooLarge(self: *Session, bytes: u64) ExitCode {
        var size_buffer: [32]u8 = undefined;
        var limit_buffer: [32]u8 = undefined;
        var ceiling_buffer: [32]u8 = undefined;
        self.refusalWords();
        self.human.print("the file is {s}; a list file may be at most {s} ({d} bytes for each of the {s} entries standing can hold).\n", .{
            formatSize(&size_buffer, bytes),
            formatSize(&limit_buffer, self.readOptions().max_bytes),
            list_file.bytes_per_entry,
            format.formatGrouped(&ceiling_buffer, self.lists.standing.ceiling),
        }) catch {};
        return self.rejected("file_too_large", null);
    }

    fn readFailed(self: *Session, err: std.Io.File.ReadPositionalError) ExitCode {
        self.progress.end();
        self.stderr.writeAll("error: cannot read ") catch {};
        format.writeEscaped(self.stderr, self.path) catch {};
        self.stderr.print(": {s}\n", .{@errorName(err)}) catch {};
        return self.rejected(null, null);
    }

    fn writeReading(self: *Session, summary: list_file.Summary, check: *const Check) void {
        if (self.globals.output == .plain) {
            var widest_buffer: [64]u8 = undefined;
            return self.emit(.{ .file = fileView(summary, check, &widest_buffer) });
        }
        if (self.globals.output != .table) return;
        const out = self.stdout;
        var buffers: [8][32]u8 = undefined;
        const c = summary.counts;
        out.writeAll("Reading ") catch {};
        format.writeEscaped(out, self.path) catch {};
        out.print(" ... {s} entries ({s}, {s} lines)\n", .{
            format.formatGrouped(&buffers[0], c.total()),
            formatSize(&buffers[1], summary.bytes),
            format.formatGrouped(&buffers[2], summary.lines),
        }) catch {};
        out.print("  IPv4: {s} addresses, {s} ranges    IPv6: {s} addresses, {s} ranges\n", .{
            format.formatGrouped(&buffers[3], c.hosts_v4),
            format.formatGrouped(&buffers[4], c.nets_v4),
            format.formatGrouped(&buffers[5], c.hosts_v6),
            format.formatGrouped(&buffers[6], c.nets_v6),
        }) catch {};
        if (check.widest) |widest| {
            var entry_buffer: [64]u8 = undefined;
            out.print("  Widest entry: {s} (line {s})\n", .{ widest.entry.canonical(&entry_buffer), format.formatGrouped(&buffers[7], widest.line) }) catch {};
        }
        out.print("  SHA-256: {s}\n", .{std.fmt.bytesToHex(summary.sha256, .lower)}) catch {};
    }

    // Does:  Writes the lockout guard's refusal when it found entries or could not see every host address; true when it refuses.
    fn writeGuard(self: *Session, check: *const Check) bool {
        if (check.guard_total == 0 and check.unverified == null) return false;
        if (self.globals.output == .plain) self.emit(.{ .guard = GuardView{ .check = check } });
        if (check.guard_total == 0) if (check.unverified) |why| {
            self.refusalWords();
            self.human.print("host address discovery was incomplete ({s}), so an entry may cover an address of this host.\n", .{guard.unverifiedText(why)}) catch {};
            self.human.writeAll("Use --force to load them anyway.\n") catch {};
            return true;
        };
        const shown = @min(check.guard_total, shown_hits);
        for (check.guard_hits[0..shown], 0..) |hit, index| {
            var line_buffer: [32]u8 = undefined;
            var entry_buffer: [64]u8 = undefined;
            if (index == 0) self.refusalWords() else self.human.writeAll("  ") catch {};
            self.human.print("line {s}: {s} covers {s} {f}\n", .{
                format.formatGrouped(&line_buffer, hit.line),
                hit.entry.canonical(&entry_buffer),
                guard.reasonText(hit.reason),
                hit.matched,
            }) catch {};
        }
        self.writeMore(check.guard_total - shown);
        self.human.writeAll("Use --force to load them anyway.\n") catch {};
        return true;
    }

    // Does:  Writes the width guard's refusal when an entry is wider than its family's limit; true when it refuses.
    fn writeWidth(self: *Session, check: *const Check) bool {
        if (check.width_total == 0) return false;
        if (self.globals.output == .plain) self.emit(.{ .width = WidthView{ .check = check } });
        const shown = @min(check.width_total, shown_hits);
        for (check.width_hits[0..shown], 0..) |hit, index| {
            var line_buffer: [32]u8 = undefined;
            var entry_buffer: [64]u8 = undefined;
            if (index == 0) self.refusalWords() else self.human.writeAll("  ") catch {};
            self.human.print("line {s}: {s} is wider than a list entry may be (/{d})\n", .{
                format.formatGrouped(&line_buffer, hit.line),
                hit.entry.canonical(&entry_buffer),
                hit.limit,
            }) catch {};
        }
        self.writeMore(check.width_total - shown);
        self.human.writeAll("Use --allow-wide to load them anyway.\n") catch {};
        return true;
    }

    fn writeMore(self: *Session, more: u64) void {
        if (more == 0) return;
        var count_buffer: [32]u8 = undefined;
        self.human.print("and {s} more entr{s}\n", .{ format.formatGrouped(&count_buffer, more), if (more == 1) "y" else "ies" }) catch {};
    }

    fn fetchPlan(self: *Session, counts: list_file.Counts) union(enum) { plan: Fetched, exit: ExitCode } {
        var body_bytes: [shared.protocol.max_request_body]u8 = undefined;
        var stream: std.Io.Writer = .fixed(&body_bytes);
        std.json.Stringify.value(.{
            .schema_version = @as(u32, 1),
            .kind = "blocklist_plan",
            .name = self.name,
            .hosts_v4 = counts.hosts_v4,
            .nets_v4 = counts.nets_v4,
            .hosts_v6 = counts.hosts_v6,
            .nets_v6 = counts.nets_v6,
        }, .{}, &stream) catch return .{ .exit = .client_error };
        var diag: socket.DiagBuf = .{};
        const reply = blocklist.query(self.allocator, self.globals, stream.buffered(), &diag) catch {
            self.stderr.print("error: {s}\n", .{diag.message()}) catch {};
            return .{ .exit = .connection_failed };
        };
        defer reply.deinit(self.allocator);
        const payload = switch (reply) {
            .ok => |ok| ok.payload,
            .err => |refused| return .{ .exit = blocklist.printRefused(self.stderr, self.globals, .{ .enabled = false }, refused) },
        };
        const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true, .allocate = .alloc_always };
        const parsed = std.json.parseFromSlice(Plan, self.allocator, payload, options) catch return .{ .exit = self.malformed("blocklist_plan") };
        const raw = std.json.parseFromSlice(std.json.Value, self.allocator, payload, options) catch {
            parsed.deinit();
            return .{ .exit = self.malformed("blocklist_plan") };
        };
        return .{ .plan = .{ .parsed = parsed, .raw = raw } };
    }

    fn malformed(self: *Session, kind: []const u8) ExitCode {
        self.stderr.print("error: malformed {s} response from daemon\n", .{kind}) catch {};
        return .daemon_error;
    }

    fn writePlan(self: *Session, plan: Plan, raw: std.json.Value) void {
        if (self.globals.output == .plain) return self.emit(.{ .plan = raw });
        if (self.globals.output != .table) return;
        const out = self.stdout;
        var buffers: [5][32]u8 = undefined;
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        var time_buffer: [36]u8 = undefined;
        if (plan.replaces) |replaces| out.print("This replaces list {s} ({s} entries, loaded {s}).\n", .{
            format.renderDiagnostic(&name_buffer, self.name),
            format.formatGrouped(&buffers[0], replaces.entries),
            format.formatUtcZone(&time_buffer, replaces.loaded_us),
        }) catch {};
        const state_size = formatSize(&buffers[2], plan.estimate.state_bytes);
        if (plan.estimate.kernel_bytes) |kernel_bytes|
            out.print("It will take about {s} of kernel memory and about {s} of the state file.\n", .{ formatSize(&buffers[1], kernel_bytes), state_size }) catch {}
        else
            out.print("It will take an unknown amount of kernel memory and about {s} of the state file.\n", .{state_size}) catch {};
        out.print("Standing after the load: {s} of {s} entries.\n", .{
            formatCount(&buffers[3], plan.standing_after),
            format.formatGrouped(&buffers[4], plan.ceiling),
        }) catch {};
    }

    // Does:  Writes the line for a refusal word the plan or the begin answered, in the words the catalogue gives it.
    fn writeDaemonRefusal(self: *Session, word: []const u8, reason: []const u8) void {
        var count_buffers: [4][32]u8 = undefined;
        self.refusalWords();
        if (std.mem.eql(u8, word, "ceiling")) if (self.plan) |plan| {
            const replaced = if (plan.replaces) |replaces| replaces.entries else 0;
            const room = if (plan.standing_entries) |held| (plan.ceiling +| replaced) -| held else null;
            self.human.print("this load needs {s} entries and standing has room for {s}: {s} of {s} held.\n", .{
                format.formatGrouped(&count_buffers[0], plan.entries),
                formatCount(&count_buffers[1], room),
                formatCount(&count_buffers[2], plan.standing_entries),
                format.formatGrouped(&count_buffers[3], plan.ceiling),
            }) catch {};
            return self.writeRaise(plan.ceiling_setting);
        };
        if (std.mem.eql(u8, word, "standing_unavailable"))
            return self.human.writeAll("standing bans need ipset on the iptables backend. Install ipset and restart fail2zig.\n") catch {};
        if (std.mem.eql(u8, word, "list_limit"))
            return self.human.print("{d} lists are held, the most allowed. Remove one first: fail2zig blocklist list\n", .{self.lists.limits.lists}) catch {};
        if (std.mem.eql(u8, word, "load_running")) return blocklist.writeRunningNow(self.allocator, self.globals, self.human);
        if (std.mem.eql(u8, word, "empty")) {
            var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
            return self.human.print("the file holds no entry. To remove a list: fail2zig blocklist remove {s}\n", .{format.renderDiagnostic(&name_buffer, self.name)}) catch {};
        }
        if (std.mem.eql(u8, word, "storage_capacity") and reason.len == 0) return self.human.writeAll("StorageCapacity\n") catch {};
        blocklist.writeLine(self.human, "", &.{if (reason.len != 0) reason else word}, "");
    }

    fn dryRun(self: *Session, summary: list_file.Summary, check: *const Check, plan: std.json.Value, refused: bool) ExitCode {
        switch (self.globals.output) {
            .table => self.stdout.writeAll("Dry run: nothing was loaded.\n") catch {},
            .plain => {},
            .json => {
                var widest_buffer: [64]u8 = undefined;
                self.emit(.{
                    .schema_version = @as(u32, 1),
                    .file = fileView(summary, check, &widest_buffer),
                    .guard = if (check.lockout) GuardView{ .check = check } else null,
                    .width = if (check.min_v4 != null or check.min_v6 != null) WidthView{ .check = check } else null,
                    .plan = plan,
                });
            },
        }
        return if (refused) .daemon_error else .success;
    }

    fn send(self: *Session, file: list_file.ListFile, first: list_file.Summary) ExitCode {
        const total = first.counts.total();
        const sha_hex = std.fmt.bytesToHex(first.sha256, .lower);
        self.setSignals();
        defer self.restoreSignals();
        var lost: socket.DiagBuf = .{};
        const begin = switch (blocklist.admin(self.allocator, self.globals, self.stderr, .{
            .kind = "blocklist_load_begin",
            .name = self.name,
            .entries = total,
            .sha256 = &sha_hex,
            .allow_wide = if (self.request.allow_wide) true else null,
        }, &lost)) {
            .answer => |answer| answer,
            .exit => |code| return code,
            .lost => return self.lostBeforeCommit(),
        };
        defer begin.response.deinit(self.allocator);
        defer begin.parsed.deinit();
        const outcome = begin.parsed.value;
        self.begin_id = outcome.request_id;
        if (!outcome.is("applied")) {
            self.writeDaemonRefusal(outcome.refusal orelse outcome.outcome, if (outcome.reasons.len != 0) outcome.reasons[0] else "");
            return self.rejected(outcome.refusal, null);
        }
        const load_id = outcome.load_id orelse return self.malformed("blocklist_load_begin");
        if (caught_signal.load(.acquire) != 0) return self.cancelled(load_id);

        var sender: Sender = .{ .session = self, .load_id = load_id, .declared = total, .chunk_entries = self.lists.limits.chunk_entries };
        const outcome_2 = file.read(self.readOptions(), &sender) catch |err| return self.stopped(&sender, err);
        switch (outcome_2) {
            .done => |second| if (!std.mem.eql(u8, &second.sha256, &first.sha256) or sender.sent != total) return self.changed(load_id, null),
            .bad_line => |bad| return self.changed(load_id, bad.line),
            .too_large, .header_on_json => return self.changed(load_id, null),
            .read_failed => |err| {
                self.abort(load_id);
                return self.readFailed(err);
            },
        }
        if (sender.pending != 0) sender.flush() catch |err| return self.stopped(&sender, err);
        return self.commit(load_id, total);
    }

    fn stopped(self: *Session, sender: *const Sender, err: Sender.Stop) ExitCode {
        switch (err) {
            error.Interrupted => return self.cancelled(sender.load_id),
            error.Changed => return self.changed(sender.load_id, null),
            error.Lost => return self.lostBeforeCommit(),
            error.NoLoad => return self.abandoned(),
            error.Refused => {
                self.abort(sender.load_id);
                self.refusalWords();
                self.human.print("{s}\n", .{sender.reason()}) catch {};
                self.stillHolds();
                return self.rejected(sender.word(), null);
            },
        }
    }

    fn commit(self: *Session, load_id: u64, sent: u64) ExitCode {
        var lost: socket.DiagBuf = .{};
        const answer = blocklist.admin(self.allocator, self.globals, self.stderr, .{ .kind = "blocklist_load_commit", .load_id = load_id, .entries_sent = sent }, &lost);
        self.restoreSignals();
        const signal = caught_signal.load(.acquire);
        // Why: An interrupt after the commit was sent ends the client only; the default action is restored and the signal raised again.
        if (signal != 0) std.posix.raise(@fromBackingInt(@intCast(signal))) catch |err| {
            self.stderr.print("warning: the interrupt could not end the client ({s}); following the load\n", .{@errorName(err)}) catch {};
        };
        const reply = switch (answer) {
            .answer => |reply| reply,
            .exit => |code| {
                if (code == .connection_failed) return self.lostBeforeCommit();
                return code;
            },
            .lost => {
                self.progress.end();
                self.stderr.writeAll("error: lost contact with the daemon at the commit; see fail2zig blocklist list\n") catch {};
                self.document("uncertain", null, null, null);
                return .uncertain_effect;
            },
        };
        defer reply.response.deinit(self.allocator);
        defer reply.parsed.deinit();
        const outcome = reply.parsed.value;
        if (outcome.refused("no_load")) return self.abandoned();
        if (!outcome.is("pending") and !outcome.is("applied")) {
            self.abort(load_id);
            self.refusalWords();
            blocklist.writeLine(self.human, "", &.{outcome.reason()}, "");
            self.stillHolds();
            return self.rejected(outcome.refusal, null);
        }
        const ids = [_][]const u8{ self.begin_id orelse "", outcome.request_id orelse "" };
        return switch (blocklist.follow(self.allocator, self.globals, .{ .name = self.name, .request_ids = &ids, .load_id = load_id }, &self.progress)) {
            .published => |published| self.done(published, sent),
            .superseded, .removed => superseded: {
                var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
                self.human.print("Superseded: another load replaced list {s}; see fail2zig blocklist list\n", .{format.renderDiagnostic(&name_buffer, self.name)}) catch {};
                break :superseded self.rejected(null, null);
            },
            .ended => |word| ended: {
                self.refusalWords();
                self.human.print("the load {s} after its commit; see fail2zig blocklist list\n", .{word.text()}) catch {};
                break :ended self.rejected(null, null);
            },
            .lost => lost_after: {
                self.stderr.writeAll("error: lost contact with the daemon after the load was committed; see fail2zig blocklist list\n") catch {};
                self.document("uncertain", null, null, null);
                break :lost_after .uncertain_effect;
            },
        };
    }

    fn done(self: *Session, reply: shared.Response, sent: u64) ExitCode {
        defer reply.deinit(self.allocator);
        const payload = reply.ok.payload;
        const parsed = blocklist.parseLists(self.allocator, payload) orelse return self.malformed("blocklists");
        defer parsed.deinit();
        const row = parsed.value.find(self.name) orelse return self.malformed("blocklists");
        const confirmed = if (row.set) |set| set.confirmed == true else false;
        const code: ExitCode = if (confirmed) .success else .partial_effect;
        if (self.globals.output != .table) {
            const value = std.json.parseFromSlice(std.json.Value, self.allocator, payload, .{ .allocate = .alloc_always }) catch return self.malformed("blocklists");
            defer value.deinit();
            self.document("applied", null, null, rowValue(value.value, self.name));
            return code;
        }
        const out = self.stdout;
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        var count_buffers: [3][32]u8 = undefined;
        var time_buffer: [36]u8 = undefined;
        const held = row.entries orelse sent;
        self.color.on(out, format.Color.green) catch {};
        out.writeAll("Done.") catch {};
        self.color.off(out) catch {};
        out.print(" List {s} holds {s} entries", .{ format.renderDiagnostic(&name_buffer, self.name), format.formatGrouped(&count_buffers[0], held) }) catch {};
        if (held < sent) out.print(" ({s} in the file; {s} were duplicates)", .{
            format.formatGrouped(&count_buffers[1], sent),
            format.formatGrouped(&count_buffers[2], sent - held),
        }) catch {};
        if (confirmed) {
            // Why: The set's own confirmation time can be older than this load, so the line gives when this list was loaded.
            out.print(", confirmed loaded {s}.\n", .{format.formatUtcZone(&time_buffer, row.loaded_us)}) catch {};
            return code;
        }
        out.print(", loaded {s}; its set is ", .{format.formatUtcZone(&time_buffer, row.loaded_us)}) catch {};
        self.color.on(out, format.Color.yellow) catch {};
        out.writeAll("NOT CONFIRMED") catch {};
        self.color.off(out) catch {};
        out.writeAll(".\n") catch {};
        return code;
    }

    fn cancelled(self: *Session, load_id: u64) ExitCode {
        self.abort(load_id);
        self.progress.end();
        self.color.on(self.human, format.Color.yellow) catch {};
        self.human.writeAll("Cancelled.") catch {};
        self.color.off(self.human) catch {};
        self.human.writeAll(" Nothing was loaded.\n") catch {};
        self.stillHolds();
        return self.rejected(null, null);
    }

    fn changed(self: *Session, load_id: u64, line: ?u64) ExitCode {
        self.abort(load_id);
        self.refusalWords();
        self.human.writeAll("the file changed while it was being loaded. Nothing was loaded; load it again.\n") catch {};
        self.stillHolds();
        return self.rejected("file_changed", line);
    }

    fn lostBeforeCommit(self: *Session) ExitCode {
        self.progress.end();
        self.stderr.writeAll("error: lost contact with the daemon during the load; it was not committed, so nothing was loaded\n") catch {};
        self.stillHoldsOn(self.stderr);
        return .connection_failed;
    }

    // Does:  Writes why the daemon ended this load, by the cause its list row gives; a cause it cannot read is left out.
    fn abandoned(self: *Session) ExitCode {
        var cause: []const u8 = "";
        var diag: socket.DiagBuf = .{};
        if (blocklist.query(self.allocator, self.globals, blocklist.lists_body, &diag)) |response| {
            defer response.deinit(self.allocator);
            if (response == .ok) if (blocklist.parseLists(self.allocator, response.ok.payload)) |parsed| {
                defer parsed.deinit();
                if (parsed.value.find(self.name)) |row| if (row.load) |load| if (std.mem.eql(u8, load.request_id orelse "", self.begin_id orelse "")) {
                    const refusal = load.refusal orelse "";
                    if (std.mem.eql(u8, refusal, "idle")) cause = " (no data for 60 s)";
                    if (std.mem.eql(u8, refusal, "restart")) cause = " (the daemon restarted)";
                    if (std.mem.eql(u8, refusal, "aborted")) cause = " (it was aborted)";
                };
            };
        } else |_| {}
        self.refusalWords();
        self.human.print("the daemon abandoned this load{s}. Run it again.\n", .{cause}) catch {};
        self.stillHolds();
        return self.rejected("no_load", null);
    }

    // Does:  Sends the abort for a load that will not be committed; the daemon also abandons it when it goes idle.
    fn abort(self: *Session, load_id: u64) void {
        var lost: socket.DiagBuf = .{};
        switch (blocklist.admin(self.allocator, self.globals, self.stderr, .{ .kind = "blocklist_load_abort", .load_id = load_id }, &lost)) {
            .answer => |answer| {
                answer.response.deinit(self.allocator);
                answer.parsed.deinit();
            },
            .exit => {},
            .lost => self.stderr.print("error: the abort got no answer: {s}\n", .{lost.message()}) catch {},
        }
    }

    fn stillHolds(self: *Session) void {
        self.stillHoldsOn(self.human);
    }

    fn stillHoldsOn(self: *Session, writer: *std.Io.Writer) void {
        var name_buffer: [format.diagnostic_max_bytes]u8 = undefined;
        const name = format.renderDiagnostic(&name_buffer, self.name);
        if (self.row) |row| if (row.loaded()) {
            var time_buffer: [36]u8 = undefined;
            writer.print("List {s} still holds its edition of {s}.\n", .{ name, format.formatUtcZone(&time_buffer, row.loaded_us) }) catch {};
            return;
        };
        writer.print("No edition of {s} is in force.\n", .{name}) catch {};
    }

    fn refusalWords(self: *Session) void {
        self.progress.end();
        blocklist.writeRefusal(self.human, self.color, "Not loaded:");
    }

    fn refuseWord(self: *Session, word: []const u8, reason: []const u8) ExitCode {
        self.writeDaemonRefusal(word, reason);
        return self.rejected(word, null);
    }

    fn rejected(self: *Session, word: ?[]const u8, line: ?u64) ExitCode {
        self.document("rejected", word, line, null);
        return .daemon_error;
    }

    // Does:  Writes the load's one json document, or its outcome as plain keys; table output has none.
    fn document(self: *Session, outcome: []const u8, refusal: ?[]const u8, line: ?u64, list: ?std.json.Value) void {
        self.emit(.{
            .schema_version = @as(u32, 1),
            .kind = "blocklist_load",
            .outcome = outcome,
            .request_id = self.begin_id,
            .refusal = refusal,
            .line = line,
            .list = list,
        });
    }

    // Does:  Writes a value as one json document, or as plain key lines decoded from the same json; table output writes nothing.
    fn emit(self: *Session, value: anytype) void {
        if (self.globals.output == .table) return;
        var text: std.Io.Writer.Allocating = .init(self.allocator);
        defer text.deinit();
        std.json.Stringify.value(value, .{}, &text.writer) catch {
            self.stderr.writeAll("error: out of memory while writing the output\n") catch {};
            return;
        };
        if (self.globals.output == .json) {
            self.stdout.print("{s}\n", .{text.written()}) catch {};
            return;
        }
        const parsed = std.json.parseFromSlice(std.json.Value, self.allocator, text.written(), .{ .allocate = .alloc_always }) catch {
            self.stderr.writeAll("error: out of memory while writing the output\n") catch {};
            return;
        };
        defer parsed.deinit();
        format.plainObject(self.stdout, parsed.value) catch {};
    }

    fn setSignals(self: *Session) void {
        caught_signal.store(0, .release);
        const action: std.posix.Sigaction = .{ .handler = .{ .handler = onSignal }, .mask = std.posix.sigemptyset(), .flags = std.posix.SA.RESTART };
        std.posix.sigaction(.INT, &action, &self.old_int);
        std.posix.sigaction(.TERM, &action, &self.old_term);
        self.signals_set = true;
    }

    fn restoreSignals(self: *Session) void {
        if (!self.signals_set) return;
        std.posix.sigaction(.INT, &self.old_int, null);
        std.posix.sigaction(.TERM, &self.old_term, null);
        self.signals_set = false;
    }
};

// Does:  The checking pass's view of each entry: the lockout and width guards, the widest entry, and the room left under the ceiling.
const Check = struct {
    // Does:  The host's addresses; null with lockout set means they could not be read, which the guard reports as unverified.
    self_addresses: ?shared.self_addresses.SelfAddresses,
    ssh_connection: ?[]const u8,
    lockout: bool,
    min_v4: ?u8,
    min_v6: ?u8,
    // Does:  Entries that fit under the ceiling; null when the daemon has not sampled its count, so the plan judges the ceiling alone.
    room: ?u64,
    seen: u64 = 0,
    guard_hits: [shown_hits]GuardHit = undefined,
    guard_total: u64 = 0,
    unverified: ?guard.Unverified = null,
    width_hits: [shown_hits]WidthHit = undefined,
    width_total: u64 = 0,
    widest: ?Widest = null,

    pub fn entry(self: *Check, item: IgnoreEntry, line: u64) error{PastRoom}!void {
        self.seen += 1;
        if (self.room) |room| if (self.seen > room) return error.PastRoom;
        const bits = hostBits(item);
        const wider = if (self.widest) |widest| bits > hostBits(widest.entry) else bits != 0;
        if (wider) self.widest = .{ .entry = item, .line = line };
        if (self.lockout) switch (guard.check(item, self.self_addresses, self.ssh_connection)) {
            .allowed => {},
            .protected => |hit| {
                if (self.guard_total < shown_hits) self.guard_hits[self.guard_total] = .{ .entry = item, .line = line, .reason = hit.reason, .matched = hit.matched };
                self.guard_total += 1;
            },
            .unverified => |why| self.unverified = why,
        };
        const limit = switch (item.family) {
            .v4 => self.min_v4,
            .v6 => self.min_v6,
        } orelse return;
        if (item.prefix >= limit) return;
        if (self.width_total < shown_hits) self.width_hits[self.width_total] = .{ .entry = item, .line = line, .limit = limit };
        self.width_total += 1;
    }

    fn hostBits(item: IgnoreEntry) u8 {
        const full: u8 = if (item.family == .v4) 32 else 128;
        return full - item.prefix;
    }
};

// Does:  The sending pass: canonical entries gathered into chunks, each sent and answered before the next is gathered.
const Sender = struct {
    session: *Session,
    load_id: u64,
    declared: u64,
    chunk_entries: u64,
    chunk: u64 = 0,
    sent: u64 = 0,
    pending: u64 = 0,
    body: [shared.protocol.max_request_body]u8 = undefined,
    len: usize = 0,
    reason_buffer: [format.diagnostic_max_bytes]u8 = undefined,
    reason_len: usize = 0,
    word_buffer: [32]u8 = undefined,
    word_len: usize = 0,

    const Stop = error{ Interrupted, Changed, Lost, NoLoad, Refused };
    const closing = "]}";

    pub fn entry(self: *Sender, item: IgnoreEntry, _: u64) Stop!void {
        if (caught_signal.load(.acquire) != 0) return error.Interrupted;
        self.sent += 1;
        if (self.sent > self.declared) return error.Changed;
        var text_buffer: [64]u8 = undefined;
        const text = item.canonical(&text_buffer);
        const need = text.len + 3 + closing.len;
        if (self.pending == self.chunk_entries or (self.pending != 0 and self.len + need > self.body.len)) try self.flush();
        if (self.pending == 0) {
            // Why: The prefix holds two u64 values in at most 20 digits each, far under the 16 KiB request body.
            const prefix = std.fmt.bufPrint(&self.body, "{{\"schema_version\":1,\"load_id\":{d},\"chunk\":{d},\"entries\":[", .{ self.load_id, self.chunk }) catch unreachable;
            self.len = prefix.len;
        } else self.append(",");
        self.append("\"");
        self.append(text);
        self.append("\"");
        self.pending += 1;
    }

    fn append(self: *Sender, bytes: []const u8) void {
        @memcpy(self.body[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    // Does:  Sends the gathered chunk on a new connection each try, three tries in all, and takes the progress from its answer.
    fn flush(self: *Sender) Stop!void {
        self.append(closing);
        const body = shared.Command.Body.init(self.body[0..self.len]) catch return self.refuse("the chunk is larger than a request body may be", "");
        const command: shared.Command = .{ .load_v1 = body };
        const session = self.session;
        var tries: usize = 0;
        while (tries < chunk_sends) : (tries += 1) {
            var diag: socket.DiagBuf = .{};
            var client = socket.connect(session.allocator, session.globals.socket_path, session.globals.timeout_ms, &diag) catch continue;
            defer client.close();
            const response = client.sendCommand(command) catch continue;
            defer response.deinit(session.allocator);
            try self.answered(response);
            self.chunk += 1;
            self.pending = 0;
            self.len = 0;
            return;
        }
        return error.Lost;
    }

    fn answered(self: *Sender, response: shared.Response) Stop!void {
        const allocator = self.session.allocator;
        switch (response) {
            .ok => |ok| {
                const reply = std.json.parseFromSlice(ChunkReply, allocator, ok.payload, .{ .ignore_unknown_fields = true }) catch return self.refuse("malformed chunk response from daemon", "");
                defer reply.deinit();
                if (reply.value.load_id != self.load_id or reply.value.chunk != self.chunk) return self.refuse("malformed chunk response from daemon", "");
                const percent = if (self.declared == 0) 100 else @min(reply.value.received, self.declared) * 100 / self.declared;
                self.session.progress.show("Sending", "", "send", percent);
            },
            .err => |refused| {
                const outcome = std.json.parseFromSlice(blocklist.Outcome, allocator, refused.message, .{ .ignore_unknown_fields = true, .allocate = .alloc_always }) catch
                    return self.refuse(refused.message, "");
                defer outcome.deinit();
                if (outcome.value.refused("no_load")) return error.NoLoad;
                return self.refuse(outcome.value.reason(), outcome.value.refusal orelse "");
            },
        }
    }

    fn refuse(self: *Sender, text: []const u8, refusal: []const u8) Stop {
        self.reason_len = format.renderDiagnostic(&self.reason_buffer, text).len;
        self.word_len = @min(refusal.len, self.word_buffer.len);
        @memcpy(self.word_buffer[0..self.word_len], refusal[0..self.word_len]);
        return error.Refused;
    }

    fn reason(self: *const Sender) []const u8 {
        return self.reason_buffer[0..self.reason_len];
    }

    fn word(self: *const Sender) ?[]const u8 {
        return if (self.word_len == 0) null else self.word_buffer[0..self.word_len];
    }
};

fn fileView(summary: list_file.Summary, check: *const Check, widest_buffer: *[64]u8) FileView {
    const c = summary.counts;
    var view: FileView = .{
        .form = @tagName(summary.form),
        .entries = c.total(),
        .lines = summary.lines,
        .bytes = summary.bytes,
        .hosts_v4 = c.hosts_v4,
        .nets_v4 = c.nets_v4,
        .hosts_v6 = c.hosts_v6,
        .nets_v6 = c.nets_v6,
        .widest = null,
        .widest_line = null,
        .sha256 = std.fmt.bytesToHex(summary.sha256, .lower),
    };
    if (check.widest) |widest| {
        view.widest = widest.entry.canonical(widest_buffer);
        view.widest_line = widest.line;
    }
    return view;
}

const FileView = struct {
    form: []const u8,
    entries: u64,
    lines: u64,
    bytes: u64,
    hosts_v4: u64,
    nets_v4: u64,
    hosts_v6: u64,
    nets_v6: u64,
    widest: ?[]const u8,
    widest_line: ?u64,
    sha256: [64]u8,
};

// Does:  Writes the lockout guard's findings as json: the hits shown, the total and the discovery gap.
const GuardView = struct {
    check: *const Check,

    pub fn jsonStringify(self: GuardView, jw: anytype) !void {
        const check = self.check;
        try jw.beginObject();
        try jw.objectField("hits");
        try jw.beginArray();
        for (check.guard_hits[0..@min(check.guard_total, shown_hits)]) |hit| {
            var entry_buffer: [64]u8 = undefined;
            var matched_buffer: [64]u8 = undefined;
            const matched = std.fmt.bufPrint(&matched_buffer, "{f}", .{hit.matched}) catch "-";
            try jw.write(.{ .entry = hit.entry.canonical(&entry_buffer), .line = hit.line, .reason = @tagName(hit.reason), .matched = matched });
        }
        try jw.endArray();
        try jw.objectField("total");
        try jw.write(check.guard_total);
        try jw.objectField("unverified");
        try jw.write(if (check.unverified) |why| @tagName(why) else null);
        try jw.endObject();
    }
};

// Does:  Writes the width guard's findings as json: the hits shown and the total.
const WidthView = struct {
    check: *const Check,

    pub fn jsonStringify(self: WidthView, jw: anytype) !void {
        const check = self.check;
        try jw.beginObject();
        try jw.objectField("hits");
        try jw.beginArray();
        for (check.width_hits[0..@min(check.width_total, shown_hits)]) |hit| {
            var entry_buffer: [64]u8 = undefined;
            try jw.write(.{ .entry = hit.entry.canonical(&entry_buffer), .line = hit.line });
        }
        try jw.endArray();
        try jw.objectField("total");
        try jw.write(check.width_total);
        try jw.endObject();
    }
};

// Does:  The row of the named list in a decoded blocklists reply, for the json document's list.
fn rowValue(reply: std.json.Value, name: []const u8) ?std.json.Value {
    const object = switch (reply) {
        .object => |object| object,
        else => return null,
    };
    const items = switch (object.get("items") orelse return null) {
        .array => |array| array.items,
        else => return null,
    };
    for (items) |item| switch (item) {
        .object => |row| if (row.get("name")) |value| if (value == .string and std.mem.eql(u8, value.string, name)) return item,
        else => {},
    };
    return null;
}
