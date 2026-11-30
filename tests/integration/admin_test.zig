// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Proves admin commands, jail pause and disable, owner release, migration cutover and rollback and history after pruning.
// Holds: Cases that touch firewall rules require a network namespace other than F2Z_NATIVE_PARENT_NETNS, then unshare a fresh one.

const std = @import("std");
const io = std.testing.io;
const shared_module = @import("shared");
const sys = @import("shared").sys;
const harness = @import("harness.zig");

const t = std.testing;
const exe = "zig-out/bin/fail2zig";
const failure = "Failed password for root from 203.0.113.7 port 22 ssh2";

const Run = struct {
    code: u8,
    stdout: []u8,
    stderr: []u8,
    fn deinit(self: Run, a: std.mem.Allocator) void {
        a.free(self.stdout);
        a.free(self.stderr);
    }
};

const AdminWireResponse = struct {
    code: u16,
    body: []const u8,
    fn deinit(self: AdminWireResponse, a: std.mem.Allocator) void {
        a.free(self.body);
    }
};

fn run(a: std.mem.Allocator, argv: []const []const u8) !Run {
    const r = try std.process.run(a, io, .{ .argv = argv, .stdout_limit = .limited(1 << 20), .stderr_limit = .limited(1 << 20) });
    return .{ .code = switch (r.term) {
        .exited => |c| c,
        else => 255,
    }, .stdout = r.stdout, .stderr = r.stderr };
}

fn writeConfig(h: *harness.Harness) !void {
    var file = try std.Io.Dir.cwd().createFile(io, h.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\native_ingestion = true
        \\state_file = "{s}"
        \\socket_path = "{s}"
        \\metrics_enabled = false
        \\[defaults]
        \\banaction = "log-only"
        \\maxretry = 2
        \\findtime = 600
        \\bantime = 60
        \\[jails.sshd]
        \\filter = "sshd"
        \\source = "file"
        \\timestamp = "undated"
        \\logpath = ["{s}"]
        \\
    , .{ h.state_path, h.socket_path, h.log_path });
}

fn admin(a: std.mem.Allocator, h: *harness.Harness, argv: []const []const u8) !Run {
    var full = std.array_list.Managed([]const u8).init(a);
    defer full.deinit();
    try full.appendSlice(&.{ exe, "--socket", h.socket_path, "--timeout", "5000", "--output", "json" });
    try full.appendSlice(argv);
    return run(a, full.items);
}

fn sendAdminFrame(a: std.mem.Allocator, h: *harness.Harness, request_id: [32]u8, body: []const u8) !AdminWireResponse {
    const shared = @import("shared");
    const stream = try (try std.Io.net.UnixAddress.init(h.socket_path)).connect(io);
    defer stream.close(io);
    const timeout = std.posix.timeval{ .sec = 5, .usec = 0 };
    try std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&timeout));
    var stream_write_buffer: [4096]u8 = undefined;
    var stream_writer = stream.writer(io, &stream_write_buffer);
    try shared.protocol.serializeCommand(.{ .admin_v1 = .{ .request_id = request_id, .body = try shared.Command.Body.init(body) } }, &stream_writer.interface);
    try stream_writer.interface.flush();
    var stream_read_buffer: [4096]u8 = undefined;
    var stream_reader = stream.reader(io, &stream_read_buffer);
    const response = try shared.protocol.deserializeResponse(&stream_reader.interface, a);
    return switch (response) {
        .ok => |ok| .{ .code = 200, .body = ok.payload },
        .err => |err| .{ .code = err.code, .body = err.message },
    };
}

fn generationFromStatus(status: []const u8) ![]const u8 {
    const start = (std.mem.indexOf(u8, status, "\"generation\":\"") orelse return error.MissingField) + 14;
    if (status.len - start < 64) return error.MissingField;
    return status[start .. start + 64];
}

fn waitHealthy(h: *harness.Harness) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < 10 * std.time.ns_per_s) {
        const s = try h.queryStatus();
        defer t.allocator.free(s);
        if (std.mem.indexOf(u8, s, "\"storage\":\"healthy\"") != null) return;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn waitListContains(h: *harness.Harness, needle: []const u8, timeout_ms: u64) !bool {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        const listing = try h.queryList();
        defer t.allocator.free(listing);
        if (std.mem.indexOf(u8, listing, needle) != null) return true;
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    return false;
}

fn waitRecords(h: *harness.Harness, minimum: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < 10 * std.time.ns_per_s) {
        const s = try h.queryStatus();
        defer t.allocator.free(s);
        if ((harness.parseJsonUintField(s, "committed_records") orelse 0) >= minimum) return;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn parseValue(a: std.mem.Allocator, bytes: []const u8) !std.json.Parsed(std.json.Value) {
    return std.json.parseFromSlice(std.json.Value, a, bytes, .{});
}

test "admin: prefix without address returns 400 and keeps serving" {
    const a = t.allocator;
    const shared = @import("shared");
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeConfig(&h);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitHealthy(&h);
    const status = try h.queryStatus();
    defer a.free(status);
    const start = (std.mem.indexOf(u8, status, "\"generation\":\"") orelse return error.MissingField) + 14;
    var buffer: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&buffer, "{{\"schema_version\":1,\"kind\":\"group_pause\",\"jail\":\"sshd\",\"prefix\":8,\"expected_generation\":\"{s}\",\"expected_mutation_revision\":0}}", .{status[start .. start + 64]});
    const stream = try (try std.Io.net.UnixAddress.init(h.socket_path)).connect(io);
    defer stream.close(io);
    const timeout = std.posix.timeval{ .sec = 2, .usec = 0 };
    try std.posix.setsockopt(stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&timeout));
    var stream_write_buffer: [4096]u8 = undefined;
    var stream_writer = stream.writer(io, &stream_write_buffer);
    try shared.protocol.serializeCommand(.{ .admin_v1 = .{ .request_id = @as([32]u8, @splat(32)), .body = try shared.Command.Body.init(body) } }, &stream_writer.interface);
    try stream_writer.interface.flush();
    var stream_read_buffer: [4096]u8 = undefined;
    var stream_reader = stream.reader(io, &stream_read_buffer);
    const response = try shared.protocol.deserializeResponse(&stream_reader.interface, a);
    switch (response) {
        .err => |err| {
            defer a.free(err.message);
            try t.expectEqual(@as(u16, 400), err.code);
            try t.expectEqualStrings("address is required", err.message);
        },
        .ok => |ok| {
            a.free(ok.payload);
            return error.TestUnexpectedResult;
        },
    }
    const after = try h.queryStatus();
    defer a.free(after);
    try t.expect(std.mem.indexOf(u8, after, "\"mutation_revision\":0") != null);
    const pause = try admin(a, &h, &.{ "jail", "pause", "sshd" });
    defer pause.deinit(a);
    try t.expectEqual(@as(u8, 0), pause.code);
}

test "admin: unrecorded outcome is uncertain and the request remains fresh" {
    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeConfig(&h);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitHealthy(&h);

    const status = try h.queryStatus();
    defer a.free(status);
    const generation = try generationFromStatus(status);
    var body_buffer: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buffer, "{{\"schema_version\":1,\"kind\":\"group_pause\",\"jail\":\"sshd\",\"expected_generation\":\"{s}\",\"expected_mutation_revision\":0}}", .{generation});
    const request_id = @as([32]u8, @splat(25));

    const engine = @import("engine");
    var probe = try engine.native_store_mod.Store.open(a, h.state_path);
    defer probe.close();
    try probe.inspectExec(
        "CREATE TRIGGER fail_admin_outcome BEFORE INSERT ON admin_requests " ++
            "BEGIN SELECT RAISE(FAIL,'injected outcome failure'); END;",
    );
    const uncertain = try sendAdminFrame(a, &h, request_id, body);
    defer uncertain.deinit(a);
    try t.expectEqual(@as(u16, 508), uncertain.code);
    try t.expect(std.mem.indexOf(u8, uncertain.body, "\"outcome\":\"uncertain\"") != null);
    try t.expect(std.mem.indexOf(u8, uncertain.body, "outcome not recorded") != null);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM admin_requests;"));
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states;"));
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT mutation_revision FROM admin_revision WHERE id=1;"));

    try probe.inspectExec("DROP TRIGGER fail_admin_outcome;");
    const applied = try sendAdminFrame(a, &h, request_id, body);
    defer applied.deinit(a);
    try t.expectEqual(@as(u16, 200), applied.code);
    try t.expect(std.mem.indexOf(u8, applied.body, "\"outcome\":\"applied\"") != null);
    try t.expect(std.mem.indexOf(u8, applied.body, "\"mutation_revision\":1") != null);
    const replayed = try sendAdminFrame(a, &h, request_id, body);
    defer replayed.deinit(a);
    try t.expectEqual(@as(u16, 200), replayed.code);
    try t.expect(std.mem.indexOf(u8, replayed.body, "\"mutation_revision\":1") != null);
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM admin_requests;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND paused=1;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT mutation_revision FROM admin_revision WHERE id=1;"));
}

test "admin: pause suppresses decisions while consuming records, resume re-admits, state survives restart" {
    const a = t.allocator;
    std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeConfig(&h);
    try h.startDaemon();
    try waitHealthy(&h);

    const paused = try admin(a, &h, &.{ "jail", "pause", "sshd" });
    defer paused.deinit(a);
    try t.expectEqual(@as(u8, 0), paused.code);
    const paused_doc = try parseValue(a, paused.stdout);
    defer paused_doc.deinit();
    try t.expectEqualStrings("group_pause", paused_doc.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", paused_doc.value.object.get("outcome").?.string);
    try t.expectEqual(@as(i64, 1), paused_doc.value.object.get("mutation_revision").?.integer);
    const jails = try admin(a, &h, &.{"jails"});
    defer jails.deinit(a);
    const paused_jails = try parseValue(a, jails.stdout);
    defer paused_jails.deinit();
    try t.expect(paused_jails.value.array.items[0].object.get("paused").?.bool);

    const before = try h.queryStatus();
    defer a.free(before);
    const committed = harness.parseJsonUintField(before, "committed_records") orelse 0;
    try h.writeLine(failure);
    try h.writeLine(failure);
    try h.writeLine(failure);
    try waitRecords(&h, committed + 3);
    try t.expect(!try waitListContains(&h, "203.0.113.7", 1500));

    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
    try h.startDaemon();
    try waitHealthy(&h);
    const after = try admin(a, &h, &.{"jails"});
    defer after.deinit(a);
    const after_doc = try parseValue(a, after.stdout);
    defer after_doc.deinit();
    try t.expect(after_doc.value.array.items[0].object.get("paused").?.bool);
    try h.writeLine(failure);
    try h.writeLine(failure);
    try t.expect(!try waitListContains(&h, "203.0.113.7", 1500));

    const resumed = try admin(a, &h, &.{ "jail", "resume", "sshd" });
    defer resumed.deinit(a);
    try t.expectEqual(@as(u8, 0), resumed.code);
    const resumed_doc = try parseValue(a, resumed.stdout);
    defer resumed_doc.deinit();
    try t.expectEqualStrings("group_resume", resumed_doc.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", resumed_doc.value.object.get("outcome").?.string);
    const resumed_jails = try admin(a, &h, &.{"jails"});
    defer resumed_jails.deinit(a);
    const resumed_jails_doc = try parseValue(a, resumed_jails.stdout);
    defer resumed_jails_doc.deinit();
    try t.expect(!resumed_jails_doc.value.array.items[0].object.get("paused").?.bool);
    try h.writeLine(failure);
    try h.writeLine(failure);
    try t.expect(try waitListContains(&h, "203.0.113.7", 8000));

    const decision_list = try admin(a, &h, &.{ "list", "--jail", "sshd" });
    defer decision_list.deinit(a);
    try t.expectEqual(@as(u8, 0), decision_list.code);
    const decision_doc = try parseValue(a, decision_list.stdout);
    defer decision_doc.deinit();
    try t.expectEqual(@as(usize, 1), decision_doc.value.array.items.len);
    const decision = decision_doc.value.array.items[0].object;
    try t.expectEqualStrings("sshd", decision.get("jail").?.string);
    try t.expect(!decision.get("enforced").?.bool);
    try t.expect(!decision.get("confirmed").?.bool);

    const empty_history = try admin(a, &h, &.{ "history", "--jail", "sshd", "--limit", "20" });
    defer empty_history.deinit(a);
    try t.expectEqual(@as(u8, 0), empty_history.code);
    const history_doc = try parseValue(a, empty_history.stdout);
    defer history_doc.deinit();
    const history = history_doc.value.object;
    try t.expectEqual(@as(i64, 1), history.get("schema_version").?.integer);
    try t.expectEqual(@as(usize, 0), history.get("items").?.array.items.len);
    try t.expect(history.get("next_cursor").? == .null);
    try t.expectEqual(@as(usize, 64), history.get("generation").?.string.len);

    const reset = try admin(a, &h, &.{ "history", "reset", "203.0.113.7", "--jail", "sshd" });
    defer reset.deinit(a);
    try t.expectEqual(@as(u8, 0), reset.code);
    const reset_doc = try parseValue(a, reset.stdout);
    defer reset_doc.deinit();
    try t.expectEqual(@as(i64, 1), reset_doc.value.object.get("schema_version").?.integer);
    try t.expectEqualStrings("history_reset", reset_doc.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", reset_doc.value.object.get("outcome").?.string);
    try t.expectEqual(@as(i64, 3), reset_doc.value.object.get("mutation_revision").?.integer);
    const status = try h.queryStatus();
    defer a.free(status);
    try t.expect(std.mem.indexOf(u8, status, "\"mutation_revision\":3") != null);

    const disabled = try admin(a, &h, &.{ "jail", "disable", "sshd" });
    defer disabled.deinit(a);
    try t.expectEqual(@as(u8, 0), disabled.code);
    const disabled_doc = try parseValue(a, disabled.stdout);
    defer disabled_doc.deinit();
    try t.expectEqualStrings("group_disable", disabled_doc.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", disabled_doc.value.object.get("outcome").?.string);
    const disabled_jails = try admin(a, &h, &.{"jails"});
    defer disabled_jails.deinit(a);
    const disabled_jails_doc = try parseValue(a, disabled_jails.stdout);
    defer disabled_jails_doc.deinit();
    try t.expect(!disabled_jails_doc.value.array.items[0].object.get("enabled").?.bool);

    const enabled = try admin(a, &h, &.{ "jail", "enable", "sshd" });
    defer enabled.deinit(a);
    try t.expectEqual(@as(u8, 0), enabled.code);
    const enabled_doc = try parseValue(a, enabled.stdout);
    defer enabled_doc.deinit();
    try t.expectEqualStrings("group_enable", enabled_doc.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", enabled_doc.value.object.get("outcome").?.string);
    const enabled_jails = try admin(a, &h, &.{"jails"});
    defer enabled_jails.deinit(a);
    const enabled_jails_doc = try parseValue(a, enabled_jails.stdout);
    defer enabled_jails_doc.deinit();
    try t.expect(enabled_jails_doc.value.array.items[0].object.get("enabled").?.bool);
    try t.expect(!enabled_jails_doc.value.array.items[0].object.get("paused").?.bool);
    _ = try h.stopDaemon();
}

test "admin: log-only bans are rejected, unknown jails are absent, legacy ids and stale revisions are refused" {
    const a = t.allocator;
    std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeConfig(&h);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitHealthy(&h);

    const ban = try admin(a, &h, &.{ "ban", "192.0.2.10", "--jail", "sshd" });
    defer ban.deinit(a);
    try t.expectEqual(@as(u8, 1), ban.code);
    const ban_doc = try parseValue(a, ban.stdout);
    defer ban_doc.deinit();
    const ban_root = ban_doc.value.object;
    try t.expectEqual(@as(i64, 1), ban_root.get("schema_version").?.integer);
    try t.expectEqualStrings("ban", ban_root.get("kind").?.string);
    try t.expectEqualStrings("rejected", ban_root.get("outcome").?.string);
    try t.expect(!ban_root.get("enforced").?.bool);
    try t.expect(ban_root.get("reasons").?.array.items.len >= 1);

    const unban = try admin(a, &h, &.{ "unban", "192.0.2.10", "--jail", "sshd" });
    defer unban.deinit(a);
    try t.expectEqual(@as(u8, 1), unban.code);
    const unban_doc = try parseValue(a, unban.stdout);
    defer unban_doc.deinit();
    const unban_root = unban_doc.value.object;
    try t.expectEqual(@as(i64, 1), unban_root.get("schema_version").?.integer);
    try t.expectEqualStrings("unban", unban_root.get("kind").?.string);
    try t.expectEqualStrings("rejected", unban_root.get("outcome").?.string);
    try t.expect(!unban_root.get("enforced").?.bool);
    try t.expect(unban_root.get("reasons").?.array.items.len >= 1);

    const unknown = try admin(a, &h, &.{ "jail", "pause", "nope" });
    defer unknown.deinit(a);
    try t.expectEqual(@as(u8, 1), unknown.code);
    try t.expect(std.mem.indexOf(u8, unknown.stdout, "\"outcome\":\"absent\"") != null);

    const nojail = try admin(a, &h, &.{ "ban", "192.0.2.10" });
    defer nojail.deinit(a);
    try t.expectEqual(@as(u8, 2), nojail.code);

    try t.expectError(error.UnexpectedResponse, h.sendCommand(.{ .ban = .{ .ip = try @import("shared").IpAddress.parse("192.0.2.10"), .jail = try @import("shared").JailId.fromSlice("sshd"), .duration = null } }));
    try t.expectError(error.UnexpectedResponse, h.sendCommand(.{ .unban = .{ .ip = try @import("shared").IpAddress.parse("192.0.2.10"), .jail = null } }));

    var stale_body: [512]u8 = undefined;
    const status = try h.queryStatus();
    defer a.free(status);
    const gen_start = (std.mem.indexOf(u8, status, "\"generation\":\"") orelse return error.MissingField) + 14;
    const generation = status[gen_start .. gen_start + 64];
    const body = try std.fmt.bufPrint(&stale_body, "{{\"schema_version\":1,\"kind\":\"group_pause\",\"jail\":\"sshd\",\"expected_generation\":\"{s}\",\"expected_mutation_revision\":99}}", .{generation});
    const request = @import("shared").Command.Request{ .request_id = @as([32]u8, @splat(9)), .body = try @import("shared").Command.Body.init(body) };
    try t.expectError(error.UnexpectedResponse, h.sendCommand(.{ .admin_v1 = request }));
    const jails = try admin(a, &h, &.{"jails"});
    defer jails.deinit(a);
    try t.expect(std.mem.indexOf(u8, jails.stdout, "\"paused\":false") != null);
}

const linux = std.os.linux;

fn writeEnforcingConfigForBackend(h: *harness.Harness, bantime: u32, backend: []const u8) !void {
    var file = try std.Io.Dir.cwd().createFile(io, h.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\native_ingestion = true
        \\state_file = "{s}"
        \\socket_path = "{s}"
        \\metrics_enabled = false
        \\firewall = "{s}"
        \\firewall_namespace = "/proc/{d}/ns/net"
        \\[defaults]
        \\enforce = true
        \\maxretry = 2
        \\findtime = 600
        \\bantime = {d}
        \\[jails.sshd]
        \\filter = "sshd"
        \\source = "file"
        \\timestamp = "undated"
        \\logpath = ["{s}"]
        \\
    , .{ h.state_path, h.socket_path, backend, linux.getpid(), bantime, h.log_path });
}

fn writeEnforcingConfig(h: *harness.Harness, bantime: u32) !void {
    return writeEnforcingConfigForBackend(h, bantime, "iptables");
}

fn writeOverlapConfig(h: *harness.Harness, bantime: u32) !void {
    var file = try std.Io.Dir.cwd().createFile(io, h.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\native_ingestion = true
        \\state_file = "{s}"
        \\socket_path = "{s}"
        \\metrics_enabled = false
        \\firewall = "iptables"
        \\firewall_namespace = "/proc/{d}/ns/net"
        \\[defaults]
        \\enforce = true
        \\maxretry = 2
        \\findtime = 600
        \\bantime = {d}
        \\[jails.sshd]
        \\filter = "sshd"
        \\source = "file"
        \\timestamp = "undated"
        \\logpath = ["{s}"]
        \\[jails.secondary]
        \\filter = "sshd"
        \\source = "file"
        \\timestamp = "undated"
        \\logpath = ["{s}"]
        \\maxretry = 100
        \\bantime = "permanent"
        \\
    , .{ h.state_path, h.socket_path, linux.getpid(), bantime, h.log_path, h.log_path });
}

fn kernelHas(a: std.mem.Allocator, needle: []const u8) !bool {
    const r = try run(a, &.{ "iptables", "-S" });
    defer r.deinit(a);
    return std.mem.indexOf(u8, r.stdout, needle) != null;
}

fn waitKernel(a: std.mem.Allocator, needle: []const u8, present: bool, timeout_ms: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        if (try kernelHas(a, needle) == present) return;
        shared_module.clock.sleep(100 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn nftKernelHas(a: std.mem.Allocator, needle: []const u8) !bool {
    const r = try run(a, &.{ "nft", "list", "ruleset" });
    defer r.deinit(a);
    if (r.code != 0) return error.NftReadbackFailed;
    return std.mem.indexOf(u8, r.stdout, needle) != null;
}

fn waitNftKernel(a: std.mem.Allocator, needle: []const u8, present: bool, timeout_ms: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        if (try nftKernelHas(a, needle) == present) return;
        shared_module.clock.sleep(100 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn waitReady(h: *harness.Harness, timeout_ms: u64) !void {
    const shared = @import("shared");
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        const health = try h.sendCommand(.{ .query_v1 = try shared.Command.Body.init("{\"schema_version\":1,\"kind\":\"health\"}") });
        defer t.allocator.free(health);
        if (std.mem.indexOf(u8, health, "\"ready\":true") != null) return;
        shared_module.clock.sleep(100 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn waitStatus(h: *harness.Harness, needle: []const u8) !void {
    return waitStatusFor(h, needle, 10_000);
}

fn waitStatusFor(h: *harness.Harness, needle: []const u8, timeout_ms: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        const s = try h.queryStatus();
        defer t.allocator.free(s);
        if (std.mem.indexOf(u8, s, needle) != null) return;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn waitListCount(h: *harness.Harness, expected: usize, timeout_ms: u64) ![]const u8 {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        const listing = try h.queryList();
        const parsed = parseValue(t.allocator, listing) catch {
            t.allocator.free(listing);
            return error.InvalidList;
        };
        const count = if (parsed.value == .array) parsed.value.array.items.len else 0;
        parsed.deinit();
        if (count == expected) return listing;
        t.allocator.free(listing);
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn waitActiveBans(h: *harness.Harness, expected: u32, timeout_ms: u64) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < timeout_ms * std.time.ns_per_ms) {
        const status = try h.queryStatus();
        defer t.allocator.free(status);
        if ((harness.parseJsonUintField(status, "active_bans") orelse std.math.maxInt(u32)) == expected) return;
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn ownerExpiry(items: []const std.json.Value, jail: []const u8) !i64 {
    for (items) |item| {
        const object = item.object;
        if (std.mem.eql(u8, object.get("jail").?.string, jail)) return object.get("expiry_us").?.integer;
    }
    return error.MissingOwner;
}

test "kernel: admin: nftables network ban list and unban preserve CIDR" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;

    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeEnforcingConfigForBackend(&h, 600, "nftables");
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);

    const ban = try admin(a, &h, &.{ "ban", "192.0.2.10", "--jail", "sshd", "--duration", "300", "--scope", "net", "192.0.2.0/24" });
    defer ban.deinit(a);
    try t.expectEqual(@as(u8, 0), ban.code);
    try waitNftKernel(a, "192.0.2.0/24", true, 5000);
    try t.expect(try waitListContains(&h, "\"ip\":\"192.0.2.0/24\"", 5000));

    const unban = try admin(a, &h, &.{ "unban", "192.0.2.10", "--jail", "sshd", "--scope", "net", "192.0.2.0/24" });
    defer unban.deinit(a);
    try t.expectEqual(@as(u8, 0), unban.code);
    const empty = try waitListCount(&h, 0, 5000);
    a.free(empty);
    try waitNftKernel(a, "192.0.2.0/24", false, 5000);
}

fn waitOverlapJailBans(h: *harness.Harness, sshd: u32, secondary: u32) !void {
    var timer = try shared_module.clock.Timer.start();
    while (timer.read() < 5 * std.time.ns_per_s) {
        const listed = try admin(t.allocator, h, &.{"jails"});
        defer listed.deinit(t.allocator);
        try t.expectEqual(@as(u8, 0), listed.code);
        const parsed = try parseValue(t.allocator, listed.stdout);
        defer parsed.deinit();
        try t.expectEqual(@as(usize, 2), parsed.value.array.items.len);
        var first = false;
        var second = false;
        for (parsed.value.array.items) |item| {
            const name = item.object.get("name").?.string;
            const count = item.object.get("active_bans") orelse continue;
            if (count != .integer) continue;
            if (std.mem.eql(u8, name, "sshd")) first = count.integer == @as(i64, sshd);
            if (std.mem.eql(u8, name, "secondary")) second = count.integer == @as(i64, secondary);
        }
        if (first and second) return;
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    return error.TimedOut;
}

fn expectKernelHostRules(a: std.mem.Allocator, address: []const u8, expected: usize) !void {
    const rules = try run(a, &.{ "iptables", "-S" });
    defer rules.deinit(a);
    try t.expectEqual(@as(u8, 0), rules.code);
    var lines = std.mem.splitScalar(u8, rules.stdout, '\n');
    var count: usize = 0;
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "-A ") and std.mem.indexOf(u8, line, address) != null) count += 1;
    }
    try t.expectEqual(expected, count);
}

test "kernel: admin: shared-owner unban preserves finite and permanent protection" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;

    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeOverlapConfig(&h, 600);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);

    try h.writeLine(failure);
    try h.writeLine(failure);
    try waitKernel(a, "203.0.113.7", true, 8000);
    const detected = try waitListCount(&h, 1, 8000);
    defer a.free(detected);
    {
        const document = try parseValue(a, detected);
        defer document.deinit();
        const item = document.value.array.items[0].object;
        try t.expectEqualStrings("sshd", item.get("jail").?.string);
        try t.expect(item.get("confirmed").?.bool);
    }
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 1, 0);
    try expectKernelHostRules(a, "203.0.113.7", 1);

    const replaced = try admin(a, &h, &.{ "ban", "203.0.113.7", "--jail", "sshd", "--duration", "300" });
    defer replaced.deinit(a);
    try t.expectEqual(@as(u8, 0), replaced.code);
    const deduplicated = try waitListCount(&h, 1, 5000);
    a.free(deduplicated);
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 1, 0);
    try expectKernelHostRules(a, "203.0.113.7", 1);

    const overlap = try admin(a, &h, &.{ "ban", "203.0.113.7", "--jail", "secondary", "--duration", "240" });
    defer overlap.deinit(a);
    try t.expectEqual(@as(u8, 0), overlap.code);
    const before_restart = try waitListCount(&h, 2, 5000);
    defer a.free(before_restart);
    const before_document = try parseValue(a, before_restart);
    defer before_document.deinit();
    const sshd_expiry = try ownerExpiry(before_document.value.array.items, "sshd");
    const secondary_expiry = try ownerExpiry(before_document.value.array.items, "secondary");
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 1, 1);
    try expectKernelHostRules(a, "203.0.113.7", 1);

    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
    try h.startDaemon();
    try waitReady(&h, 15_000);
    try waitKernel(a, "203.0.113.7", true, 5000);
    const after_restart = try waitListCount(&h, 2, 5000);
    defer a.free(after_restart);
    {
        const document = try parseValue(a, after_restart);
        defer document.deinit();
        try t.expectEqual(sshd_expiry, try ownerExpiry(document.value.array.items, "sshd"));
        try t.expectEqual(secondary_expiry, try ownerExpiry(document.value.array.items, "secondary"));
    }
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 1, 1);
    try expectKernelHostRules(a, "203.0.113.7", 1);

    var release_timer = try shared_module.clock.Timer.start();
    const release_first = try admin(a, &h, &.{ "unban", "203.0.113.7", "--jail", "sshd" });
    defer release_first.deinit(a);
    std.debug.print("shared-owner unban: finite-owner release completed in {d} ms\n", .{release_timer.read() / std.time.ns_per_ms});
    try t.expectEqual(@as(u8, 0), release_first.code);
    const released = try parseValue(a, release_first.stdout);
    defer released.deinit();
    try t.expectEqualStrings("unban", released.value.object.get("kind").?.string);
    try t.expectEqualStrings("applied", released.value.object.get("outcome").?.string);
    try t.expect(!released.value.object.get("enforced").?.bool);
    const retained = try waitListCount(&h, 1, 5000);
    defer a.free(retained);
    {
        const document = try parseValue(a, retained);
        defer document.deinit();
        try t.expectEqualStrings("secondary", document.value.array.items[0].object.get("jail").?.string);
        try t.expectEqual(secondary_expiry, try ownerExpiry(document.value.array.items, "secondary"));
        try t.expect(document.value.array.items[0].object.get("confirmed").?.bool);
    }
    try t.expect(try kernelHas(a, "203.0.113.7"));
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 0, 1);
    try expectKernelHostRules(a, "203.0.113.7", 1);
    {
        const engine = @import("engine");
        var probe = try engine.native_store_mod.Store.open(a, h.state_path);
        defer probe.close();
        try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='secondary' AND lease_kind!=0;"));
        try t.expectEqual(secondary_expiry, try probe.inspectInteger("SELECT deadline_us FROM effect_owners WHERE jail='secondary' AND lease_kind!=0;"));
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM native_effects WHERE lease_kind!=0;"));
        var query_buffer: [512]u8 = undefined;
        const query = try std.fmt.bufPrintSentinel(
            &query_buffer,
            "SELECT count(*) FROM admin_requests WHERE kind=7 AND outcome=1 AND subject=CAST('sshd' AS BLOB) AND mutation_revision={d};",
            .{released.value.object.get("mutation_revision").?.integer},
            0,
        );
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger(query));
    }

    const release_final = try admin(a, &h, &.{ "unban", "203.0.113.7", "--jail", "secondary" });
    defer release_final.deinit(a);
    try t.expectEqual(@as(u8, 0), release_final.code);
    const empty = try waitListCount(&h, 0, 5000);
    a.free(empty);
    try waitKernel(a, "203.0.113.7", false, 5000);
    try waitActiveBans(&h, 0, 5000);
    try waitOverlapJailBans(&h, 0, 0);
    try expectKernelHostRules(a, "203.0.113.7", 0);

    const permanent = try admin(a, &h, &.{ "ban", "192.0.2.39", "--jail", "secondary" });
    defer permanent.deinit(a);
    try t.expectEqual(@as(u8, 0), permanent.code);
    const short = try admin(a, &h, &.{ "ban", "192.0.2.39", "--jail", "sshd", "--duration", "300" });
    defer short.deinit(a);
    try t.expectEqual(@as(u8, 0), short.code);
    try waitOverlapJailBans(&h, 1, 1);
    const release_shared = try admin(a, &h, &.{ "unban", "192.0.2.39", "--jail", "sshd" });
    defer release_shared.deinit(a);
    try t.expectEqual(@as(u8, 0), release_shared.code);
    const shared_result = try parseValue(a, release_shared.stdout);
    defer shared_result.deinit();
    try t.expectEqualStrings("applied", shared_result.value.object.get("outcome").?.string);
    try t.expect(!shared_result.value.object.get("enforced").?.bool);
    const permanent_list = try waitListCount(&h, 1, 5000);
    defer a.free(permanent_list);
    const permanent_doc = try parseValue(a, permanent_list);
    defer permanent_doc.deinit();
    const retained_permanent = permanent_doc.value.array.items[0].object;
    try t.expectEqualStrings("secondary", retained_permanent.get("jail").?.string);
    try t.expect(retained_permanent.get("expiry_us").? == .null);
    try t.expect(retained_permanent.get("confirmed").?.bool);
    try waitOverlapJailBans(&h, 0, 1);
    try expectKernelHostRules(a, "192.0.2.39", 1);

    const again = try admin(a, &h, &.{ "ban", "192.0.2.39", "--jail", "sshd", "--duration", "300" });
    defer again.deinit(a);
    try t.expectEqual(@as(u8, 0), again.code);
    {
        const engine = @import("engine");
        var probe = try engine.native_store_mod.Store.open(a, h.state_path);
        defer probe.close();
        try probe.inspectExec(
            "CREATE TRIGGER shared_unban_settlement_failure BEFORE UPDATE OF status ON effect_intents " ++
                "WHEN OLD.status=1 AND NEW.status=2 AND NEW.lease_kind=2 " ++
                "BEGIN SELECT RAISE(FAIL,'injected settlement failure'); END;",
        );
        var installed = true;
        defer if (installed) probe.inspectExec("DROP TRIGGER shared_unban_settlement_failure;") catch {};
        const unconfirmed = try admin(a, &h, &.{ "unban", "192.0.2.39", "--jail", "sshd" });
        defer unconfirmed.deinit(a);
        try t.expectEqual(@as(u8, 5), unconfirmed.code);
        const unconfirmed_doc = try parseValue(a, unconfirmed.stdout);
        defer unconfirmed_doc.deinit();
        try t.expectEqualStrings("uncertain", unconfirmed_doc.value.object.get("outcome").?.string);
        try t.expect(!unconfirmed_doc.value.object.get("enforced").?.bool);
        try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='secondary' AND lease_kind=2 AND deadline_us IS NULL;"));
        try expectKernelHostRules(a, "192.0.2.39", 1);
        try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
        try probe.inspectExec("DROP TRIGGER shared_unban_settlement_failure;");
        installed = false;
    }
    try h.startDaemon();
    try waitReady(&h, 15_000);
    try waitOverlapJailBans(&h, 0, 1);
    try expectKernelHostRules(a, "192.0.2.39", 1);
    const release_permanent = try admin(a, &h, &.{ "unban", "192.0.2.39", "--jail", "secondary" });
    defer release_permanent.deinit(a);
    try t.expectEqual(@as(u8, 0), release_permanent.code);
    const permanent_release = try parseValue(a, release_permanent.stdout);
    defer permanent_release.deinit();
    try t.expectEqualStrings("applied", permanent_release.value.object.get("outcome").?.string);
    try waitKernel(a, "192.0.2.39", false, 5000);
    try waitOverlapJailBans(&h, 0, 0);
    try expectKernelHostRules(a, "192.0.2.39", 0);

    const expiring = try admin(a, &h, &.{ "ban", "192.0.2.38", "--jail", "sshd", "--duration", "4" });
    defer expiring.deinit(a);
    try t.expectEqual(@as(u8, 0), expiring.code);
    const live = try waitListCount(&h, 1, 5000);
    a.free(live);
    try waitKernel(a, "192.0.2.38", true, 5000);
    try waitActiveBans(&h, 1, 5000);
    try waitOverlapJailBans(&h, 1, 0);
    try expectKernelHostRules(a, "192.0.2.38", 1);
    const expired = try waitListCount(&h, 0, 10_000);
    a.free(expired);
    try waitKernel(a, "192.0.2.38", false, 5000);
    try waitActiveBans(&h, 0, 5000);
    try waitOverlapJailBans(&h, 0, 0);
    try expectKernelHostRules(a, "192.0.2.38", 0);
}

fn expectRemainingDisableOwners(probe: *@import("engine").native_store_mod.Store, keys: [2][32]u8, first: anytype, second: @TypeOf(first)) !void {
    try t.expectEqual(@as(i64, 2), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    try t.expect(std.meta.eql(first, (try probe.currentOwner(keys[0], "sshd")) orelse return error.MissingOwner));
    try t.expect(std.meta.eql(second, (try probe.currentOwner(keys[1], "sshd")) orelse return error.MissingOwner));
}

test "kernel: admin: a failure after one committed release page is partial and replay-fenced" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;

    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeEnforcingConfig(&h, 3600);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);

    // Why: Release pages hold 64 owners ordered by scope_key and the trigger fails the 66th, so page one commits and page two rolls back.
    for (1..67) |host| {
        var address_buffer: [32]u8 = undefined;
        const address = try std.fmt.bufPrint(&address_buffer, "192.0.2.{d}", .{host});
        const banned = try admin(a, &h, &.{ "ban", address, "--jail", "sshd", "--duration", "3600" });
        defer banned.deinit(a);
        try t.expectEqual(@as(u8, 0), banned.code);
    }
    const status = try h.queryStatus();
    defer a.free(status);
    const generation = try generationFromStatus(status);
    try t.expectEqual(@as(?u32, 66), harness.parseJsonUintField(status, "mutation_revision"));
    var body_buffer: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buffer, "{{\"schema_version\":1,\"kind\":\"group_disable\",\"jail\":\"sshd\",\"expected_generation\":\"{s}\",\"expected_mutation_revision\":66}}", .{generation});
    const request_id = @as([32]u8, @splat(33));

    const engine = @import("engine");
    var probe = try engine.native_store_mod.Store.open(a, h.state_path);
    defer probe.close();
    try t.expectEqual(@as(i64, 66), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind=0;"));
    var remaining_keys: [2][32]u8 = undefined;
    {
        var keys = try probe.statement("SELECT scope_key FROM effect_owners WHERE jail='sshd' ORDER BY scope_key DESC LIMIT 2;");
        defer keys.deinit();
        for (&remaining_keys) |*key| {
            try t.expect(try keys.row());
            const bytes = try keys.boundedBytes(0, 32);
            try t.expectEqual(@as(usize, 32), bytes.len);
            @memcpy(key, bytes);
        }
        try t.expect(!try keys.row());
    }
    const remaining_first = (try probe.currentOwner(remaining_keys[0], "sshd")) orelse return error.MissingOwner;
    const remaining_second = (try probe.currentOwner(remaining_keys[1], "sshd")) orelse return error.MissingOwner;
    const maximum_key = std.fmt.bytesToHex(remaining_keys[0], .lower);
    var trigger_buffer: [512]u8 = undefined;
    const trigger = try std.fmt.bufPrintSentinel(
        &trigger_buffer,
        "CREATE TRIGGER fail_second_page BEFORE UPDATE OF lease_kind ON effect_owners " ++
            "WHEN OLD.jail='sshd' AND OLD.lease_kind!=0 AND NEW.lease_kind=0 AND OLD.scope_key=x'{s}' " ++
            "BEGIN SELECT RAISE(FAIL,'injected final-key failure after 65 attempted releases'); END;",
        .{maximum_key},
        0,
    );
    try probe.inspectExec(trigger);
    var trigger_installed = true;
    defer if (trigger_installed) probe.inspectExec("DROP TRIGGER fail_second_page;") catch {};
    const partial = try sendAdminFrame(a, &h, request_id, body);
    defer partial.deinit(a);
    try t.expectEqual(@as(u16, 507), partial.code);
    try t.expect(std.mem.indexOf(u8, partial.body, "\"outcome\":\"partial\"") != null);
    try expectRemainingDisableOwners(&probe, remaining_keys, remaining_first, remaining_second);
    try t.expectEqual(@as(i64, 64), 66 - try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM admin_requests WHERE request_id=x'2121212121212121212121212121212121212121212121212121212121212121' AND outcome=4 AND mutation_revision=67 AND admission_revision=66;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND enabled=0 AND paused=1 AND request_id=x'2121212121212121212121212121212121212121212121212121212121212121';"));

    const replayed = try sendAdminFrame(a, &h, request_id, body);
    defer replayed.deinit(a);
    try t.expectEqual(@as(u16, 507), replayed.code);
    try t.expect(std.mem.indexOf(u8, replayed.body, "\"outcome\":\"partial\"") != null);
    try t.expect(std.mem.indexOf(u8, replayed.body, "\"mutation_revision\":67") != null);
    try expectRemainingDisableOwners(&probe, remaining_keys, remaining_first, remaining_second);
    try t.expectEqual(@as(i64, 67), try probe.inspectInteger("SELECT mutation_revision FROM admin_revision WHERE id=1;"));

    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
    try h.startDaemon();
    const restarted = try sendAdminFrame(a, &h, request_id, body);
    defer restarted.deinit(a);
    try t.expectEqual(@as(u16, 507), restarted.code);
    try t.expect(std.mem.indexOf(u8, restarted.body, "\"mutation_revision\":67") != null);
    try expectRemainingDisableOwners(&probe, remaining_keys, remaining_first, remaining_second);
    try probe.inspectExec("DROP TRIGGER fail_second_page;");
    trigger_installed = false;

    var timer = try shared_module.clock.Timer.start();
    var completed = false;
    while (timer.read() < 15 * std.time.ns_per_s) {
        const resumed = try sendAdminFrame(a, &h, request_id, body);
        defer resumed.deinit(a);
        if (resumed.code == 200) {
            try t.expect(std.mem.indexOf(u8, resumed.body, "\"outcome\":\"applied\"") != null);
            try t.expect(std.mem.indexOf(u8, resumed.body, "\"mutation_revision\":68") != null);
            completed = true;
            break;
        }
        try t.expectEqual(@as(u16, 507), resumed.code);
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    try t.expect(completed);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM admin_requests WHERE request_id=x'2121212121212121212121212121212121212121212121212121212121212121' AND outcome=1 AND mutation_revision=68 AND admission_revision=66;"));
    const rules = try run(a, &.{ "iptables", "-S" });
    defer rules.deinit(a);
    try t.expectEqual(@as(u8, 0), rules.code);
    for (1..67) |host| {
        var address_buffer: [32]u8 = undefined;
        const address = try std.fmt.bufPrint(&address_buffer, "192.0.2.{d}", .{host});
        try t.expect(std.mem.indexOf(u8, rules.stdout, address) == null);
    }
}

fn savedAdminSourceCursor(a: std.mem.Allocator, probe: *@import("engine").native_store_mod.Store) ![]u8 {
    var row = try probe.statement("SELECT cursor FROM source_cursors WHERE jail='sshd' ORDER BY source;");
    defer row.deinit();
    try t.expect(try row.row());
    const cursor = try a.dupe(u8, try row.boundedBytes(0, 16 * 1024));
    errdefer a.free(cursor);
    try t.expect(!try row.row());
    return cursor;
}

test "kernel: admin: disabled resume consumes input without decisions and defers configured bans through reload and restart" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;
    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeEnforcingConfig(&h, 3600);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);
    try h.writeLine(failure);
    try h.writeLine(failure);
    try waitKernel(a, "203.0.113.7", true, 8000);
    const initial = try h.queryStatus();
    defer a.free(initial);
    const generation = try generationFromStatus(initial);
    const revision = harness.parseJsonUintField(initial, "mutation_revision") orelse return error.MissingField;
    var body_buffer: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buffer, "{{\"schema_version\":1,\"kind\":\"group_disable\",\"jail\":\"sshd\",\"expected_generation\":\"{s}\",\"expected_mutation_revision\":{d}}}", .{ generation, revision });
    const request_id = @as([32]u8, @splat(159));
    const disabled = try sendAdminFrame(a, &h, request_id, body);
    defer disabled.deinit(a);
    try t.expectEqual(@as(u16, 200), disabled.code);
    try t.expect(std.mem.indexOf(u8, disabled.body, "\"outcome\":\"applied\"") != null);
    try waitKernel(a, "203.0.113.7", false, 5000);
    const engine = @import("engine");
    var probe = try engine.native_store_mod.Store.open(a, h.state_path);
    defer probe.close();
    const disable_revision = try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f';");
    const resumed = try admin(a, &h, &.{ "jail", "resume", "sshd" });
    defer resumed.deinit(a);
    try t.expectEqual(@as(u8, 0), resumed.code);
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND enabled=0 AND paused=0 AND request_id=x'9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f';"));
    const manual_status = try h.queryStatus();
    defer a.free(manual_status);
    var manual_buffer: [512]u8 = undefined;
    const manual_body = try std.fmt.bufPrint(&manual_buffer, "{{\"schema_version\":1,\"kind\":\"ban\",\"jail\":\"sshd\",\"address\":\"198.51.100.158\",\"duration_s\":3600,\"expected_generation\":\"{s}\",\"expected_mutation_revision\":{d}}}", .{ try generationFromStatus(manual_status), harness.parseJsonUintField(manual_status, "mutation_revision") orelse return error.MissingField });
    const manual = try sendAdminFrame(a, &h, @as([32]u8, @splat(158)), manual_body);
    defer manual.deinit(a);
    try t.expectEqual(@as(u16, 409), manual.code);
    try t.expect(std.mem.indexOf(u8, manual.body, "\"outcome\":\"rejected\"") != null);
    try t.expect(std.mem.indexOf(u8, manual.body, "jail is disabled; enable it before adding a ban") != null);
    try t.expect(!try kernelHas(a, "198.51.100.158"));

    for (0..3) |phase| {
        if (phase == 1) {
            var config_file = try std.Io.Dir.cwd().openFile(io, h.config_path, .{ .mode = .write_only });
            defer config_file.close(io);
            var config_file_writer = config_file.writer(io, &.{});
            try config_file_writer.seekTo(try config_file.length(io));
            try config_file_writer.interface.writeAll("banip = [\"198.51.100.159\"]\n");
            const reloaded = try admin(a, &h, &.{"reload"});
            defer reloaded.deinit(a);
            try t.expectEqual(@as(u8, 0), reloaded.code);
            try t.expect(std.mem.indexOf(u8, reloaded.stdout, "\"outcome\":\"applied\"") != null);
        } else if (phase == 2) {
            try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
            try h.startDaemon();
            try waitReady(&h, 15_000);
        }
        const before = try h.queryStatus();
        defer a.free(before);
        const committed = harness.parseJsonUintField(before, "committed_records") orelse return error.MissingField;
        const decisions = harness.parseJsonUintField(before, "decisions_total") orelse return error.MissingField;
        const cursor_before = try savedAdminSourceCursor(a, &probe);
        defer a.free(cursor_before);
        try h.writeLine("Failed password for root from 203.0.113.159 port 22 ssh2");
        try h.writeLine("Failed password for root from 203.0.113.159 port 22 ssh2");
        try waitRecords(&h, committed + 2);
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM source_cursors c JOIN records r USING(jail,source,occurrence) WHERE c.jail='sshd' AND r.receipt_us IS NOT NULL;"));
        const cursor_after = try savedAdminSourceCursor(a, &probe);
        defer a.free(cursor_after);
        try t.expect(!std.mem.eql(u8, cursor_before, cursor_after));
        const after = try h.queryStatus();
        defer a.free(after);
        try t.expectEqual(decisions, harness.parseJsonUintField(after, "decisions_total") orelse return error.MissingField);
        try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND enabled=0 AND paused=0 AND request_id=x'9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f';"));
        const replay = try sendAdminFrame(a, &h, request_id, body);
        defer replay.deinit(a);
        try t.expectEqual(@as(u16, 200), replay.code);
        try t.expect(std.mem.indexOf(u8, replay.body, "\"outcome\":\"applied\"") != null);
        try t.expectEqual(disable_revision, try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f';"));
        try t.expect(!try kernelHas(a, "203.0.113.159"));
        try t.expect(!try kernelHas(a, "198.51.100.159"));
    }
    const enabled = try admin(a, &h, &.{ "jail", "enable", "sshd" });
    defer enabled.deinit(a);
    try t.expectEqual(@as(u8, 0), enabled.code);
    try waitKernel(a, "198.51.100.159", true, 8000);
    try t.expect(!try kernelHas(a, "203.0.113.159"));
    try h.writeLine("Failed password for root from 203.0.113.160 port 22 ssh2");
    try h.writeLine("Failed password for root from 203.0.113.160 port 22 ssh2");
    try waitKernel(a, "203.0.113.160", true, 8000);
    try t.expect(!try kernelHas(a, "203.0.113.159"));
}

test "kernel: admin: post-removal settlement failure stays uncertain and reconciles after restart" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;

    const a = t.allocator;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeEnforcingConfig(&h, 600);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);

    const first_ban = try admin(a, &h, &.{ "ban", "192.0.2.35", "--jail", "sshd", "--duration", "300" });
    defer first_ban.deinit(a);
    try t.expectEqual(@as(u8, 0), first_ban.code);
    try t.expect(try kernelHas(a, "192.0.2.35"));
    const first_disable = try admin(a, &h, &.{ "jail", "disable", "sshd" });
    defer first_disable.deinit(a);
    try t.expectEqual(@as(u8, 0), first_disable.code);
    try t.expect(std.mem.indexOf(u8, first_disable.stdout, "\"outcome\":\"applied\"") != null);
    try t.expect(!try kernelHas(a, "192.0.2.35"));

    const enabled = try admin(a, &h, &.{ "jail", "enable", "sshd" });
    defer enabled.deinit(a);
    try t.expectEqual(@as(u8, 0), enabled.code);
    const second_ban = try admin(a, &h, &.{ "ban", "192.0.2.36", "--jail", "sshd", "--duration", "300" });
    defer second_ban.deinit(a);
    try t.expectEqual(@as(u8, 0), second_ban.code);
    try t.expect(try kernelHas(a, "192.0.2.36"));

    const status = try h.queryStatus();
    defer a.free(status);
    const generation = try generationFromStatus(status);
    const revision = harness.parseJsonUintField(status, "mutation_revision") orelse return error.MissingField;
    var body_buffer: [512]u8 = undefined;
    const body = try std.fmt.bufPrint(&body_buffer, "{{\"schema_version\":1,\"kind\":\"group_disable\",\"jail\":\"sshd\",\"expected_generation\":\"{s}\",\"expected_mutation_revision\":{d}}}", .{ generation, revision });

    const engine = @import("engine");
    var probe = try engine.native_store_mod.Store.open(a, h.state_path);
    defer probe.close();
    var scope_key: [32]u8 = undefined;
    {
        var row = try probe.statement("SELECT scope_key FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;");
        defer row.deinit();
        try t.expect(try row.row());
        const key = try row.boundedBytes(0, 32);
        try t.expectEqual(@as(usize, 32), key.len);
        @memcpy(&scope_key, key);
        try t.expect(!try row.row());
    }
    const scope_hex = std.fmt.bytesToHex(scope_key, .lower);
    var pending_buffer: [1024]u8 = undefined;
    const pending_query = try std.fmt.bufPrintSentinel(
        &pending_buffer,
        "SELECT count(*) FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id " ++
            "WHERE e.scope_key=x'{s}' AND e.lease_kind=0 AND i.lease_kind=0 AND i.status=1 " ++
            "AND i.dispatch_us IS NULL AND i.observed_us IS NULL AND i.fingerprint IS NULL " ++
            "AND NOT EXISTS(SELECT 1 FROM effect_observations o WHERE o.intent_id=i.intent_id);",
        .{scope_hex},
        0,
    );
    try probe.inspectExec(
        "CREATE TRIGGER fail_settlement BEFORE UPDATE OF status ON effect_intents " ++
            "WHEN OLD.status=1 AND NEW.status=2 AND NEW.lease_kind=0 " ++
            "BEGIN SELECT RAISE(FAIL,'injected post-removal settlement failure'); END;",
    );
    var trigger_installed = true;
    defer if (trigger_installed) probe.inspectExec("DROP TRIGGER fail_settlement;") catch {};
    const request_id = @as([32]u8, @splat(35));
    const uncertain = try sendAdminFrame(a, &h, request_id, body);
    defer uncertain.deinit(a);
    try t.expectEqual(@as(u16, 508), uncertain.code);
    try t.expect(std.mem.indexOf(u8, uncertain.body, "\"outcome\":\"uncertain\"") != null);
    try t.expect(std.mem.indexOf(u8, uncertain.body, "effect outcome uncertain") != null);
    try t.expect(!try kernelHas(a, "192.0.2.36"));
    // Why: The rule is already gone from the kernel; only the SQLite settlement update failed, so the intent stays pending.
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(pending_query));
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND enabled=0 AND paused=1 AND request_id=x'2323232323232323232323232323232323232323232323232323232323232323';"));
    var outcome_buffer: [512]u8 = undefined;
    const uncertain_query = try std.fmt.bufPrintSentinel(
        &outcome_buffer,
        "SELECT count(*) FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323' " ++
            "AND kind=2 AND outcome=5 AND admission_revision={d};",
        .{revision},
        0,
    );
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(uncertain_query));
    const uncertain_revision = try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323';");
    const uncertain_view = try parseValue(a, uncertain.body);
    defer uncertain_view.deinit();
    try t.expectEqual(uncertain_revision, uncertain_view.value.object.get("mutation_revision").?.integer);
    const replayed = try sendAdminFrame(a, &h, request_id, body);
    defer replayed.deinit(a);
    try t.expectEqual(@as(u16, 508), replayed.code);
    try t.expect(std.mem.indexOf(u8, replayed.body, "\"outcome\":\"uncertain\"") != null);
    const replay_view = try parseValue(a, replayed.body);
    defer replay_view.deinit();
    try t.expectEqual(uncertain_revision, replay_view.value.object.get("mutation_revision").?.integer);
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(pending_query));
    try t.expectEqual(uncertain_revision, try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323';"));

    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(pending_query));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(uncertain_query));
    try probe.inspectExec("DROP TRIGGER fail_settlement;");
    trigger_installed = false;
    try h.startDaemon();
    try waitReady(&h, 15_000);
    var timer = try shared_module.clock.Timer.start();
    var completed = false;
    while (timer.read() < 15 * std.time.ns_per_s) {
        const resumed = try sendAdminFrame(a, &h, request_id, body);
        defer resumed.deinit(a);
        if (resumed.code == 200) {
            try t.expect(std.mem.indexOf(u8, resumed.body, "\"outcome\":\"applied\"") != null);
            completed = true;
            break;
        }
        try t.expect(resumed.code == 507 or resumed.code == 508);
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    try t.expect(completed);
    try t.expect(!try kernelHas(a, "192.0.2.36"));
    try waitActiveBans(&h, 0, 5000);
    const empty = try waitListCount(&h, 0, 5000);
    a.free(empty);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger("SELECT count(*) FROM effect_owners WHERE jail='sshd' AND lease_kind!=0;"));
    var unsettled_buffer: [512]u8 = undefined;
    const unsettled_query = try std.fmt.bufPrintSentinel(&unsettled_buffer, "SELECT count(*) FROM effect_intents WHERE scope_key=x'{s}' AND status IN(1,2);", .{scope_hex}, 0);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger(unsettled_query));
    var current_buffer: [512]u8 = undefined;
    const current_query = try std.fmt.bufPrintSentinel(&current_buffer, "SELECT count(*) FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id " ++
        "WHERE e.scope_key=x'{s}' AND (e.lease_kind!=0 OR i.lease_kind!=0 OR i.status!=4 OR i.dispatch_us IS NULL OR i.observed_us IS NULL OR i.fingerprint IS NULL);", .{scope_hex}, 0);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger(current_query));
    var targets_buffer: [512]u8 = undefined;
    const targets_query = try std.fmt.bufPrintSentinel(&targets_buffer, "SELECT count(*) FROM action_targets WHERE scope_key=x'{s}' AND status IN(1,2,5);", .{scope_hex}, 0);
    try t.expectEqual(@as(i64, 0), try probe.inspectInteger(targets_query));
    const final_query = try std.fmt.bufPrintSentinel(&outcome_buffer, "SELECT count(*) FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323' " ++
        "AND kind=2 AND outcome=1 AND admission_revision={d};", .{revision}, 0);
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger(final_query));
    try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM jail_admin_states WHERE jail='sshd' AND enabled=0 AND paused=1 AND request_id=x'2323232323232323232323232323232323232323232323232323232323232323';"));
    const final_revision = try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323';");
    try t.expect(final_revision > uncertain_revision);
    const final_replay = try sendAdminFrame(a, &h, request_id, body);
    defer final_replay.deinit(a);
    try t.expectEqual(@as(u16, 200), final_replay.code);
    try t.expect(std.mem.indexOf(u8, final_replay.body, "\"outcome\":\"applied\"") != null);
    const final_view = try parseValue(a, final_replay.body);
    defer final_view.deinit();
    try t.expectEqual(final_revision, final_view.value.object.get("mutation_revision").?.integer);
    try t.expectEqual(final_revision, try probe.inspectInteger("SELECT mutation_revision FROM admin_requests WHERE request_id=x'2323232323232323232323232323232323232323232323232323232323232323';"));
    const jails = try admin(a, &h, &.{"jails"});
    defer jails.deinit(a);
    try t.expectEqual(@as(u8, 0), jails.code);
    const document = try parseValue(a, jails.stdout);
    defer document.deinit();
    try t.expectEqual(@as(usize, 1), document.value.array.items.len);
    const jail = document.value.array.items[0].object;
    try t.expect(!jail.get("enabled").?.bool);
    try t.expect(jail.get("paused").?.bool);
    try t.expect(!jail.get("disable_cleanup_pending").?.bool);
}

test "kernel: admin: enforcing manual ban, unban and disable settle only by kernel readback; reload re-key keeps the rule" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;
    const a = t.allocator;
    std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeEnforcingConfig(&h, 600);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitStatus(&h, "\"state\":\"active\"");

    const ban = try admin(a, &h, &.{ "ban", "192.0.2.10", "--jail", "sshd", "--duration", "300" });
    defer ban.deinit(a);
    try t.expectEqual(@as(u8, 0), ban.code);
    try t.expect(std.mem.indexOf(u8, ban.stdout, "\"outcome\":\"applied\"") != null);
    try t.expect(std.mem.indexOf(u8, ban.stdout, "\"enforced\":true") != null);
    try t.expect(try kernelHas(a, "192.0.2.10"));
    try t.expect(try waitListContains(&h, "192.0.2.10", 5000));

    try writeEnforcingConfig(&h, 900);
    const reload = try admin(a, &h, &.{"reload"});
    defer reload.deinit(a);
    try t.expectEqual(@as(u8, 0), reload.code);
    try t.expect(std.mem.indexOf(u8, reload.stdout, "\"outcome\":\"applied\"") != null);
    // Why: Reload commits before health is republished, so wait for a kernel readback newer than the reload in confirmed_at_us.
    const reloaded_us = shared_module.clock.microTimestamp();
    var reload_timer = try shared_module.clock.Timer.start();
    while (true) {
        const snapshot = try h.queryStatus();
        defer a.free(snapshot);
        const view = try std.json.parseFromSlice(struct { confirmed_at_us: ?i64 = null }, a, snapshot, .{ .ignore_unknown_fields = true });
        defer view.deinit();
        if ((view.value.confirmed_at_us orelse 0) >= reloaded_us) break;
        if (reload_timer.read() >= 10 * std.time.ns_per_s) return error.TimedOut;
        shared_module.clock.sleep(25 * std.time.ns_per_ms);
    }
    try waitReady(&h, 10_000);
    try waitStatus(&h, "\"state\":\"active\"");
    try t.expect(try kernelHas(a, "192.0.2.10"));

    const unban = try admin(a, &h, &.{ "unban", "192.0.2.10", "--jail", "sshd" });
    defer unban.deinit(a);
    try t.expectEqual(@as(u8, 0), unban.code);
    try t.expect(std.mem.indexOf(u8, unban.stdout, "\"outcome\":\"applied\"") != null);
    try waitKernel(a, "192.0.2.10", false, 5000);
    const absent = try admin(a, &h, &.{ "unban", "192.0.2.10", "--jail", "sshd" });
    defer absent.deinit(a);
    try t.expectEqual(@as(u8, 1), absent.code);
    try t.expect(std.mem.indexOf(u8, absent.stdout, "\"outcome\":\"absent\"") != null);

    try h.writeLine(failure);
    try h.writeLine(failure);
    try waitKernel(a, "203.0.113.7", true, 8000);
    const disabled = try admin(a, &h, &.{ "jail", "disable", "sshd" });
    defer disabled.deinit(a);
    try t.expectEqual(@as(u8, 0), disabled.code);
    try waitKernel(a, "203.0.113.7", false, 5000);
    const before_status = try h.queryStatus();
    defer a.free(before_status);
    const decisions_before = harness.parseJsonUintField(before_status, "decisions_total") orelse 0;
    const records_before = harness.parseJsonUintField(before_status, "committed_records") orelse 0;
    try h.writeLine(failure);
    try h.writeLine(failure);
    try waitRecords(&h, records_before + 2);
    const after_status = try h.queryStatus();
    defer a.free(after_status);
    try t.expectEqual(decisions_before, harness.parseJsonUintField(after_status, "decisions_total") orelse 0);
    try t.expect(!try kernelHas(a, "203.0.113.7"));
    const enabled = try admin(a, &h, &.{ "jail", "enable", "sshd" });
    defer enabled.deinit(a);
    try t.expectEqual(@as(u8, 0), enabled.code);
    const net = try admin(a, &h, &.{ "ban", "198.51.100.0", "--jail", "sshd" });
    defer net.deinit(a);
    try t.expectEqual(@as(u8, 0), net.code);
    try t.expect(try kernelHas(a, "198.51.100.0"));

    _ = try h.stopDaemon();
    try stageMigration(a, h.state_path, 20);
    try h.startDaemon();
    try waitStatus(&h, "\"state\":\"active\"");
    try t.expect(!try kernelHas(a, "192.0.2.20"));
    const run_hex = std.fmt.bytesToHex(stagedRunId(), .lower);
    const first = try activate(a, &h, &run_hex);
    defer a.free(first.out);
    try t.expectEqual(@as(u8, 0), first.code);
    try t.expect(std.mem.indexOf(u8, first.out, "\"outcome\":\"applied\"") != null);
    try t.expect(std.mem.indexOf(u8, first.out, "\"enforced\":true") != null);
    try t.expect(std.mem.indexOf(u8, first.out, "\"observed_protection\":{\"destination\":\"present\"") != null);
    try t.expect(try kernelHas(a, "192.0.2.20"));
    try t.expect(try kernelHas(a, "192.0.2.21"));
    try t.expect(!try kernelHas(a, "192.0.2.22"));
    const again = try activate(a, &h, &run_hex);
    defer a.free(again.out);
    try t.expectEqual(@as(u8, 0), again.code);
    const unknown = try activate(a, &h, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    defer a.free(unknown.out);
    try t.expectEqual(@as(u8, 1), unknown.code);
    try t.expect(std.mem.indexOf(u8, unknown.out, "\"outcome\":\"absent\"") != null);
    _ = try h.stopDaemon();
    const engine = @import("engine");
    {
        var store = try engine.native_store_mod.Store.open(a, h.state_path);
        defer store.close();
        try t.expectEqual(@as(i64, 7), try store.inspectInteger("SELECT state FROM migration_runs WHERE run_id=x'a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5';"));
        try t.expectEqual(@as(i64, 0), try store.inspectInteger("SELECT count(*) FROM migration_steps WHERE outcome=0;"));
        try t.expectEqual(@as(i64, 7), try store.inspectInteger("SELECT count(*) FROM migration_steps WHERE outcome=1;"));
    }

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const root = try tmp.dir.realPathFileAlloc(io, ".", a);
    defer a.free(root);
    const db_path = try std.fs.path.join(a, &.{ root, "fail2ban.sqlite3" });
    defer a.free(db_path);
    try engine.migration_fixture_mod.build(db_path, .{ .omit_sentinel = true, .now = shared_module.clock.timestamp() });
    const staging = try std.fs.path.join(a, &.{ root, "staging" });
    defer a.free(staging);
    try std.Io.Dir.cwd().createDir(io, staging, .fromMode(0o755));
    try sys.fchmodat(std.posix.AT.FDCWD, staging, 0o700, 0);
    const plan_path = try std.fs.path.join(a, &.{ root, "plan.json" });
    defer a.free(plan_path);
    const source_socket = try std.fs.path.join(a, &.{ root, "f2b.sock" });
    defer a.free(source_socket);
    const planned = try run(a, &.{ exe, "migrate", "plan", "--source-dir", "tests/fixtures/fail2ban/config/cutover", "--source-db", db_path, "--staging-dir", staging, "--out", plan_path, "--replay-window", "600", "--runtime-socket", source_socket });
    defer planned.deinit(a);
    try t.expectEqual(@as(u8, 0), planned.code);
    const staged = try run(a, &.{ exe, "migrate", "cutover", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path });
    defer staged.deinit(a);
    try t.expectEqual(@as(u8, 3), staged.code);
    const marker = "migrate cutover: run ";
    const at = std.mem.indexOf(u8, staged.stderr, marker) orelse return error.RunIdMissing;
    const cutover_run = staged.stderr[at + marker.len .. at + marker.len + 64];
    try t.expect(!try kernelHas(a, "198.51.100.7"));
    try h.startDaemon();
    try waitStatus(&h, "\"state\":\"active\"");
    try t.expect(!try kernelHas(a, "198.51.100.7"));
    const completed = try run(a, &.{ exe, "migrate", "cutover", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run });
    defer completed.deinit(a);
    if (completed.code != 0) std.debug.print("cutover stdout:\n{s}\ncutover stderr:\n{s}\n", .{ completed.stdout, completed.stderr });
    try t.expectEqual(@as(u8, 0), completed.code);
    try t.expect(std.mem.indexOf(u8, completed.stdout, "\"state\":\"complete\"") != null);
    try t.expect(try kernelHas(a, "198.51.100.7"));
    try t.expect(try kernelHas(a, "192.0.2.10"));
    try t.expect(!try kernelHas(a, "192.0.2.11"));
    const status = try run(a, &.{ exe, "migrate", "status", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--run-id", cutover_run });
    defer status.deinit(a);
    try t.expectEqual(@as(u8, 0), status.code);
    try t.expect(std.mem.indexOf(u8, status.stdout, "\"outcome\":\"success\"") != null);

    const status_before_lines = try h.queryStatus();
    defer a.free(status_before_lines);
    const records_before_lines = harness.parseJsonUintField(status_before_lines, "committed_records") orelse 0;
    const before_lines = try ownerDigest(a, h.state_path);
    defer a.free(before_lines);
    for (0..2) |_| {
        try h.writeLine("Failed password for root from 198.51.100.7 port 22 ssh2");
        try h.writeLine("Failed password for root from 192.0.2.10 port 22 ssh2");
    }
    try waitRecords(&h, records_before_lines + 4);
    shared_module.clock.sleep(500 * std.time.ns_per_ms);
    {
        var probe = try engine.native_store_mod.Store.open(a, h.state_path);
        defer probe.close();
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM retry_decisions WHERE subject=x'C000020A';"));
        try t.expectEqual(@as(i64, 1), try probe.inspectInteger("SELECT count(*) FROM retry_decisions WHERE subject=x'C6336407';"));
    }
    const after_lines = try ownerDigest(a, h.state_path);
    defer a.free(after_lines);
    try t.expectEqualStrings(before_lines, after_lines);
    const before_rows = try ownerDigest(a, h.state_path);
    defer a.free(before_rows);
    try t.expectEqual(std.process.Child.Term{ .exited = 0 }, try h.stopDaemon());
    try waitKernel(a, "198.51.100.7", true, 5000);
    try t.expect(try kernelHas(a, "192.0.2.10"));
    const after_stop = try ownerDigest(a, h.state_path);
    defer a.free(after_stop);
    try t.expectEqualStrings(before_rows, after_stop);

    var stopped_namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const stopped_namespace = stopped_namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &stopped_namespace_buffer)];
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;
    var fresh_namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const fresh_namespace = fresh_namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &fresh_namespace_buffer)];
    try t.expect(!std.mem.eql(u8, stopped_namespace, fresh_namespace));
    const empty_rules = try run(a, &.{ "iptables", "-S" });
    defer empty_rules.deinit(a);
    try t.expectEqual(@as(u8, 0), empty_rules.code);
    try t.expect(std.mem.indexOf(u8, empty_rules.stdout, "-A ") == null);
    waitKernel(a, "198.51.100.7", false, 5000) catch |err| {
        const rules = try run(a, &.{ "iptables", "-S" });
        defer rules.deinit(a);
        std.debug.print("rules present in the fresh network namespace:\n{s}\n", .{rules.stdout});
        return err;
    };
    if (try kernelHas(a, "192.0.2.10")) {
        const rules = try run(a, &.{ "iptables", "-S" });
        defer rules.deinit(a);
        std.debug.print("192.0.2.10 present in the fresh network namespace:\n{s}\n", .{rules.stdout});
    }
    try t.expect(!try kernelHas(a, "192.0.2.10"));
    try h.startDaemon();
    try waitStatusFor(&h, "\"state\":\"active\"", 30_000);
    waitKernel(a, "198.51.100.7", true, 20000) catch |err| {
        const snapshot = try h.queryStatus();
        defer a.free(snapshot);
        std.debug.print("restart did not restore owners: {s}\n", .{snapshot});
        return err;
    };
    try t.expect(try kernelHas(a, "192.0.2.10"));
    _ = try h.stopDaemon();
    const after_restart = try ownerDigest(a, h.state_path);
    defer a.free(after_restart);
    try t.expectEqualStrings(before_rows, after_restart);

    try h.startDaemon();
    try waitStatusFor(&h, "\"state\":\"active\"", 30_000);
    try waitKernel(a, "198.51.100.7", true, 20000);
    try waitReady(&h, 30_000);
    const native = try admin(a, &h, &.{ "ban", "203.0.113.99", "--jail", "sshd" });
    defer native.deinit(a);
    try t.expect(native.code == 0 or native.code == 4);
    try waitKernel(a, "203.0.113.99", true, 10000);
    // Why: A native ban replaces the cutover owner of 192.0.2.10, and that new owner is compared again after the rollback below.
    const replacement = try admin(a, &h, &.{ "ban", "192.0.2.10", "--jail", "sshd", "--duration", "900" });
    defer replacement.deinit(a);
    try t.expectEqual(@as(u8, 0), replacement.code);
    const retained = blk: {
        var store = try engine.native_store_mod.Store.open(a, h.state_path);
        defer store.close();
        const scope = engine.firewall_scope_mod.Scope{ .subject = engine.firewall_scope_mod.Subject.host(.{ .ipv4 = (192 << 24) | (2 << 8) | 10 }) };
        const key = try (try engine.native_effect_mod.Scope.exact(scope)).key((try store.readInstallation()).?);
        break :blk .{ .key = key, .owner = (try store.currentOwner(key, "sshd")).? };
    };
    const restore = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run });
    defer restore.deinit(a);
    if (restore.code != 3) std.debug.print("rollback stdout:\n{s}\nrollback stderr:\n{s}\n", .{ restore.stdout, restore.stderr });
    try t.expectEqual(@as(u8, 3), restore.code);
    try t.expect(std.mem.indexOf(u8, restore.stderr, "source database restored") != null);
    {
        var conn = try engine.migration_fixture_mod.openWriter(db_path);
        defer conn.close();
        try t.expectEqual(@as(?i64, 1), try conn.scalarInt("SELECT count(*) FROM bips WHERE ip='203.0.113.99' AND jail='sshd'"));
        try t.expectEqual(@as(?i64, 1), try conn.scalarInt("SELECT count(*) FROM bips WHERE ip='198.51.100.7' AND bantime=-1"));
    }
    var kept_found = false;
    var dir = try std.Io.Dir.openDirAbsolute(io, root, .{ .iterate = true });
    defer dir.close(io);
    var it = dir.iterate();
    while (try it.next(io)) |entry| if (std.mem.indexOf(u8, entry.name, ".pre-rollback-") != null) {
        kept_found = true;
    };
    try t.expect(kept_found);
    try t.expect(try kernelHas(a, "198.51.100.7"));
    const held = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run });
    defer held.deinit(a);
    try t.expectEqual(@as(u8, 3), held.code);
    try t.expect(try kernelHas(a, "198.51.100.7"));
    const attested_early = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run, "--source-verified" });
    defer attested_early.deinit(a);
    try t.expectEqual(@as(u8, 3), attested_early.code);
    try t.expect(std.mem.indexOf(u8, attested_early.stderr, "control socket") != null);
    const address = try std.Io.net.UnixAddress.init(source_socket);
    var server = try address.listen(io, .{});
    defer server.deinit(io);
    const socket_only = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run, "--source-verified" });
    defer socket_only.deinit(a);
    try t.expectEqual(@as(u8, 3), socket_only.code);
    try t.expect(std.mem.indexOf(u8, socket_only.stderr, "fail2ban-server") != null);
    const stand_in = try std.fs.path.join(a, &.{ root, "fail2ban-server" });
    defer a.free(stand_in);
    // Why: Rollback with --source-verified requires a running process named fail2ban-server, so a copy of sleep stands in under that name.
    try std.Io.Dir.copyFileAbsolute("/bin/sleep", stand_in, io, .{ .permissions = .fromMode(0o755) });
    var service = try std.process.spawn(io, .{ .argv = &.{ stand_in, "300" } });
    defer {
        service.kill(io);
    }
    const released = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run, "--source-verified" });
    defer released.deinit(a);
    if (released.code != 0) std.debug.print("release stdout:\n{s}\nrelease stderr:\n{s}\n", .{ released.stdout, released.stderr });
    try t.expectEqual(@as(u8, 0), released.code);
    const rules_after = try run(a, &.{ "iptables", "-S" });
    defer rules_after.deinit(a);
    if (std.mem.indexOf(u8, released.stdout, "\"state\":\"rolled_back\"") == null or !try kernelHas(a, "192.0.2.10") or !try kernelHas(a, "203.0.113.99")) std.debug.print("release report:\n{s}\nrules after release:\n{s}\n", .{ released.stdout, rules_after.stdout });
    try t.expect(std.mem.indexOf(u8, released.stdout, "\"state\":\"rolled_back\"") != null);
    try waitKernel(a, "198.51.100.7", false, 5000);
    try t.expect(try kernelHas(a, "192.0.2.10"));
    try t.expect(try kernelHas(a, "203.0.113.99"));
    {
        var store = try engine.native_store_mod.Store.open(a, h.state_path);
        defer store.close();
        const owner = (try store.currentOwner(retained.key, "sshd")).?;
        try t.expectEqualSlices(u8, &retained.owner.decision_id, &owner.decision_id);
        try t.expectEqual(retained.owner.lease, owner.lease);
    }
    const again_rolled = try run(a, &.{ exe, "migrate", "rollback", "--plan", plan_path, "--state-file", h.state_path, "--staging-dir", staging, "--backend", "iptables", "--socket", h.socket_path, "--run-id", cutover_run, "--source-verified" });
    defer again_rolled.deinit(a);
    try t.expectEqual(@as(u8, 0), again_rolled.code);
}

fn ownerDigest(a: std.mem.Allocator, state_path: []const u8) ![]u8 {
    const engine = @import("engine");
    var store = try engine.native_store_mod.Store.open(a, state_path);
    defer store.close();
    var out = std.array_list.Managed(u8).init(a);
    errdefer out.deinit();
    try out.print("live={d} permanent={d} deadlines={d} decided={d} revisions={d} confirmed={d}", .{
        try store.inspectInteger("SELECT count(*) FROM effect_owners WHERE lease_kind!=0;"),
        try store.inspectInteger("SELECT count(*) FROM effect_owners WHERE lease_kind=2;"),
        try store.inspectInteger("SELECT coalesce(sum(deadline_us),0) FROM effect_owners WHERE lease_kind=1;"),
        try store.inspectInteger("SELECT coalesce(sum(decided_us),0) FROM effect_owners WHERE lease_kind!=0;"),
        try store.inspectInteger("SELECT count(*) FROM effect_owner_revisions;"),
        try store.inspectInteger("SELECT count(*) FROM confirmed_effect_events;"),
    });
    return out.toOwnedSlice();
}

fn stagedRunId() [32]u8 {
    return @as([32]u8, @splat(0xa5));
}

fn stageMigration(a: std.mem.Allocator, state_path: []const u8, base: u8) !void {
    const engine = @import("engine");
    const durable = engine.native_store_mod;
    const canonical = engine.firewall_scope_mod;
    var store = try durable.Store.open(a, state_path);
    defer store.close();
    const run_id = stagedRunId();
    try store.createMigrationRun(.{ .run_id = run_id, .host_id = @as([32]u8, @splat(1)), .source_db_fp = @as([32]u8, @splat(2)), .source_cfg_fp = @as([32]u8, @splat(3)), .plan_fp = @as([32]u8, @splat(4)), .recovery_point = "recovery.sqlite3", .generation = @as([32]u8, @splat(0)), .state = .planned, .created_us = 100, .updated_us = 100 });
    const far = shared_module.clock.microTimestamp() + 300 * std.time.us_per_s;
    const owners = [_]durable.Store.StagedOwnerRow{
        .{ .jail = "sshd", .scope = try (canonical.Scope{ .subject = canonical.Subject.host(.{ .ipv4 = (192 << 24) | (2 << 8) | @as(u32, base + 0) }) }).encode(), .lease_kind = 1, .deadline_us = far, .source_event_us = 1_000_000, .source_row = 1 },
        .{ .jail = "sshd", .scope = try (canonical.Scope{ .subject = canonical.Subject.host(.{ .ipv4 = (192 << 24) | (2 << 8) | @as(u32, base + 1) }) }).encode(), .lease_kind = 2, .deadline_us = null, .source_event_us = 1_000_000, .source_row = 2 },
        .{ .jail = "sshd", .scope = try (canonical.Scope{ .subject = canonical.Subject.host(.{ .ipv4 = (192 << 24) | (2 << 8) | @as(u32, base + 2) }) }).encode(), .lease_kind = 1, .deadline_us = 4_000_000, .source_event_us = 900_000, .source_row = 3 },
    };
    try store.stageMigrationRows(run_id, &owners, &.{});
    var clock: i64 = 300;
    inline for (.{ durable.Store.MigrationStep.validate_plan, .check_drift, .capture_recovery_point, .quiesce_source, .stage_destination }) |step| {
        const seq = try store.beginMigrationStep(run_id, step, "", clock);
        try store.finishMigrationStep(run_id, seq, .success, "", if (step == .stage_destination) .staged else null, clock + 1);
        clock += 2;
    }
}

fn activate(a: std.mem.Allocator, h: *harness.Harness, run_id_hex: []const u8) !struct { code: u8, out: []u8 } {
    const cli = @import("engine").cli_mod;
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    var err: std.Io.Writer.Allocating = .init(a);
    defer err.deinit();
    const code = cli.doAdmin(a, .{ .socket_path = h.socket_path, .timeout_ms = 8000, .output = .json }, &out.writer, &err.writer, .{ .kind = "migration_activate", .run_id = run_id_hex });
    return .{ .code = @backingInt(code), .out = try out.toOwnedSlice() };
}

test "admin: staged migration owners stay outside authority and a log-only destination refuses activation" {
    const a = t.allocator;
    std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeConfig(&h);
    try h.startDaemon();
    try waitHealthy(&h);
    _ = try h.stopDaemon();
    try stageMigration(a, h.state_path, 10);

    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitHealthy(&h);
    const before = try h.queryList();
    defer a.free(before);
    try t.expect(std.mem.indexOf(u8, before, "192.0.2.1") == null);

    const run_hex = std.fmt.bytesToHex(stagedRunId(), .lower);
    const refused = try activate(a, &h, &run_hex);
    defer a.free(refused.out);
    try t.expectEqual(@as(u8, 1), refused.code);
    try t.expect(std.mem.indexOf(u8, refused.out, "\"outcome\":\"rejected\"") != null);
    try t.expect(std.mem.indexOf(u8, refused.out, "log-only") != null);
    const short = try activate(a, &h, "abc");
    defer a.free(short.out);
    try t.expect(short.code != 0);

    _ = try h.stopDaemon();
    const engine = @import("engine");
    var store = try engine.native_store_mod.Store.open(a, h.state_path);
    defer store.close();
    try t.expectEqual(@as(i64, 5), try store.inspectInteger("SELECT state FROM migration_runs WHERE run_id=x'a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5';"));
    try t.expectEqual(@as(i64, 0), try store.inspectInteger("SELECT count(*) FROM effect_owners;"));
    try t.expectEqual(@as(i64, 0), try store.inspectInteger("SELECT count(*) FROM migration_steps WHERE outcome=0;"));
}

const history_retention_s = 6;

fn writeRetentionConfig(h: *harness.Harness) !void {
    var file = try std.Io.Dir.cwd().createFile(io, h.config_path, .{ .permissions = .fromMode(0o600) });
    defer file.close(io);
    var file_writer = file.writerStreaming(io, &.{});
    try file_writer.interface.print(
        \\[global]
        \\native_ingestion = true
        \\state_file = "{s}"
        \\socket_path = "{s}"
        \\metrics_enabled = false
        \\firewall = "nftables"
        \\firewall_namespace = "/proc/{d}/ns/net"
        \\history_retention = {d}
        \\[defaults]
        \\enforce = true
        \\maxretry = 2
        \\findtime = 600
        \\bantime = 600
        \\[jails.sshd]
        \\filter = "sshd"
        \\source = "file"
        \\timestamp = "undated"
        \\logpath = ["{s}"]
        \\
    , .{ h.state_path, h.socket_path, linux.getpid(), history_retention_s, h.log_path });
}

const HistoryPage = struct {
    sequences: std.array_list.Managed(u64),
    next: ?[]u8,
    fn deinit(self: *HistoryPage, a: std.mem.Allocator) void {
        self.sequences.deinit();
        if (self.next) |cursor| a.free(cursor);
    }
};

fn readHistory(a: std.mem.Allocator, h: *harness.Harness, limit: []const u8, cursor: ?[]const u8) !HistoryPage {
    var args = std.array_list.Managed([]const u8).init(a);
    defer args.deinit();
    try args.appendSlice(&.{ "history", "--limit", limit });
    if (cursor) |value| try args.appendSlice(&.{ "--cursor", value });
    const result = try admin(a, h, args.items);
    defer result.deinit(a);
    if (result.code != 0) {
        std.debug.print("history exited {d}: {s}{s}\n", .{ result.code, result.stdout, result.stderr });
        return error.HistoryFailed;
    }
    const doc = try parseValue(a, result.stdout);
    defer doc.deinit();
    var page = HistoryPage{ .sequences = std.array_list.Managed(u64).init(a), .next = null };
    errdefer page.deinit(a);
    for (doc.value.object.get("items").?.array.items) |item| try page.sequences.append(@intCast(item.object.get("sequence").?.integer));
    const next = doc.value.object.get("next_cursor").?;
    if (next == .string) page.next = try a.dupe(u8, next.string);
    return page;
}

fn expectContiguousFrom(first: u64, sequences: []const u64) !void {
    for (sequences, 0..) |sequence, index| try t.expectEqual(first + index, sequence);
}

fn banHost(a: std.mem.Allocator, h: *harness.Harness, address: []const u8) !void {
    const ban = try admin(a, h, &.{ "ban", address, "--jail", "sshd", "--duration", "300" });
    defer ban.deinit(a);
    try t.expectEqual(@as(u8, 0), ban.code);
    try t.expect(std.mem.indexOf(u8, ban.stdout, "\"enforced\":true") != null);
}

test "kernel: admin: history without a cursor starts at the oldest retained record after retention pruned the first records" {
    if (sys.getenv("F2Z_NATIVE_DAEMON_ENFORCEMENT") == null) return error.SkipZigTest;
    const prior = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.MissingIsolationCookie;
    var namespace_buffer: [std.fs.max_path_bytes]u8 = undefined;
    const current = namespace_buffer[0..try std.Io.Dir.readLinkAbsolute(io, "/proc/self/ns/net", &namespace_buffer)];
    try t.expect(!std.mem.eql(u8, prior, current));
    if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.IsolationFailed;

    const a = t.allocator;
    std.Io.Dir.cwd().access(io, exe, .{}) catch return error.SkipZigTest;
    var h = try harness.Harness.init(a, .{ .spawn_daemon = false });
    defer h.deinit();
    try writeRetentionConfig(&h);
    try h.startDaemon();
    defer _ = h.stopDaemon() catch {};
    try waitReady(&h, 10_000);

    try banHost(a, &h, "192.0.2.11");
    try banHost(a, &h, "192.0.2.12");

    var early: HistoryPage = undefined;
    var timer = try shared_module.clock.Timer.start();
    while (true) {
        early = try readHistory(a, &h, "50", null);
        if (early.sequences.items.len >= 2) break;
        early.deinit(a);
        if (timer.read() > 5 * std.time.ns_per_s) return error.TimedOut;
        shared_module.clock.sleep(50 * std.time.ns_per_ms);
    }
    defer early.deinit(a);
    try expectContiguousFrom(1, early.sequences.items);
    const pruned_through: u64 = early.sequences.items.len;
    var first_page = try readHistory(a, &h, "1", null);
    defer first_page.deinit(a);
    try t.expectEqualSlices(u64, &.{1}, first_page.sequences.items);
    const stale_cursor = first_page.next orelse return error.MissingNextCursor;

    // Why: Retention removes only records at least history_retention old, so the first two must age before two newer bans arrive.
    shared_module.clock.sleep((history_retention_s * 1000 + 500) * std.time.ns_per_ms);
    try banHost(a, &h, "192.0.2.13");
    try banHost(a, &h, "192.0.2.14");

    var retained: HistoryPage = undefined;
    timer.reset();
    while (true) {
        retained = try readHistory(a, &h, "50", null);
        if (retained.sequences.items.len == 0) return error.RetentionPrunedEveryRecord;
        if (retained.sequences.items[0] >= pruned_through + 1) break;
        retained.deinit(a);
        if (timer.read() > 20 * std.time.ns_per_s) return error.TimedOut;
        shared_module.clock.sleep(100 * std.time.ns_per_ms);
    }
    defer retained.deinit(a);
    try t.expectEqual(pruned_through + 1, retained.sequences.items[0]);
    try expectContiguousFrom(pruned_through + 1, retained.sequences.items);
    try t.expect(retained.sequences.items.len >= 2);

    var paged = std.array_list.Managed(u64).init(a);
    defer paged.deinit();
    var cursor: ?[]u8 = null;
    defer if (cursor) |value| a.free(value);
    var pages: usize = 0;
    while (pages < 32) : (pages += 1) {
        var page = try readHistory(a, &h, "1", cursor);
        defer page.deinit(a);
        if (cursor) |value| a.free(value);
        cursor = page.next;
        page.next = null;
        try paged.appendSlice(page.sequences.items);
        if (cursor == null) break;
    }
    try t.expect(cursor == null);
    try t.expectEqualSlices(u64, retained.sequences.items, paged.items);

    const stale = try admin(a, &h, &.{ "history", "--limit", "50", "--cursor", stale_cursor });
    defer stale.deinit(a);
    try t.expect(stale.code != 0);
    const answer = try std.mem.concat(a, u8, &.{ stale.stdout, stale.stderr });
    defer a.free(answer);
    try t.expect(std.mem.indexOf(u8, answer, "409") != null);
    try t.expect(std.mem.indexOf(u8, answer, "cursor expired or observation changed; restart pagination without a cursor") != null);
}
