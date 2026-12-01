// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Polls one file before and after appending a line and prints each stage's events, position and operation state as JSON.
// Holds: Its only writes append whole lines at the end of the probed file; existing bytes are never truncated or rewritten.

const std = @import("std");
const shared = @import("shared");
const files = @import("engine_probe").core.durable_file_source;
const records = @import("engine_probe").core.source_record;
const Event = struct { line: []const u8, live: bool };
const Capture = struct {
    allocator: std.mem.Allocator,
    source: *files.FileSource,
    events: std.array_list.Managed(Event),
    append_during_ack: ?[]const u8 = null,
    fn ack(record: records.Record, context: ?*anyopaque) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        if (record.kind == .data) try self.events.append(.{ .line = try self.allocator.dupe(u8, record.message), .live = self.source.in_operation });
        if (record.kind == .data) if (self.append_during_ack) |path| {
            self.append_during_ack = null;
            const io = shared.runtime.io();
            var writer = try std.Io.Dir.cwd().openFile(io, path, .{ .mode = .write_only });
            defer writer.close(io);
            try writer.writePositionalAll(io, "during acknowledgement\n", try writer.length(io));
        };
    }
};
pub fn main(init: std.process.Init) !void {
    shared.runtime.set(init.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 4 and args.len != 5) return error.InvalidArguments;
    const tail = std.mem.eql(u8, args[2], "1");
    const restored = !std.mem.eql(u8, args[3], "none");
    // Why: A restored run starts at the tail, so its first poll delivers no existing line before the saved offset is applied.
    var source = try files.FileSource.init(a, args[1], "original-mode", if (tail or restored) .tail else .head, null);
    defer source.deinit();
    var capture = Capture{ .allocator = a, .source = &source, .events = std.array_list.Managed(Event).init(a), .append_during_ack = if (args.len == 5) args[1] else null };
    if (restored) {
        _ = try source.poll(Capture.ack, &capture);
        // Why: The first poll builds a checkpoint with the file's real device, inode and prefix, so only its offset is replaced.
        var checkpoint = source.committed.?;
        checkpoint.offset = try std.fmt.parseInt(u64, args[3], 10);
        source.deinit();
        source = try files.FileSource.init(a, args[1], "original-mode", .head, checkpoint);
    }
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &.{});
    const out = &stdout_writer.interface;
    try out.writeByte('[');
    for (0..2) |step| {
        if (step != 0) {
            var writer = try std.Io.Dir.cwd().openFile(init.io, args[1], .{ .mode = .write_only });
            defer writer.close(init.io);
            try writer.writePositionalAll(init.io, "later\n", try writer.length(init.io));
            try out.writeByte(',');
        }
        capture.events.clearRetainingCapacity();
        const before = source.in_operation;
        while (try source.poll(Capture.ack, &capture)) {}
        try std.json.Stringify.value(
            .{ .stage = if (step == 0) "first" else "append", .before = before, .after = source.in_operation, .position = source.committed.?.offset, .events = capture.events.items },
            .{},
            out,
        );
    }
    try out.writeByte(']');
}
