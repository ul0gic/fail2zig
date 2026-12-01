// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Polls every file matching the given patterns from its first byte and prints the delivered lines and final offsets as JSON.
// Holds: No store is opened and offsets live only in memory, so nothing is written anywhere except the JSON on stdout.

const std = @import("std");
const shared = @import("shared");
const files = @import("engine_probe").core.durable_file_source;
const Capture = struct {
    allocator: std.mem.Allocator,
    messages: std.array_list.Managed([]const u8),
    fn ack(record: @import("engine_probe").core.source_record.Record, context: ?*anyopaque) !void {
        const self: *Capture = @ptrCast(@alignCast(context.?));
        if (record.kind == .data) try self.messages.append(try self.allocator.dupe(u8, record.message));
    }
};
pub fn main(init: std.process.Init) !void {
    shared.runtime.set(init.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len < 2) return error.InvalidArguments;
    var set = try files.FileSet.init(allocator, "original-aliases");
    defer set.deinit();
    for (args[1..]) |pattern| try set.add(pattern, .head);
    var capture = Capture{ .allocator = allocator, .messages = std.array_list.Managed([]const u8).init(allocator) };
    while (try set.poll(Capture.ack, &capture) != 0) {}
    const positions = try allocator.alloc(u64, set.sources.items.len);
    for (set.sources.items, 0..) |source, index| positions[index] = source.committed.?.offset;
    var stdout_writer = std.Io.File.stdout().writerStreaming(init.io, &.{});
    try std.json.Stringify.value(.{ .configured_sources = set.sources.items.len, .records = capture.messages.items, .positions = positions }, .{}, &stdout_writer.interface);
}
