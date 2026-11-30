// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Reads one file with a chosen framing and start and prints each data record's bytes and offsets as one JSON line.
// Holds: Any invocation other than --file with path, framing and start fails before a file is opened; checkpoints are never printed.

const std = @import("std");
const shared = @import("shared");
const files = @import("engine_probe").core.durable_file_source;
const source_record = @import("engine_probe").core.source_record;
pub fn main(init: std.process.Init) !void {
    shared.runtime.set(init.io);
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const args = try init.minimal.args.toSlice(allocator);
    if (args.len > 1 and std.mem.eql(u8, args[1], "--file")) {
        if (args.len != 5) return error.UsageFilePathFramingStart;
        const framing = std.meta.stringToEnum(files.Framing, args[3]) orelse return error.InvalidFraming;
        const start = std.meta.stringToEnum(files.Start, args[4]) orelse return error.InvalidStart;
        var source = try files.FileSource.init(allocator, args[2], "file-fixture", start, null);
        defer source.deinit();
        source.framing = framing;
        while (try source.poll(onFile, null)) {}
        return;
    }
    return error.JournalReaderRetired;
}

fn onFile(record: source_record.Record, _: ?*anyopaque) !void {
    if (record.kind == .checkpoint) return;
    var stdout_writer = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
    const writer = &stdout_writer.interface;
    // Why: Record bytes may hold quotes, control bytes or invalid UTF-8, so they are hex-encoded instead of placed in a JSON string.
    try writer.print("{{\"message_hex\":\"{x}\",\"byte_start\":{d},\"byte_end\":{d}}}\n", .{ record.message, record.byte_start.?, record.byte_end.? });
}
