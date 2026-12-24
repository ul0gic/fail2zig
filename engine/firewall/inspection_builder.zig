// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Collects read-back entries and scoped rule groups into one sorted, fingerprinted snapshot.
// Holds: A finished snapshot holds no entry twice: a repeated host fails as DumpInterrupted, any other repeat as UnknownState.

const std = @import("std");
const mem = @import("std").mem;
const Entry = @import("inspection.zig").Entry;
const Error = @import("inspection.zig").Error;
const Inspector = @import("inspection.zig").Inspector;
const Limits = @import("inspection.zig").Limits;
const ScopedRuleMetadata = @import("inspection.zig").ScopedRuleMetadata;
const Snapshot = @import("inspection.zig").Snapshot;
const rule_scope = @import("scope.zig");
const entryLess = @import("inspection_entries.zig").entryLess;
const entryScope = @import("inspection_entries.zig").entryScope;
const standing_mod = @import("standing.zig");
const Layout = @import("layout.zig").Layout;

pub const Builder = struct {
    inspector: *Inspector,
    limits: Limits,
    entries: std.array_list.Managed(Entry),
    present: bool = false,
    layout: Layout = .host,
    standing: standing_mod.Structure = .absent,
    standing_seen: u32 = 0,
    transient_bytes: usize = 0,
    topology: std.crypto.hash.sha2.Sha256 = std.crypto.hash.sha2.Sha256.init(.{}),
    pub fn init(inspector: *Inspector, limits: Limits) Builder {
        return .{ .inspector = inspector, .limits = limits, .entries = std.array_list.Managed(Entry).init(inspector.allocator) };
    }
    pub fn deinit(self: *Builder) void {
        self.entries.deinit();
    }
    pub fn add(self: *Builder, e: Entry) Error!void {
        if (self.entries.items.len >= self.limits.max_entries or
            self.entries.items.len >= self.limits.max_bytes / @sizeOf(Entry)) return error.LimitExceeded;
        if (self.transient_bytes > self.limits.max_bytes) return error.LimitExceeded;
        const capacity_limit = @min(self.limits.max_entries, (self.limits.max_bytes - self.transient_bytes) / (2 * @sizeOf(Entry)));
        if (self.entries.items.len >= capacity_limit) return error.LimitExceeded;
        if (self.entries.items.len == self.entries.capacity) {
            const capacity = @min(capacity_limit, self.entries.capacity + self.entries.capacity / 2 + 8);
            try self.entries.ensureTotalCapacityPrecise(capacity);
        }
        self.entries.appendAssumeCapacity(e);
    }
    pub fn structureDigest(self: *const Builder) [32]u8 {
        var structure = self.topology;
        structure.update(&.{ @intFromBool(self.present), @backingInt(self.standing) });
        var digest: [32]u8 = undefined;
        structure.final(&digest);
        return digest;
    }
    pub fn finish(self: *Builder, start: u64, end: u64) Error!Snapshot {
        mem.sort(Entry, self.entries.items, {}, entryLess);
        for (self.entries.items, 0..) |e, index| {
            // Why: Walking a hash set during a kernel resize can yield an element twice, so a duplicate host is a read to repeat.
            if (index > 0 and !entryLess(
                {},
                self.entries.items[index - 1],
                e,
            )) return if (e.scope == null and self.entries.items[index - 1].scope == null) error.DumpInterrupted else error.UnknownState;
            self.topology.update(&rule_scope.encode(entryScope(e)));
            self.topology.update(&.{ @intFromBool(e.remaining_ms != null), @intFromBool(e.deadline_us != null), @intFromBool(e.effect_id != null), @intFromBool(e.partial) });
            if (e.deadline_us) |deadline| self.topology.update(mem.asBytes(&deadline));
            if (e.effect_id) |identity| self.topology.update(&identity);
        }
        self.topology.update(&.{ @intFromBool(self.present), @backingInt(self.standing) });
        var fingerprint: [32]u8 = undefined;
        self.topology.final(&fingerprint);
        const entries = try self.entries.toOwnedSlice();
        self.inspector.retained_bytes += entries.len * @sizeOf(Entry);
        return .{
            .inspector = self.inspector,
            .installation = self.inspector.installation,
            .state = if (self.present) .owned else .absent,
            .layout = self.layout,
            .standing = self.standing,
            .standing_seen = self.standing_seen,
            .entries = entries,
            .capacity = entries.len,
            .fingerprint = fingerprint,
            .observed_start_ns = start,
            .observed_end_ns = end,
        };
    }
};

pub const ScopedGroup = struct {
    effect_id: [32]u8,
    scope: @import("../ban/scope.zig").Scope,
    deadline_us: ?i64,
    partial: bool,
    bucket_head: u32,
    next: u32,
};

fn groupBucket(hash: u64, capacity: usize) usize {
    return @intCast(hash % capacity);
}

// Holds: Every allocated slot carries a bucket head; links name one-based group indices, with zero marking the end.
fn rebuildGroupIndex(groups: *std.array_list.Managed(ScopedGroup)) void {
    const slots = groups.allocatedSlice();
    for (slots) |*slot| slot.bucket_head = 0;
    for (groups.items, 0..) |*group, index| {
        const bucket = groupBucket(std.hash.Wyhash.hash(0, &group.effect_id), slots.len);
        group.next = slots[bucket].bucket_head;
        slots[bucket].bucket_head = @intCast(index + 1);
    }
}

// Holds: A second rule carrying a group's effect id marks the group partial, and one with another scope fails as ForeignState.
pub fn collectScopedGroup(groups: *std.array_list.Managed(ScopedGroup), metadata: ScopedRuleMetadata, limits: Limits) Error!void {
    const hash = std.hash.Wyhash.hash(0, &metadata.effect_id);
    if (groups.items.len != 0) {
        var link = groups.allocatedSlice()[groupBucket(hash, groups.capacity)].bucket_head;
        while (link != 0) {
            const group = &groups.items[link - 1];
            if (mem.eql(u8, &group.effect_id, &metadata.effect_id)) {
                if (!std.meta.eql(group.scope, metadata.scope)) return error.ForeignState;
                group.partial = true;
                return;
            }
            link = group.next;
        }
    }

    const limit = @min(limits.max_entries, limits.max_bytes / @sizeOf(ScopedGroup));
    const index = groups.items.len;
    if (index >= limit) return error.LimitExceeded;
    if (index == groups.capacity or index == 0) {
        const capacity = std.ArrayList(ScopedGroup).growCapacity(index + 1);
        try groups.ensureTotalCapacityPrecise(@min(limit, capacity));
        rebuildGroupIndex(groups);
    }
    const slots = groups.allocatedSlice();
    const head = &slots[groupBucket(hash, slots.len)].bucket_head;
    groups.appendAssumeCapacity(.{
        .effect_id = metadata.effect_id,
        .scope = metadata.scope,
        .deadline_us = metadata.deadline_us,
        .partial = false,
        .bucket_head = slots[index].bucket_head,
        .next = head.*,
    });
    head.* = @intCast(index + 1);
}

pub fn finishScopedGroups(builder: *Builder, groups: []const ScopedGroup) Error!void {
    for (groups) |group| {
        try builder.add(.{
            .address = group.scope.address(),
            .scope = group.scope,
            .deadline_us = group.deadline_us,
            .effect_id = group.effect_id,
            .partial = group.partial,
        });
    }
}
