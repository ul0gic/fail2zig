// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Builds, encodes and restores the native allowlist of networks, self addresses and hostnames, and checks addresses against it.
// Holds: Only a literal, self, host or cached hostname match ignores an address; an uncached name is pending or unusable, not not_ignored.

const std = @import("std");
const dns = @import("dns.zig");
const Ip = @import("shared").IpAddress;
const Cidr = @import("cidr.zig").Cidr;
pub const version: u16 = 2;
pub const max_entries = 1024;
pub const max_hostnames = 16;
pub const max_file_bytes = 64 * 1024;
pub const max_checkpoint_bytes = 64 * 1024;
pub const Entry = union(enum) { network: Cidr, self: Ip, hostname: dns.Name };
pub const Options = struct {
    parent_generation: [32]u8,
    resolver_generation: [32]u8,
    family: dns.Family = .both,
    self_required: bool = false,
    self_ready: bool = false,
    self_addresses: []const Ip = &.{},
    // Does:  Points at the live host addresses the jail excludes; outside payload and generation, so an address change needs no checkpoint.
    host: ?*const []const Ip = null,
};
pub const Dependency = struct { request: dns.Request, revision: u64, valid_until_us: i64 };
pub const Decision = struct {
    kind: enum { ignored, not_ignored, pending, unusable },
    origin: enum { literal, self, hostname, no_match, unavailable },
    dependencies: [max_hostnames]Dependency = undefined,
    count: u8 = 0,
    request: ?dns.Request = null,
};
pub const Snapshot = struct {
    allocator: std.mem.Allocator,
    options: Options,
    entries: []Entry,
    payload: []u8,
    generation: [32]u8,
    pub fn create(allocator: std.mem.Allocator, options: Options, values: []const []const u8) !*Snapshot {
        if (options.self_required and !options.self_ready) return error.SelfStateUnavailable;
        const self_count = if (options.self_required) options.self_addresses.len else 0;
        if (values.len > max_entries or self_count > max_entries - values.len) return error.IgnoreLimit;
        const entries = try allocator.alloc(Entry, values.len + self_count);
        errdefer allocator.free(entries);
        var hostnames: usize = 0;
        for (values, 0..) |value, i| {
            if (value.len == 0 or value.len > 254 or std.mem.indexOfAny(u8, value, " \t\r\n\x00") != null) return error.InvalidIgnoreEntry;
            if (Cidr.parse(value)) |network| entries[i] = .{ .network = network } else |_| {
                const hostname = dns.Name.init(value) catch return error.InvalidIgnoreEntry;
                hostnames += 1;
                if (hostnames > max_hostnames) return error.IgnoreDependencyLimit;
                entries[i] = .{ .hostname = hostname };
            }
        }
        for (options.self_addresses[0..self_count], 0..) |ip, i| {
            try validateIp(ip);
            entries[values.len + i] = .{ .self = ip };
        }
        return build(allocator, options, entries);
    }
    fn build(allocator: std.mem.Allocator, options: Options, entries: []Entry) !*Snapshot {
        return buildVersion(allocator, options, entries, version);
    }
    fn buildVersion(allocator: std.mem.Allocator, options: Options, entries: []Entry, format_version: u16) !*Snapshot {
        const owner = try allocator.create(Snapshot);
        errdefer allocator.destroy(owner);
        var bytes = std.array_list.Managed(u8).init(allocator);
        errdefer bytes.deinit();
        var header = @as([80]u8, @splat(0));
        @memcpy(header[0..4], "F2NI");
        std.mem.writeInt(u16, header[4..6], format_version, .little);
        header[6] = @intFromBool(options.self_required);
        header[7] = switch (options.family) {
            .v4 => 4,
            .v6 => 6,
            .both => 10,
        };
        @memcpy(header[8..40], &options.parent_generation);
        @memcpy(header[40..72], &options.resolver_generation);
        std.mem.writeInt(u16, header[72..74], @intCast(entries.len), .little);
        try bytes.appendSlice(&header);
        for (entries) |entry| {
            var encoded: [256]u8 = undefined;
            const length = try encodeValue(entry, &encoded);
            if (length > max_checkpoint_bytes - bytes.items.len) return error.IgnoreLimit;
            try bytes.appendSlice(encoded[0..length]);
        }
        const payload = try bytes.toOwnedSlice();
        var generation: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(payload, &generation, .{});
        var held = options;
        held.self_addresses = &.{};
        owner.* = .{ .allocator = allocator, .options = held, .entries = entries, .payload = payload, .generation = generation };
        return owner;
    }
    pub fn destroy(self: *Snapshot) void {
        const allocator = self.allocator;
        allocator.free(self.entries);
        allocator.free(self.payload);
        allocator.destroy(self);
    }
    pub fn restore(allocator: std.mem.Allocator, expected: Options, bytes: []const u8) !*Snapshot {
        return restoreVersion(allocator, expected, bytes, version);
    }
    pub fn restoreLegacy(allocator: std.mem.Allocator, expected: Options, bytes: []const u8) !*Snapshot {
        return restoreVersion(allocator, expected, bytes, 1);
    }
    fn restoreVersion(allocator: std.mem.Allocator, expected: Options, bytes: []const u8, format_version: u16) !*Snapshot {
        if (expected.self_required and !expected.self_ready) return error.SelfStateUnavailable;
        if (bytes.len < 80 or bytes.len > max_checkpoint_bytes or !std.mem.eql(u8, bytes[0..4], "F2NI")) return error.InvalidIgnoreCheckpoint;
        if (std.mem.readInt(u16, bytes[4..6], .little) != format_version or bytes[6] > 1 or !std.mem.allEqual(u8, bytes[74..80], 0)) return error.UnsupportedIgnoreCheckpoint;
        const family: dns.Family = switch (bytes[7]) {
            4 => .v4,
            6 => .v6,
            10 => .both,
            else => return error.InvalidIgnoreCheckpoint,
        };
        if (!std.mem.eql(u8, bytes[8..40], &expected.parent_generation) or !std.mem.eql(u8, bytes[40..72], &expected.resolver_generation) or
            family != expected.family or (bytes[6] == 1) != expected.self_required) return error.IgnoreGenerationMismatch;
        const count = std.mem.readInt(u16, bytes[72..74], .little);
        if (count > max_entries) return error.IgnoreLimit;
        const entries = try allocator.alloc(Entry, count);
        errdefer allocator.free(entries);
        var at: usize = 80;
        var hostnames: usize = 0;
        var self_count: usize = 0;
        for (entries) |*entry| {
            if (bytes.len - at < 3) return error.InvalidIgnoreCheckpoint;
            const tag = bytes[at];
            const length = std.mem.readInt(u16, bytes[at + 1 ..][0..2], .little);
            at += 3;
            if (length > bytes.len - at) return error.InvalidIgnoreCheckpoint;
            const data = bytes[at .. at + length];
            at += length;
            entry.* = try decodeValue(tag, data);
            if (entry.* == .hostname) {
                hostnames += 1;
                if (hostnames > max_hostnames) return error.IgnoreDependencyLimit;
            }
            if (entry.* == .self and !expected.self_required) return error.InvalidIgnoreCheckpoint;
            if (entry.* == .self) {
                if (self_count >= expected.self_addresses.len or !entry.self.eql(expected.self_addresses[self_count])) return error.IgnoreSelfGenerationMismatch;
                self_count += 1;
            }
        }
        if (expected.self_required and self_count != expected.self_addresses.len) return error.IgnoreSelfGenerationMismatch;
        if (at != bytes.len) return error.InvalidIgnoreCheckpoint;
        return buildVersion(allocator, expected, entries, format_version);
    }
    pub fn check(self: *const Snapshot, ip: Ip, cache: ?*const dns.Cache, now_us: i64) !Decision {
        try validateIp(ip);
        if (self.options.host) |host| for (host.*) |address| if (address.eql(ip)) return .{ .kind = .ignored, .origin = .self };
        for (self.entries) |entry| switch (entry) {
            .network => |network| if (network.contains(ip)) return .{ .kind = .ignored, .origin = .literal },
            .self => |address| if (address.eql(ip)) return .{ .kind = .ignored, .origin = .self },
            .hostname => {},
        };
        var decision = Decision{ .kind = .not_ignored, .origin = .no_match };
        var seen: [max_hostnames]dns.Name = undefined;
        var seen_count: usize = 0;
        for (self.entries) |entry| if (entry == .hostname) {
            var duplicate = false;
            for (seen[0..seen_count]) |prior| if (std.mem.eql(u8, prior.slice(), entry.hostname.slice())) {
                duplicate = true;
                break;
            };
            if (duplicate) continue;
            seen[seen_count] = entry.hostname;
            seen_count += 1;
            const request = dns.Request{ .name = entry.hostname, .family = self.options.family, .generation = self.options.resolver_generation };
            const saved = if (cache) |owner| try owner.lookup(request, now_us) else null;
            if (saved) |snapshot| {
                const dependency = Dependency{ .request = request, .revision = snapshot.revision, .valid_until_us = snapshot.result.valid_until_us };
                for (snapshot.result.answer.addresses[0..snapshot.result.answer.count]) |address| if (address.eql(ip)) {
                    var matched = Decision{ .kind = .ignored, .origin = .hostname, .count = 1 };
                    matched.dependencies[0] = dependency;
                    return matched;
                };
                decision.dependencies[decision.count] = dependency;
                decision.count += 1;
            } else {
                const failure = if (cache) |owner| try owner.failed(request, now_us) else null;
                // Why: Only a lookup that can never succeed settles the name; a transient failure leaves it pending for another ask.
                if (failure) |value| if (value.definite) {
                    decision.kind = .unusable;
                    decision.origin = .unavailable;
                };
                if (decision.kind == .unusable) continue;
                decision.kind = .pending;
                decision.origin = .unavailable;
                if (decision.request == null) decision.request = request;
            }
        };
        return decision;
    }
};
pub const Owner = struct {
    live: *Snapshot,
    revision: u64,
    in_flight: bool = false,
    pub const Stage = struct {
        owner: *Owner,
        next: *Snapshot,
        old: *Snapshot,
        expected_revision: u64,
        published: bool = false,
        pub fn publish(self: *Stage) void {
            self.owner.live = self.next;
            self.owner.revision = self.expected_revision + 1;
            self.published = true;
        }
        pub fn release(self: *Stage) void {
            if (self.published) self.old.destroy() else self.next.destroy();
            self.owner.in_flight = false;
        }
    };
    pub fn prepare(self: *Owner, replacement: *Snapshot) !Stage {
        if (self.in_flight) return error.IgnoreBusy;
        if (self.revision >= std.math.maxInt(i64) or replacement == self.live) return error.InvalidIgnoreRevision;
        self.in_flight = true;
        return .{ .owner = self, .next = replacement, .old = self.live, .expected_revision = self.revision };
    }
    pub fn deinit(self: *Owner) void {
        self.live.destroy();
    }
};
// Does:  Refuses an IPv6 value that fromIpv6Bits would rewrite or refuse, so each IPv4 host has one form.
fn validateIp(ip: Ip) !void {
    if (ip == .ipv6) {
        const canonical = Ip.fromIpv6Bits(ip.ipv6) catch return error.InvalidIgnoreEntry;
        if (!canonical.eql(ip)) return error.InvalidIgnoreEntry;
    }
}
fn encodeValue(entry: Entry, bytes: *[256]u8) !usize {
    var length: u16 = 0;
    switch (entry) {
        .hostname => |hostname| {
            try hostname.validate();
            bytes[0] = 1;
            length = hostname.text.len;
            @memcpy(bytes[3 .. 3 + length], hostname.slice());
        },
        .self => |ip| switch (ip) {
            .ipv4 => |v| {
                bytes[0] = 14;
                length = 4;
                std.mem.writeInt(u32, bytes[3..7], v, .big);
            },
            .ipv6 => |v| {
                bytes[0] = 16;
                length = 16;
                std.mem.writeInt(u128, bytes[3..19], v, .big);
            },
        },
        .network => |network| switch (network) {
            .v4 => |v| {
                bytes[0] = 4;
                length = 5;
                bytes[3] = @intCast(@popCount(v.mask));
                std.mem.writeInt(u32, bytes[4..8], v.net, .big);
            },
            .v6 => |v| {
                bytes[0] = 6;
                length = 17;
                bytes[3] = @intCast(@popCount(v.mask));
                std.mem.writeInt(u128, bytes[4..20], v.net, .big);
            },
        },
    }
    std.mem.writeInt(u16, bytes[1..3], length, .little);
    return 3 + @as(usize, length);
}
fn decodeValue(tag: u8, bytes: []const u8) !Entry {
    return switch (tag) {
        1 => blk: {
            const name = dns.Name.init(bytes) catch return error.InvalidIgnoreCheckpoint;
            if (!std.mem.eql(u8, name.slice(), bytes)) return error.InvalidIgnoreCheckpoint;
            break :blk .{ .hostname = name };
        },
        4 => blk: {
            if (bytes.len != 5 or bytes[0] > 32) return error.InvalidIgnoreCheckpoint;
            const mask: u32 = if (bytes[0] == 0) 0 else @as(u32, std.math.maxInt(u32)) << @as(u5, @intCast(32 - @as(u16, bytes[0])));
            const net = std.mem.readInt(u32, bytes[1..5], .big);
            // Why: Host bits must be clear, so each network has one encoding.
            if (net & mask != net) return error.InvalidIgnoreCheckpoint;
            break :blk .{ .network = .{ .v4 = .{ .net = net, .mask = mask } } };
        },
        6 => blk: {
            if (bytes.len != 17 or bytes[0] > 128) return error.InvalidIgnoreCheckpoint;
            const mask: u128 = if (bytes[0] == 0) 0 else @as(u128, std.math.maxInt(u128)) << @as(u7, @intCast(128 - @as(u16, bytes[0])));
            const net = std.mem.readInt(u128, bytes[1..17], .big);
            if (net & mask != net) return error.InvalidIgnoreCheckpoint;
            break :blk .{ .network = .{ .v6 = .{ .net = net, .mask = mask } } };
        },
        14 => if (bytes.len == 4) .{ .self = .{ .ipv4 = std.mem.readInt(u32, bytes[0..4], .big) } } else error.InvalidIgnoreCheckpoint,
        16 => blk: {
            if (bytes.len != 16) return error.InvalidIgnoreCheckpoint;
            const ip = Ip{ .ipv6 = std.mem.readInt(u128, bytes[0..16], .big) };
            validateIp(ip) catch return error.InvalidIgnoreCheckpoint;
            break :blk .{ .self = ip };
        },
        else => error.InvalidIgnoreCheckpoint,
    };
}
