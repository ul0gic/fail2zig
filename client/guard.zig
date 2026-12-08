// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Decides whether a manual ban target or a list entry would cover a loopback address, an address of this host or the SSH peer.
// Holds: A target covering a loopback, host or SSH peer address is protected; otherwise incomplete host discovery leaves it unverified.

const std = @import("std");
const shared = @import("shared");

const IpAddress = shared.IpAddress;
const IgnoreEntry = shared.types.IgnoreEntry;
const SelfAddresses = shared.self_addresses.SelfAddresses;

pub const GuardReason = enum { loopback, host_address, ssh_peer };

pub const Unverified = enum { read_failed, address_cap, dump_interrupted };

pub const GuardVerdict = union(enum) {
    allowed,
    protected: struct { matched: IpAddress, reason: GuardReason },
    unverified: Unverified,
};

const Loopback = struct { range: IgnoreEntry, address: IpAddress };

const loopbacks = [_]Loopback{
    .{ .range = .{ .family = .v4, .address = .{ 127, 0, 0, 0 } ++ @as([12]u8, @splat(0)), .prefix = 8 }, .address = .{ .ipv4 = 0x7f00_0001 } },
    .{ .range = .{ .family = .v6, .address = @as([15]u8, @splat(0)) ++ .{1}, .prefix = 128 }, .address = .{ .ipv6 = 1 } },
};

// Does:  Judges a target against the host's addresses, where null means the host-address read failed.
pub fn check(target: IgnoreEntry, self: ?SelfAddresses, ssh_connection: ?[]const u8) GuardVerdict {
    for (loopbacks) |loopback| {
        if (loopback.range.contains(target.network())) return protect(target.network(), .loopback);
        if (target.contains(loopback.address)) return protect(loopback.address, .loopback);
    }
    const addresses: []const IpAddress = if (self) |list| list.addresses else &.{};
    for (addresses) |address| {
        if (target.contains(address)) return protect(address, .host_address);
    }
    if (sshPeer(ssh_connection)) |peer| {
        if (target.contains(peer)) return protect(peer, .ssh_peer);
    }
    const list = self orelse return .{ .unverified = .read_failed };
    const incomplete = list.incomplete orelse return .allowed;
    return .{ .unverified = switch (incomplete) {
        .address_cap => .address_cap,
        .dump_interrupted => .dump_interrupted,
    } };
}

pub fn reasonText(reason: GuardReason) []const u8 {
    return switch (reason) {
        .loopback => "loopback address",
        .host_address => "this host's address",
        .ssh_peer => "your SSH peer address",
    };
}

pub fn unverifiedText(unverified: Unverified) []const u8 {
    return switch (unverified) {
        .read_failed => "the kernel did not answer the address request",
        .address_cap => std.fmt.comptimePrint("the host has more than {d} addresses and only the first {d} were read", .{ shared.self_addresses.max_self_addresses, shared.self_addresses.max_self_addresses }),
        .dump_interrupted => "the host's addresses changed while they were being read",
    };
}

fn protect(matched: IpAddress, reason: GuardReason) GuardVerdict {
    return .{ .protected = .{ .matched = matched, .reason = reason } };
}

// Why: SSH_CONNECTION holds client address, client port, server address and server port, space-separated (ssh(1)).
fn sshPeer(ssh_connection: ?[]const u8) ?IpAddress {
    const value = ssh_connection orelse return null;
    var fields = std.mem.tokenizeScalar(u8, value, ' ');
    const first = fields.next() orelse return null;
    const address = first[0 .. std.mem.indexOfScalar(u8, first, '%') orelse first.len];
    return IpAddress.parse(address) catch null;
}
