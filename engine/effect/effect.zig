// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines a firewall effect: its installation, scope, lease, status and owner records, and the hashes that identify them.
// Holds: A host scope keys under the v1 domain over its 24-byte form and a range under the v2 domain over its 92-byte rule form.

const std = @import("std");
const shared = @import("shared");
const detection = @import("../detect/detection_record.zig");
const ban_scope = @import("../ban/scope.zig");
const rule_scope = @import("../firewall/scope.zig");
const native_lease = @import("lease.zig");
const ban_limits = @import("../ban/limits.zig");
pub const Origin = @import("shared").types.Origin;
pub const Hash = [32]u8;
pub const max_effects = ban_limits.active_cap;
pub const Error = error{
    InvalidEffect,
    EffectScopeNotRealized,
    EffectStorageRequired,
    InstallationRequired,
    InstallationMismatch,
    NamespaceAdmissionRequired,
    EffectCapacity,
    StaleEffect,
    EffectGenerationMismatch,
    EffectReconciliationRequired,
    EffectExpired,
    EffectClockReversed,
    IncompleteEffectObservation,
};
pub const Backend = enum(u8) { nftables = 1, iptables = 2, ipset = 3 };
pub const Installation = struct {
    id: [16]u8,
    backend: Backend,
    selector_len: u16,
    selector_bytes: [256]u8 = @as([256]u8, @splat(0)),
    pub fn init(id: [16]u8, backend: Backend, selector_value: []const u8) Error!Installation {
        if (std.mem.allEqual(u8, &id, 0) or selector_value.len == 0 or selector_value.len > 256 or std.mem.indexOfScalar(u8, selector_value, 0) != null) return error.InvalidEffect;
        var result = Installation{ .id = id, .backend = backend, .selector_len = @intCast(selector_value.len) };
        @memcpy(result.selector_bytes[0..selector_value.len], selector_value);
        return result;
    }
    pub fn selector(self: *const Installation) []const u8 {
        return self.selector_bytes[0..self.selector_len];
    }
    pub fn validate(self: *const Installation) Error!void {
        if (self.selector_len > 256) return error.InvalidEffect;
        const canonical = try init(self.id, self.backend, self.selector());
        if (!std.mem.eql(u8, &canonical.selector_bytes, &self.selector_bytes)) return error.InvalidEffect;
    }
};
pub const NamespaceAdmission = struct { selector: []const u8, disposition: enum { verified_absent, verified_owned } };

pub const Scope = struct {
    canonical: ban_scope.Scope,
    pub const encoded_bytes = 24;
    pub fn exact(value: ban_scope.Scope) Error!Scope {
        if (!value.valid()) return error.InvalidEffect;
        return .{ .canonical = value };
    }
    pub fn validate(self: Scope) Error!void {
        if (!self.canonical.valid()) return error.InvalidEffect;
        if (self.canonical.range()) return;
        const subject: detection.Subject = if (self.canonical.ipv4()) .{ .v4 = self.canonical.addr[0..4].* } else .{ .v6 = self.canonical.addr };
        subject.validate() catch return error.InvalidEffect;
        if (subject.unenforceable()) return error.InvalidEffect;
    }
    pub fn encode(self: Scope) Error![encoded_bytes]u8 {
        try self.validate();
        if (self.canonical.range()) return error.EffectScopeNotRealized;
        var bytes = @as([encoded_bytes]u8, @splat(0));
        bytes[0] = 1;
        bytes[1] = if (self.canonical.ipv4()) 4 else 6;
        bytes[2] = self.canonical.prefix;
        bytes[4] = 1;
        bytes[5] = 1;
        @memcpy(bytes[8..24], &self.canonical.addr);
        return bytes;
    }
    // Holds: The domain strings and encodings hashed here are stored in scope keys; changing either stops stored keys recomputing equal.
    pub fn key(self: Scope, installation: Installation) Error!Hash {
        try installation.validate();
        if (!self.canonical.range()) {
            const wire = try self.encode();
            return hashParts("fail2zig-native-physical-effect-v1", &.{ &installation.id, &.{@backingInt(installation.backend)}, &wire });
        }
        try self.validate();
        const wire = rule_scope.encode(self.canonical);
        return hashParts("fail2zig-native-physical-effect-v2", &.{ &installation.id, &.{@backingInt(installation.backend)}, &wire });
    }
};
pub const Lease = native_lease.Lease;
pub const Status = enum(u8) { pending = 1, dispatched, applied, absent, superseded, expired };
pub const Token = struct { installation: [16]u8, scope_key: Hash, intent_id: Hash, revision: u64 };
pub const Entry = struct {
    scope: Scope,
    scope_key: Hash,
    revision: u64,
    desired: Lease,
    intent_id: Hash,
    status: Status,
    intent_us: i64,
    pub fn token(self: Entry, installation: [16]u8) Token {
        return .{ .installation = installation, .scope_key = self.scope_key, .intent_id = self.intent_id, .revision = self.revision };
    }
};
pub const Owner = struct {
    jail: detection.Name,
    generation: Hash,
    decision_id: Hash,
    revision: u64,
    lease: Lease,
    decided_us: i64,
    origin: Origin,
};
pub const Page = struct { revision: u64, count: usize, more: bool };
pub const Observation = struct {
    installation: [16]u8,
    scope_key: Hash,
    fingerprint: Hash,
    observed_us: i64,
    qualification: enum { complete_owned, incomplete, foreign, changed },
    state: ?Lease,
};
pub const Clock = struct {
    prepared_us: i64,
    context: ?*anyopaque = null,
    read: *const fn (?*anyopaque) i64 = system,
    fn system(_: ?*anyopaque) i64 {
        return shared.clock.microTimestamp();
    }
    // Does:  Reads the clock and refuses a time earlier than prepared_us or the given floor as EffectClockReversed.
    pub fn checked(self: Clock, floor_us: ?i64) Error!i64 {
        const now = self.read(self.context);
        if (now < self.prepared_us or (floor_us != null and now < floor_us.?)) return error.EffectClockReversed;
        return now;
    }
};
// Holds: The domain ends at a zero byte and each part follows its 8-byte length, so two different part lists never hash the same bytes.
pub fn hashParts(domain: []const u8, parts: []const []const u8) Hash {
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(domain);
    hash.update(&.{0});
    for (parts) |part| {
        var size: [8]u8 = undefined;
        std.mem.writeInt(u64, &size, part.len, .little);
        hash.update(&size);
        hash.update(part);
    }
    var result: Hash = undefined;
    hash.final(&result);
    return result;
}
