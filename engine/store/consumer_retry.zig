// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Stores the retry policies, counts tracking-pool evictions and checks startup state ownership.
// Holds: A jail's retry policy is admitted only when the saved generation and policy equal the configured ones, or none is saved yet.

const std = @import("std");
const detection = @import("../detect/detection_record.zig");
const retry = @import("../detect/retry.zig");
const store = @import("store.zig");
const Error = store.Error;
const Stmt = store.Stmt;
const latest_schema = store.latest_schema;
const eviction_warn_interval_us: i64 = 60 * 1_000_000;

pub const Evictions = struct {
    slots: [max_jail_slots]Slot = @splat(.{}),
    used: u8 = 0,

    const max_jail_slots = 64;
    const Slot = struct { jail: detection.Name = .{ .len = 0 }, total: u64 = 0, unreported: u64 = 0, warned_us: ?i64 = null };

    fn find(self: *const Evictions, jail: []const u8) ?usize {
        for (self.slots[0..self.used], 0..) |*slot, i| if (std.mem.eql(u8, slot.jail.slice(), jail)) return i;
        return null;
    }

    pub fn count(self: *const Evictions, jail: []const u8) u64 {
        return if (self.find(jail)) |i| self.slots[i].total else 0;
    }

    pub fn note(self: *Evictions, jail: []const u8, now_us: i64) error{InvalidRecord}!void {
        const index = self.find(jail) orelse blk: {
            const name = detection.Name.init(jail) catch return error.InvalidRecord;
            var chosen: usize = self.used;
            if (self.used == max_jail_slots) {
                chosen = 0;
                for (self.slots, 0..) |slot, i| {
                    const oldest = self.slots[chosen].warned_us orelse std.math.minInt(i64);
                    if ((slot.warned_us orelse std.math.minInt(i64)) < oldest) chosen = i;
                }
            } else self.used += 1;
            self.slots[chosen] = .{ .jail = name };
            break :blk chosen;
        };
        const slot = &self.slots[index];
        slot.total +|= 1;
        slot.unreported +|= 1;
        if (slot.warned_us) |last| if (now_us - last < eviction_warn_interval_us) return;
        std.log.warn("native: jail={f} tracking pool full: evicted {d} idle subjects in the last 60 s", .{ @import("shared").types.fmtEscapes(jail), slot.unreported });
        slot.unreported = 0;
        slot.warned_us = now_us;
    }
};

pub fn Methods(comptime Store: type) type {
    return struct {
        pub const PoolOccupancy = struct { tracked: u32, banned: u32, tracking_limit: u32, ban_limit: u32 };
        pub const RetryPoolSample = struct { occupancy: PoolOccupancy, as_of_us: i64 };
        pub fn admitRetry(self: *Store, jail: []const u8, generation: [32]u8, policy: retry.Policy) Error!void {
            if (jail.len == 0 or jail.len > 64 or std.mem.indexOfScalar(u8, jail, 0) != null) return error.InvalidRecord;
            _ = try policy.encode();
            try self.beginAdmissionWrite();
            errdefer self.rollback();
            if (!try checkRetryAdmission(self, jail, generation, policy)) {
                const encoded = try policy.encode();
                var insert = try self.statement("INSERT INTO retry_policies VALUES(?1,?2,?3);");
                defer insert.deinit();
                try insert.text(1, jail);
                try insert.blob(2, &generation);
                try insert.blob(3, &encoded);
                try insert.done();
            } else if (try self.readRetryPolicy(jail)) |saved| {
                if (saved.policy.max_subjects != policy.max_subjects) {
                    const encoded = try policy.encode();
                    var update = try self.statement("UPDATE retry_policies SET policy=?3 WHERE jail=?1 AND generation=?2;");
                    defer update.deinit();
                    try update.text(1, jail);
                    try update.blob(2, &generation);
                    try update.blob(3, &encoded);
                    try update.done();
                }
            }
            try self.commitTransaction();
        }

        fn checkRetryAdmission(self: *Store, jail: []const u8, generation: [32]u8, policy: retry.Policy) Error!bool {
            if (jail.len == 0 or jail.len > 64 or std.mem.indexOfScalar(u8, jail, 0) != null) return error.InvalidRecord;
            _ = try policy.encode();
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 9 or schema > latest_schema) return error.RetryStorageRequired;
            if (schema < 16 and policy.duration == .permanent) return error.RetryStorageRequired;
            if (schema < 18 and policy.escalation.enabled) return error.RetryStorageRequired;
            if (try self.readRetryPolicy(jail)) |saved| {
                if (!std.mem.eql(u8, &saved.generation, &generation) or !try retryPoliciesEqual(saved.policy, policy)) return error.RetryGenerationMismatch;
                return true;
            }
            if (try self.revision(jail) != 0) return error.RetryMigrationRequired;
            var pending = try self.statement("SELECT 1 FROM pending_receipts WHERE jail=?1 LIMIT 1;");
            defer pending.deinit();
            try pending.text(1, jail);
            if (try pending.row()) return error.RetryMigrationRequired;
            return false;
        }

        pub const RuntimeAdmission = struct {
            jail: []const u8,
            generation: [32]u8,
            policy: retry.Policy,
            custom: bool = false,
        };
        pub fn validateRuntimeAdmissions(self: *Store, admissions: []const RuntimeAdmission, resolver_generation: ?[32]u8) !void {
            if (admissions.len == 0 or admissions.len > 64) return error.InvalidRecord;
            try self.beginRead();
            errdefer self.rollback();
            var names: [64][]const u8 = undefined;
            for (admissions, 0..) |binding, i| {
                names[i] = binding.jail;
                for (names[0..i]) |prior| if (std.mem.eql(u8, prior, binding.jail)) return error.InvalidRecord;
                _ = try checkRetryAdmission(self, binding.jail, binding.generation, binding.policy);
                var pending = try self.statement("SELECT 1 FROM pending_receipts WHERE jail=?1 AND generation!=?2 LIMIT 1;");
                defer pending.deinit();
                try pending.text(1, binding.jail);
                try pending.blob(2, &binding.generation);
                if (try pending.row()) return error.SourceGenerationMismatch;
            }
            try validateOwnerNamesTx(self, names[0..admissions.len]);
            try self.requireManifestSchema();
            var manifests = try self.statement("SELECT jail,generation FROM consumer_manifests GROUP BY jail,generation;");
            defer manifests.deinit();
            var count: usize = 0;
            while (try manifests.row()) {
                count += 1;
                // Why: Besides one generation per admitted jail, only @shared may hold manifests.
                if (count > admissions.len + 1) return error.ConsumerGenerationMismatch;
                const jail = try manifests.boundedBytes(0, 64);
                const saved = try Store.effectBlob(&manifests, 1, 32);
                if (std.mem.eql(u8, jail, "@shared")) {
                    const expected = resolver_generation orelse return error.UnconfiguredStateOwner;
                    if (!std.mem.eql(u8, &saved, &expected)) return error.ConsumerGenerationMismatch;
                    continue;
                }
                for (admissions) |binding| {
                    if (!std.mem.eql(u8, jail, binding.jail)) continue;
                    if (!binding.custom) return error.UnconfiguredStateOwner;
                    if (!std.mem.eql(u8, &saved, &binding.generation)) return error.ConsumerGenerationMismatch;
                    break;
                } else return error.UnconfiguredStateOwner;
            }
            try self.commitTransaction();
        }

        pub fn readRetryPolicy(self: *Store, jail: []const u8) Error!?retry.Admission {
            var row = try self.statement("SELECT generation,policy FROM retry_policies WHERE jail=?1;");
            defer row.deinit();
            try row.text(1, jail);
            if (!try row.row()) return null;
            if (self.api.column_type(row.ptr, 0) != 4 or self.api.column_type(row.ptr, 1) != 4) return error.InvalidRetryState;
            const generation = try row.boundedBytes(0, 32);
            if (generation.len != 32) return error.InvalidRetryState;
            const raw = try row.boundedBytes(1, retry.policy_bytes);
            if (self.schema_version >= 16 and (raw.len != retry.policy_bytes or raw[4] != 2)) return error.InvalidRetryPolicy;
            var result = retry.Admission{ .generation = undefined, .policy = try retry.Policy.decode(raw) };
            @memcpy(&result.generation, generation);
            return result;
        }

        // Why: Escalation settings are not stored; they reach the saved generation through the source processor's retry hash.
        pub fn retryPoliciesEqual(left: retry.Policy, right: retry.Policy) Error!bool {
            const left_base = try left.identity();
            const right_base = try right.identity();
            return std.mem.eql(u8, &left_base, &right_base);
        }

        pub fn bindSubjectAt(row: *Stmt, subject: *const detection.Subject, family_index: c_int) Error!void {
            subject.validate() catch return error.InvalidRetryState;
            if (subject.unenforceable()) return error.InvalidRetryState;
            switch (subject.*) {
                .v4 => {
                    try row.int(family_index, 4);
                    try row.blob(family_index + 1, &subject.v4);
                },
                .v6 => {
                    try row.int(family_index, 6);
                    try row.blob(family_index + 1, &subject.v6);
                },
            }
        }
        pub fn bindSubject(row: *Stmt, subject: *const detection.Subject) Error!void {
            return bindSubjectAt(row, subject, 2);
        }

        pub fn validateRuntimeOwnerNames(self: *Store, names: []const []const u8) !void {
            if (names.len == 0 or names.len > 64) return error.InvalidRecord;
            try self.beginRead();
            errdefer self.rollback();
            try validateOwnerNamesTx(self, names);
            try self.commitTransaction();
        }
        pub fn validateCustomSourceManifests(self: *Store, jail: []const u8) Error!void {
            if (jail.len == 0 or jail.len > 64) return error.InvalidConsumer;
            try self.beginRead();
            errdefer self.rollback();
            try self.requireManifestSchema();
            var missing = try self.statement("SELECT 1 FROM (SELECT source FROM source_cursors WHERE jail=?1 UNION SELECT source FROM pending_receipts WHERE jail=?1) s LEFT JOIN consumer_manifests m ON m.jail=?1 AND m.source=s.source WHERE m.source IS NULL OR m.ready!=1 LIMIT 1;");
            defer missing.deinit();
            try missing.text(1, jail);
            if (try missing.row()) return error.MissingRequiredConsumer;
            try self.commitTransaction();
        }
        fn validateOwnerNamesTx(self: *Store, names: []const []const u8) !void {
            var row = try self.statement("SELECT jail FROM checkpoints UNION SELECT jail FROM pending_receipts UNION SELECT jail FROM source_cursors UNION SELECT jail FROM retry_policies;");
            defer row.deinit();
            var count: usize = 0;
            while (try row.row()) {
                count += 1;
                if (count > names.len or self.api.column_type(row.ptr, 0) != 3) return error.UnconfiguredStateOwner;
                const jail = try row.boundedBytes(0, 64);
                for (names) |name| {
                    if (std.mem.eql(u8, jail, name)) break;
                } else return error.UnconfiguredStateOwner;
            }
            if (try self.integer("SELECT EXISTS(SELECT 1 FROM source_cursors c LEFT JOIN checkpoints p ON c.jail=p.jail LEFT JOIN records r ON c.jail=r.jail AND c.source=r.source AND c.occurrence=r.occurrence WHERE p.jail IS NULL OR r.jail IS NULL);") != 0) return error.InvalidRecord;
        }
        pub fn validateConsumerOwnership(self: *Store, names: []const []const u8, expected_manifest_count: usize, expected_consumer_revision: u64) !void {
            if (names.len == 0 or names.len > 64 or expected_manifest_count > 4096) return error.InvalidRecord;
            try self.beginRead();
            errdefer self.rollback();
            try self.requireManifestSchema();
            if (try self.consumerRevision() != expected_consumer_revision) return error.StaleConsumerCheckpoint;
            if (try self.integer("SELECT count(*) FROM consumer_manifests;") != expected_manifest_count) return error.ConsumerManifestMismatch;
            var rows = try self.statement("SELECT jail,source,generation,ready FROM consumer_manifests ORDER BY jail,source;");
            defer rows.deinit();
            var count: usize = 0;
            while (try rows.row()) {
                count += 1;
                if (count > expected_manifest_count) return error.ConsumerCapacity;
                const jail = try rows.boundedBytes(0, 64);
                if (try rows.signed(3) != 1) return error.MissingRequiredConsumer;
                if (!std.mem.eql(u8, jail, "@shared")) {
                    for (names) |name| {
                        if (std.mem.eql(u8, jail, name)) break;
                    } else return error.UnconfiguredStateOwner;
                }
            }
            if (try self.integer("SELECT EXISTS(SELECT 1 FROM consumer_checkpoints c WHERE NOT EXISTS(SELECT 1 FROM consumer_requirements r WHERE r.kind=c.kind AND r.jail=c.jail AND r.source=c.source AND r.rule=c.rule AND r.generation=c.generation AND r.format=c.format));") != 0) return error.ConsumerManifestMismatch;
            try validateOwnerNamesTx(self, names);
            try self.commitTransaction();
        }

        pub fn validateRetry(self: *Store, jail: []const u8, generation: [32]u8, policy: retry.Policy) Error!void {
            try self.beginRead();
            errdefer self.rollback();
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 9 or schema > latest_schema) return error.RetryStorageRequired;
            const admission = (try self.readRetryPolicy(jail)) orelse return error.RetryAdmissionRequired;
            if (!std.mem.eql(u8, &admission.generation, &generation) or !try retryPoliciesEqual(admission.policy, policy)) return error.RetryGenerationMismatch;
            try self.commitTransaction();
        }

        pub fn decodeRetrySubject(self: *Store, row: *Stmt, family_col: c_int, subject_col: c_int) Error!detection.Subject {
            if (self.api.column_type(row.ptr, subject_col) != 4) return error.InvalidRetryState;
            const bytes = try row.boundedBytes(subject_col, 16);
            const family = try row.signed(family_col);
            var subject: detection.Subject = undefined;
            if (family == 4 and bytes.len == 4) {
                subject = .{ .v4 = undefined };
                @memcpy(&subject.v4, bytes);
            } else if (family == 6 and bytes.len == 16) {
                subject = .{ .v6 = undefined };
                @memcpy(&subject.v6, bytes);
            } else return error.InvalidRetryState;
            subject.validate() catch return error.InvalidRetryState;
            if (subject.unenforceable()) return error.InvalidRetryState;
            return subject;
        }

        pub fn evictionCount(self: *Store, jail: []const u8) u64 {
            return self.retry_evictions.count(jail);
        }
    };
}
