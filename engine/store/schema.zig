// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Creates an empty state file at the current schema or admits one already at it, then reads its ban counts.
// Holds: A state at an earlier schema is refused before any write; a new one gets tables, seeds and version in one transaction.

const std = @import("std");
const shared = @import("shared");
const store = @import("store.zig");
const Error = store.Error;
const Limits = store.Limits;
const ReceiptIdentity = store.ReceiptIdentity;
const latest_schema = store.latest_schema;
const current_schema = @import("current_schema.zig");
const ban_scope = @import("../ban/scope.zig");
const ban_placement = @import("../ban/placement.zig");
const marker = @import("../ban/marker.zig");

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn prepareCurrentSchema(self: *Store, options: store.SchemaReadyOptions) Error!void {
            if (options.maximum_pending == 0 or options.maximum_pending > Limits.pending_receipts) return error.ReceiptLimit;
            if (options.migration.state_path.len == 0 or options.migration.history_max_matches > 1024) return error.InvalidRecord;
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 0 or schema > latest_schema) return error.UnsupportedSchema;
            if (schema == 0) try createCurrentSchema(self, options.migration.history_max_matches);
            // Why: This build has no upgrade from an earlier schema, so an earlier state is refused before any write.
            if (schema != 0 and schema != latest_schema) {
                std.log.err("native storage: refusing a schema {d} state: this development build cannot upgrade it", .{schema});
                return error.UnsupportedSchema;
            }
            try self.requireCurrentSchemaReady();
            if (try self.integer("SELECT count(*) FROM pending_receipts;") > options.maximum_pending) return error.ReceiptLimit;
            _ = try self.readReceiptClock();
            self.schema_version = latest_schema;
            self.receipt_limit = options.maximum_pending;
            try self.readBanCounts();
        }

        pub fn requireCurrentSchemaReady(self: *Store) Error!void {
            if (try self.integer("PRAGMA user_version;") != latest_schema) return error.UnsupportedSchema;
            const rows = try self.integer("SELECT count(*) FROM load_repair_migration;");
            if (rows == 0) return;
            if (rows != 1) return error.LoadRepairInvalidState;
            if ((try self.loadRepairProgress()).phase != .complete) return error.LoadRepairMigrationIncomplete;
        }

        fn createCurrentSchema(self: *Store, history_max_matches: u16) Error!void {
            try self.beginWrite();
            errdefer self.rollback();
            if (try self.integer("PRAGMA user_version;") != 0 or try self.integer("PRAGMA application_id;") != 0 or
                try self.integer("SELECT count(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%';") != 0) return error.ForeignDatabase;
            try self.exec(current_schema.ddl);
            try self.exec(current_schema.seeds);
            {
                var seed = try self.statement(current_schema.retention_seed);
                defer seed.deinit();
                try seed.int(1, history_max_matches);
                try seed.done();
            }
            try seedStandingEvidence(self);
            // Why: 1177705009 is 0x46325A31, the application_id openImpl requires of every existing state file.
            try self.exec(std.fmt.comptimePrint("PRAGMA application_id=1177705009; PRAGMA user_version={d};", .{latest_schema}));
            try self.fault(.before_migration_schema_commit);
            try self.commitTransaction();
            self.schema_version = latest_schema;
        }

        // Does:  Writes the seven standing_evidence rows, the marker row holding a fresh token: a non-zero random epoch at generation 0.
        fn seedStandingEvidence(self: *Store) Error!void {
            var token: marker.Token = @splat(0);
            while (std.mem.allEqual(u8, token[0..8], 0)) shared.runtime.io().random(token[0..8]);
            var encoded: [18]u8 = undefined;
            const probe = (ban_scope.Scope{ .set = .ipv6_host, .addr = token, .prefix = 128 }).encode(&encoded);
            var seed = try self.statement(current_schema.standing_seed);
            defer seed.deinit();
            for (std.enums.values(ban_placement.StandingSet)) |set| {
                try seed.int(1, @backingInt(set));
                if (set == .marker) try seed.blob(2, probe);
                try seed.done();
                try seed.reset();
            }
        }

        pub fn validateReceiptIdentity(identity: ReceiptIdentity) Error!void {
            if (identity.jail.len == 0 or identity.jail.len > 4096 or identity.source.len == 0 or identity.source.len > Limits.source_bytes or
                identity.occurrence.len == 0 or identity.occurrence.len > 16384 or identity.cursor.len == 0 or identity.cursor.len > Limits.cursor_bytes)
                return error.InvalidRecord;
        }
    };
}
