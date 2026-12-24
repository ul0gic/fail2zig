// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Stores the firewall installation and the effect clock, and decodes the fixed-length blob columns other stores share.
// Holds: The installation row is written once and every later admission must equal it, or the admission is refused.

const std = @import("std");
const effects = @import("../effect/effect.zig");
const store = @import("store.zig");
const Error = store.Error;
const Stmt = store.Stmt;
const latest_schema = store.latest_schema;

pub fn Methods(comptime Store: type) type {
    return struct {
        pub fn effectSchema(self: *Store) Error!void {
            const schema = try self.integer("PRAGMA user_version;");
            if (schema < 11) return error.EffectStorageRequired;
            if (schema > latest_schema) return error.UnsupportedSchema;
            self.schema_version = schema;
        }
        pub fn effectBlob(row: *Stmt, column: c_int, comptime length: usize) Error![length]u8 {
            if (row.store.api.column_type(row.ptr, column) != 4) return error.InvalidEffect;
            const bytes = try row.boundedBytes(column, length);
            if (bytes.len != length) return error.InvalidEffect;
            return bytes[0..length].*;
        }
        pub fn readInstallation(self: *Store) Error!?effects.Installation {
            try self.effectSchema();
            var row = try self.statement("SELECT singleton,identity,backend,selector FROM effect_installation ORDER BY singleton;");
            defer row.deinit();
            if (!try row.row()) return null;
            if (try row.signed(0) != 1 or self.api.column_type(row.ptr, 3) != 3) return error.InvalidEffect;
            const backend = std.enums.fromInt(effects.Backend, try row.signed(2)) orelse return error.InvalidEffect;
            const result = try effects.Installation.init(try effectBlob(&row, 1, 16), backend, try row.boundedBytes(3, 256));
            if (try row.row()) return error.InvalidEffect;
            return result;
        }
        pub fn admitInstallation(self: *Store, installation: effects.Installation, admission: effects.NamespaceAdmission) Error!void {
            try installation.validate();
            if (!std.mem.eql(u8, installation.selector(), admission.selector)) return error.NamespaceAdmissionRequired;
            try self.beginWrite();
            errdefer self.rollback();
            if (try self.readInstallation()) |saved| {
                if (!std.meta.eql(saved, installation)) return error.InstallationMismatch;
            } else {
                if (admission.disposition != .verified_absent) return error.NamespaceAdmissionRequired;
                var row = try self.statement("INSERT INTO effect_installation VALUES(1,?1,?2,?3);");
                defer row.deinit();
                try row.blob(1, &installation.id);
                try row.int(2, @backingInt(installation.backend));
                try row.text(3, installation.selector());
                try row.done();
            }
            try self.commitTransaction();
        }
        pub fn effectClock(self: *Store, clock: effects.Clock) Error!i64 {
            const floor = try self.readAdmissionClock(self.schema_version);
            return clock.checked(if (floor) |value| value.us else null);
        }
        pub fn commitEffectClock(self: *Store, clock: effects.Clock) Error!i64 {
            const now = try self.effectClock(clock);
            try self.writeEffectClock(now);
            return now;
        }
        pub fn writeEffectClock(self: *Store, now: i64) Error!void {
            var row = try self.statement("UPDATE effect_clock SET floor_us=?1 WHERE singleton=1;");
            defer row.deinit();
            try row.int(1, now);
            try row.done();
            if (self.api.changes(self.db) != 1) return error.InvalidEffect;
        }
    };
}
