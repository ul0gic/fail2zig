// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the typed key-value fields a structured log line carries.
// Holds: A field borrows its key and string value without copying, so it is valid only while the caller's storage is.

pub const Field = struct {
    key: []const u8,
    value: Value,

    pub const Value = union(enum) {
        string: []const u8,
        int: i64,
        uint: u64,
        boolean: bool,
        float: f64,
    };

    pub fn str(key: []const u8, value: []const u8) Field {
        return .{ .key = key, .value = .{ .string = value } };
    }
    pub fn int(key: []const u8, value: i64) Field {
        return .{ .key = key, .value = .{ .int = value } };
    }
    pub fn uint(key: []const u8, value: u64) Field {
        return .{ .key = key, .value = .{ .uint = value } };
    }
    pub fn boolean(key: []const u8, value: bool) Field {
        return .{ .key = key, .value = .{ .boolean = value } };
    }
};
