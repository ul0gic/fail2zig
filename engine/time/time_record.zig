// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Converts a source time outcome to its stored record and rebuilds the outcome from a stored record.
// Holds: A record becomes an outcome only when every field agrees with its kind; fromOutcome runs that same check before returning.

const time = @import("time.zig");
const policy = @import("../source/source_time_policy.zig");
const std = @import("std");
pub const Provenance = struct {
    zone_digest: [32]u8,
    offset_seconds: i32,
    ambiguity: @import("timezone.zig").Ambiguity,
    fold_selected: bool,

    pub fn validate(self: Provenance) error{InvalidNativeTime}!void {
        if (std.mem.allEqual(u8, &self.zone_digest, 0) or self.offset_seconds == std.math.minInt(i32) or
            (self.fold_selected and self.ambiguity == .reject))
            return error.InvalidNativeTime;
    }
};
pub const Kind = enum(u8) { eligible_event = 1, eligible_receipt, eligible_adjusted, obsolete_event, obsolete_receipt, obsolete_adjusted, missing, malformed, range, precision, future };
pub const Stored = struct {
    kind: Kind,
    original_us: ?i64 = null,
    effective_us: ?i64 = null,
    inferred_year: ?u16 = null,
    zone: ?Provenance = null,

    pub fn fromOutcome(result: policy.Result, receipt: time.Timestamp) !Stored {
        const stored: Stored = switch (result) {
            .eligible, .obsolete => |e| blk: {
                if (e.receipt.us != receipt.us) return error.InvalidNativeTime;
                const kind: Kind = if (result == .eligible) switch (e.origin) {
                    .event => .eligible_event,
                    .receipt => .eligible_receipt,
                    .clock_adjusted => .eligible_adjusted,
                } else switch (e.origin) {
                    .event => .obsolete_event,
                    .receipt => .obsolete_receipt,
                    .clock_adjusted => .obsolete_adjusted,
                };
                break :blk .{ .kind = kind, .original_us = if (e.original) |original| original.us else null, .effective_us = e.timestamp.us, .inferred_year = e.inferred_year };
            },
            .rejected => |r| blk: {
                if (r.receipt) |observed| if (observed.us != receipt.us) return error.InvalidNativeTime;
                break :blk .{
                    .kind = switch (r.reason) {
                        .missing => .missing,
                        // Why: An oversized record has no parsed timestamp; its record disposition carries the framing reason.
                        .malformed, .oversized => .malformed,
                        .out_of_range => .range,
                        .unsupported_precision => .precision,
                        .future => .future,
                    },
                    .original_us = if (r.original) |original| original.us else null,
                    .inferred_year = r.inferred_year,
                };
            },
        };
        _ = try stored.outcome(receipt);
        return stored;
    }

    pub fn outcome(self: Stored, receipt: time.Timestamp) !policy.Result {
        if (self.zone) |zone| {
            try zone.validate();
            if (self.original_us == null) return error.InvalidNativeTime;
        }
        if (self.inferred_year) |year| {
            if (year == 0 or year > 9999 or self.original_us == null) return error.InvalidNativeTime;
        }
        switch (self.kind) {
            .eligible_event, .eligible_receipt, .eligible_adjusted, .obsolete_event, .obsolete_receipt, .obsolete_adjusted => {
                const effective = self.effective_us orelse return error.InvalidNativeTime;
                const origin: policy.Origin = switch (self.kind) {
                    .eligible_event, .obsolete_event => .event,
                    .eligible_receipt, .obsolete_receipt => .receipt,
                    else => .clock_adjusted,
                };
                switch (origin) {
                    .event => if (self.original_us == null or self.original_us.? != effective or effective > receipt.us) return error.InvalidNativeTime,
                    .receipt => if (self.original_us != null or effective != receipt.us) return error.InvalidNativeTime,
                    .clock_adjusted => {
                        const original = self.original_us orelse return error.InvalidNativeTime;
                        const ahead = @as(i128, original) - receipt.us;
                        if (effective != receipt.us or ahead <= 0 or ahead > policy.future_tolerance_us) return error.InvalidNativeTime;
                    },
                }
                const evidence = policy.Evidence{
                    .timestamp = .{ .us = effective },
                    .origin = origin,
                    .original = if (self.original_us) |v| .{ .us = v } else null,
                    .receipt = receipt,
                    .inferred_year = self.inferred_year,
                };
                return if (@backingInt(self.kind) <= @backingInt(Kind.eligible_adjusted)) .{ .eligible = evidence } else .{ .obsolete = evidence };
            },
            else => {
                if (self.effective_us != null) return error.InvalidNativeTime;
                if (self.kind == .future) {
                    const original = self.original_us orelse return error.InvalidNativeTime;
                    if (@as(i128, original) - receipt.us <= policy.future_tolerance_us) return error.InvalidNativeTime;
                } else if (self.original_us != null) return error.InvalidNativeTime;
                return .{ .rejected = .{ .reason = switch (self.kind) {
                    .missing => .missing,
                    .malformed => .malformed,
                    .range => .out_of_range,
                    .precision => .unsupported_precision,
                    .future => .future,
                    else => unreachable,
                }, .original = if (self.original_us) |v| .{ .us = v } else null, .receipt = receipt, .inferred_year = self.inferred_year } };
            },
        }
    }
};
