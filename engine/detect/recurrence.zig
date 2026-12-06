// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Turns confirmed native bans from other jails into candidate detections for a jail that counts repeat offenders.
// Holds: The consuming jail's own events are never counted, and an event's record and receipt are keyed by its event id.

const std = @import("std");
const config = @import("../config/config.zig");
const detection = @import("detection_record.zig");
const effects = @import("../effect/effect.zig");
const history = @import("../effect/effect_history.zig");
const retry = @import("retry.zig");
const native_time = @import("../time/time.zig");
const durable = @import("../store/store.zig");

pub const source_id = "confirmed-effects";
pub const pattern_id = "confirmed-native-ban";

pub const Binding = struct {
    jail: []const u8,
    generation: [32]u8,
    policy: retry.Policy,
    suppress_enforcement: bool = false,
    decay: retry.EscalationDecay = .{},
};

// Does:  The subject and key text of one counted event; its receipt identity and record borrow from it.
pub const Key = struct {
    subject: detection.Subject,
    occurrence: [64]u8,
    cursor_buffer: [20]u8 = undefined,
    cursor_len: u8 = 0,

    pub fn init(event: history.Event) !Key {
        if (event.scope.canonical.subject.kind != .host) return error.InvalidHistoryEvent;
        var key = Key{
            .subject = switch (event.scope.canonical.subject.family) {
                .v4 => .{ .v4 = event.scope.canonical.subject.address[0..4].* },
                .v6 => .{ .v6 = event.scope.canonical.subject.address },
            },
            .occurrence = std.fmt.bytesToHex(event.event_id, .lower),
        };
        key.subject.validate() catch return error.InvalidHistoryEvent;
        // Why: A u64 sequence prints in at most 20 decimal digits, the length of cursor_buffer.
        key.cursor_len = @intCast((std.fmt.bufPrint(&key.cursor_buffer, "{d}", .{event.sequence}) catch return error.InvalidHistoryEvent).len);
        return key;
    }
    pub fn cursor(self: *const Key) []const u8 {
        return self.cursor_buffer[0..self.cursor_len];
    }
};

// Does:  Says whether this jail counts the event: a native ban confirmed by another jail, not later than now.
pub fn counts(binding: Binding, event: history.Event, now: i64) !bool {
    try event.validate();
    if (event.confirmed_us > now) return error.InvalidHistoryEvent;
    return event.native_retry and !std.mem.eql(u8, event.jail.slice(), binding.jail);
}

pub fn identity(binding: Binding, event: history.Event, key: *const Key) durable.ReceiptIdentity {
    return .{
        .jail = binding.jail,
        .source = source_id,
        .occurrence = &key.occurrence,
        .cursor = key.cursor(),
        .raw_hash = event.event_id,
        .generation = binding.generation,
    };
}

// Does:  Builds the candidate record for one counted event from its reserved receipt time and the jail's checkpoint revision.
pub fn record(binding: Binding, event: history.Event, key: *const Key, receipt: native_time.Timestamp, revision: u64, clock: effects.Clock) !durable.Record {
    return .{
        .jail = binding.jail,
        .source = source_id,
        .occurrence = &key.occurrence,
        .cursor = key.cursor(),
        .raw_hash = event.event_id,
        .receipt = .{ .time = receipt, .generation = binding.generation },
        .native_time_outcome = .{ .eligible = .{ .timestamp = .{ .us = event.confirmed_us }, .receipt = receipt, .original = .{ .us = event.confirmed_us }, .origin = .event } },
        .native_detection = .{
            .kind = .candidate,
            .generation = binding.generation,
            .filter = detection.Name.init(config.internal_filter) catch return error.InvalidRecord,
            .pattern = detection.Name.init(pattern_id) catch return error.InvalidRecord,
            .pattern_index = 0,
            .subject = key.subject,
        },
        .native_retry = .{
            .generation = binding.generation,
            .policy = binding.policy,
            .processing_us = clock.prepared_us,
            .suppress_enforcement = binding.suppress_enforcement,
            .decay = binding.decay,
        },
        .effects_clock = if (binding.policy.enforce and !binding.suppress_enforcement) clock else null,
        .expected_revision = revision,
        .disposition = "time-eligible-event",
        .checkpoint = &key.occurrence,
    };
}
