// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Exposes source and store modules to the manual probes and state fixture generator.
// Holds: Nothing reachable from here imports main.zig, daemon/daemon.zig or the cli module, so builds on it link no daemon or client.

pub const core = struct {
    pub const ban_limits = @import("ban/limits.zig");
    pub const durable_file_source = @import("source/durable_file_source.zig");
    pub const effect = @import("effect/effect.zig");
    pub const effect_runtime = @import("runtime/effect_runtime.zig");
    pub const firewall = @import("firewall/inspection.zig");
    pub const list_load = @import("store/list_load.zig");
    pub const journal_policy = @import("source/journal_policy.zig");
    pub const record_pipeline = @import("source/record_pipeline.zig");
    pub const record_store = @import("store/store.zig");
    pub const store_budget = @import("store/budget.zig");
    pub const source_record = @import("source/source_record.zig");
};
