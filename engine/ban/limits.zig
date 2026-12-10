// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the ban limits: the active cap, the strike ladder, and the standing, list, retention and upgrade bounds.
// Holds: Each number is defined here once; every pool and bound that depends on the active cap is computed from active_cap.

const shared = @import("shared");

pub const active_cap = 16_384;
// Does:  The live-ban capacity of the one supported upgrade source; it bounds what a schema-29 state is read for and sizes no pool.
pub const upgrade_source_cap = 65_536;

pub const strike_terms_s = [_]u32{ 3_600, 86_400, 604_800 };
pub const strike_window_s = 2_592_000;
pub const max_active_term_s = shared.types.max_active_term_s;
pub const default_operator_term_s = 3_600;

pub const standing_ceiling_default = 1_048_576;
pub const standing_ceiling_max = 16_777_216;
pub const standing_batch_elements = 4_096;
// Does:  The most rows one page of a walk or a paged read takes from a key range, however few of them it keeps.
pub const examine_rows = 16_384;
pub const expiry_group = 64;

pub const list_limit = 64;
pub const list_name_bytes = shared.types.list_name_bytes;
pub const chunk_entries = 512;
pub const load_idle_s = 60;
pub const list_min_prefix_v4 = 12;
pub const list_min_prefix_v6 = 29;

pub const retention_min_s = 2_592_000;
pub const retention_max_s = 31_536_000;
pub const retention_default_s = 7_776_000;
pub const retention_pass_rows = 4_096;

pub const upgrade_page_rows = 256;
pub const lookup_placements = 64;
