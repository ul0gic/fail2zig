// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Re-exports the formatter functions and types that main.zig and args.zig reach as format.<name> from the files under format/.
// Holds: Each name here is an alias of one declaration under client/format/; this file declares no code of its own.

pub const OutputFormat = @import("format/shared.zig").OutputFormat;
pub const Color = @import("format/shared.zig").Color;
pub const shouldColor = @import("format/shared.zig").shouldColor;
pub const diagnostic_max_bytes = @import("format/shared.zig").diagnostic_max_bytes;
pub const escapeArgument = @import("format/shared.zig").escapeArgument;
pub const writeEscaped = @import("format/shared.zig").writeEscaped;
pub const plainValue = @import("format/shared.zig").plainValue;
pub const formatGrouped = @import("format/shared.zig").formatGrouped;
pub const renderDiagnostic = @import("format/shared.zig").renderDiagnostic;
pub const plainObject = @import("format/shared.zig").plainObject;
pub const formatUtc = @import("format/shared.zig").formatUtc;
pub const formatUtcZone = @import("format/shared.zig").formatUtcZone;
pub const Record = @import("format/record.zig").Record;
pub const writeStillBlocked = @import("format/record.zig").writeStillBlocked;
pub const StandingKind = @import("format/standing_outcome.zig").Kind;
pub const writeStandingOutcome = @import("format/standing_outcome.zig").writeStandingOutcome;
pub const formatLookup = @import("format/lookup.zig").formatLookup;
pub const formatStanding = @import("format/standing.zig").formatStanding;
pub const formatBlocklists = @import("format/blocklist.zig").formatBlocklists;
pub const activity_section_rows = @import("format/activity.zig").activity_section_rows;
pub const formatActivity = @import("format/activity.zig").formatActivity;
pub const formatActivityWindows = @import("format/activity.zig").formatActivityWindows;
pub const formatActivityOffenders = @import("format/activity.zig").formatActivityOffenders;
pub const formatActivityCandidates = @import("format/activity.zig").formatActivityCandidates;
pub const LossEvent = @import("format/status_sources.zig").LossEvent;
pub const LossReport = @import("format/status_sources.zig").LossReport;
pub const formatStatus = @import("format/status.zig").formatStatus;
pub const formatStatusWithLoss = @import("format/status.zig").formatStatusWithLoss;
pub const formatStats = @import("format/stats.zig").formatStats;
pub const formatStatsDetailed = @import("format/stats.zig").formatStatsDetailed;
pub const formatVersion = @import("format/version.zig").formatVersion;
pub const formatList = @import("format/list.zig").formatList;
pub const formatListDetailed = @import("format/list.zig").formatListDetailed;
pub const formatJails = @import("format/jails.zig").formatJails;
pub const formatJailsDetailed = @import("format/jails.zig").formatJailsDetailed;
pub const formatIgnoreOutcome = @import("format/ignore.zig").formatIgnoreOutcome;
pub const formatIgnoreList = @import("format/ignore.zig").formatIgnoreList;
pub const formatConfig = @import("format/config.zig").formatConfig;
pub const formatHistory = @import("format/history.zig").formatHistory;
pub const formatHistoryDetailed = @import("format/history.zig").formatHistoryDetailed;
pub const formatFirewall = @import("format/firewall.zig").formatFirewall;
pub const formatFirewallDetailed = @import("format/firewall.zig").formatFirewallDetailed;
pub const formatError = @import("format/errors.zig").formatError;
pub const formatUnknownJail = @import("format/errors.zig").formatUnknownJail;
