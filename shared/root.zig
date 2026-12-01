// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Re-exports the shared types, wire protocol, exit classes, duration parser and self-address reader as one module.
// Holds: Every name here is an alias of a declaration in its own file; nothing is defined or copied here.

pub const types = @import("types.zig");
pub const protocol = @import("protocol.zig");
pub const exit = @import("exit.zig");
pub const duration = @import("duration.zig");
pub const self_addresses = @import("self_addresses.zig");
pub const sys = @import("sys.zig");
pub const clock = @import("clock.zig");
pub const runtime = @import("runtime.zig");
pub const ExitClass = exit.ExitClass;

pub const IpAddress = types.IpAddress;
pub const JailId = types.JailId;
pub const BanState = types.BanState;
pub const Timestamp = types.Timestamp;
pub const Duration = types.Duration;

pub const Command = protocol.Command;
pub const Response = protocol.Response;
pub const serializeCommand = protocol.serializeCommand;
pub const deserializeCommand = protocol.deserializeCommand;
pub const serializeResponse = protocol.serializeResponse;
pub const deserializeResponse = protocol.deserializeResponse;
