// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Selects a firewall backend and determines standing support using the paths the backend runs.
// Holds: An explicit or recorded backend never falls back, and auto-detection stops at a netlink permission denial.

const std = @import("std");
const sys = @import("shared").sys;
const nftables = @import("nftables.zig");

pub const BackendTag = enum { nftables, ipset, iptables };
pub const Operation = enum { enforce, retire };

pub const tools = struct {
    pub const ipset = "/usr/sbin/ipset";
    pub const frontends = [_][]const u8{ "/usr/sbin/iptables", "/usr/sbin/ip6tables" };
    pub const restores = [_][]const u8{ frontends[0] ++ "-restore", frontends[1] ++ "-restore" };
    pub const legacy_saves = [_][]const u8{ frontends[0] ++ "-legacy-save", frontends[1] ++ "-legacy-save" };
};

const Selection = struct { backend: BackendTag, standing: bool };

const DetectError = error{
    KernelUnsupported,
    PermissionDenied,
    Transient,
    IpsetUnavailable,
    IptablesUnavailable,
    ToolPermissionDenied,
    ToolUnavailable,
};

pub fn causeName(cause: anyerror) []const u8 {
    return switch (cause) {
        error.KernelUnsupported => "nf_tables not in kernel (module not loaded or not compiled in)",
        error.PermissionDenied => "netlink denied — missing CAP_NET_ADMIN (run as root or setcap cap_net_admin+ep)",
        error.Transient => "netlink probe failed transiently (retry may succeed)",
        error.IpsetUnavailable => tools.ipset ++ " not found",
        error.IptablesUnavailable => "required iptables tool missing under /usr/sbin",
        error.PublishedPortsNeedNftables => "protect_published_ports needs the nftables backend",
        error.ToolPermissionDenied => "permission denied running a firewall tool under /usr/sbin",
        else => @errorName(cause),
    };
}

pub fn detect(requested: ?BackendTag, operation: Operation) DetectError!Selection {
    if (requested == null or requested == .nftables) {
        const cause: DetectError = switch (nftables.probeReason()) {
            .available => return .{ .backend = .nftables, .standing = true },
            .kernel_unsupported => error.KernelUnsupported,
            .transient => error.Transient,
            .permission_denied => return error.PermissionDenied,
        };
        if (requested != null) return cause;
        std.log.warn("firewall backend: nftables unavailable — {s}; trying ipset", .{causeName(cause)});
    }

    const standing = try iptablesStanding();
    const selected = requested orelse if (standing) BackendTag.ipset else BackendTag.iptables;
    if (selected == .ipset and !standing) return error.IpsetUnavailable;
    // Why: Only host admission writes through the restore helpers. Retirement removes rules with the frontends.
    if (selected == .iptables and operation == .enforce) try requireTools(&tools.restores);
    return .{ .backend = selected, .standing = standing };
}

// Holds: The offline check and daemon agree on the three executables for standing support on iptables.
pub fn iptablesStanding() DetectError!bool {
    try requireTools(&tools.frontends);
    return executable(tools.ipset);
}

fn requireTools(paths: []const []const u8) DetectError!void {
    for (paths) |path| {
        if (!try executable(path)) {
            std.log.warn("firewall: required tool missing: {s}", .{path});
            return error.IptablesUnavailable;
        }
    }
}

fn executable(path: []const u8) DetectError!bool {
    sys.access(path, std.posix.X_OK) catch |err| {
        if (err == error.FileNotFound) return false;
        std.log.warn("firewall: cannot execute {s} ({s})", .{ path, @errorName(err) });
        return if (err == error.PermissionDenied) error.ToolPermissionDenied else error.ToolUnavailable;
    };
    return true;
}
