// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Probes the configured firewall backend or selects the first available backend in automatic mode.
// Holds: A forced backend that fails its probe is refused with no fallback, and auto-detection stops at a netlink permission denial.

const std = @import("std");
const sys = @import("shared").sys;

const nftables = @import("nftables.zig");

pub const BackendTag = enum { nftables, ipset, iptables };

pub const DetectError = error{
    KernelUnsupported,
    PermissionDenied,
    Transient,
    IpsetUnavailable,
    IptablesUnavailable,
};

pub fn causeName(cause: DetectError) []const u8 {
    return switch (cause) {
        error.KernelUnsupported => "nf_tables not in kernel (module not loaded or not compiled in)",
        error.PermissionDenied => "netlink denied — missing CAP_NET_ADMIN (run as root or setcap cap_net_admin+ep)",
        error.Transient => "netlink probe failed transiently (retry may succeed)",
        error.IpsetUnavailable => "ipset not usable (ipset or iptables binary not found on PATH)",
        error.IptablesUnavailable => "iptables not usable (iptables binary not found on PATH)",
    };
}

pub fn detectExact(tag: BackendTag) DetectError!BackendTag {
    return switch (tag) {
        .nftables => switch (nftables.probeReason()) {
            .available => .nftables,
            .kernel_unsupported => error.KernelUnsupported,
            .transient => error.Transient,
            .permission_denied => error.PermissionDenied,
        },
        .ipset => if (ipsetAvailable())
            .ipset
        else
            error.IpsetUnavailable,
        .iptables => if (iptablesAvailable())
            .iptables
        else
            error.IptablesUnavailable,
    };
}

pub fn detect(forced: ?BackendTag) DetectError!BackendTag {
    if (forced) |tag| {
        const selected = detectExact(tag) catch |cause| {
            std.log.warn("firewall backend: {s} forced by config but not usable — {s}", .{ @tagName(tag), causeName(cause) });
            return cause;
        };
        std.log.info("firewall backend: {s} selected (forced by config)", .{@tagName(selected)});
        return selected;
    }
    const cause: DetectError = switch (nftables.probeReason()) {
        .available => {
            std.log.info("firewall backend: nftables selected", .{});
            return .nftables;
        },
        .kernel_unsupported => error.KernelUnsupported,
        .transient => error.Transient,
        .permission_denied => {
            std.log.warn("firewall backend: no backend available — {s}", .{causeName(error.PermissionDenied)});
            return error.PermissionDenied;
        },
    };
    std.log.warn("firewall backend: nftables unavailable — {s}; trying ipset", .{causeName(cause)});

    if (ipsetAvailable()) {
        std.log.info("firewall backend: ipset selected", .{});
        return .ipset;
    }
    std.log.debug("firewall backend: ipset unavailable, trying iptables", .{});

    if (iptablesAvailable()) {
        std.log.info("firewall backend: iptables selected", .{});
        return .iptables;
    }

    std.log.warn("firewall backend: no backend available — {s}", .{causeName(cause)});
    return cause;
}

// Does:  Tells whether the backend can hold standing sets: always on nftables and ipset, on iptables only when ipset is usable.
pub fn standingAvailable(tag: BackendTag) bool {
    return switch (tag) {
        .nftables, .ipset => true,
        .iptables => ipsetAvailable(),
    };
}

fn iptablesAvailable() bool {
    return binaryExistsOnPath("iptables") and binaryExistsOnPath("ip6tables");
}

fn ipsetAvailable() bool {
    return binaryExistsOnPath("ipset") and iptablesAvailable();
}

fn binaryExistsOnPath(name: []const u8) bool {
    const path_env = sys.getenv("PATH") orelse return false;
    var it = std.mem.splitScalar(u8, path_env, ':');
    while (it.next()) |dir| {
        if (dir.len == 0) continue;
        var stack_buf: [std.fs.max_path_bytes]u8 = undefined;
        const total_len = dir.len + 1 + name.len;
        if (total_len > stack_buf.len) continue;
        @memcpy(stack_buf[0..dir.len], dir);
        stack_buf[dir.len] = '/';
        @memcpy(stack_buf[dir.len + 1 .. total_len], name);
        const full = stack_buf[0..total_len];
        sys.access(full, std.posix.X_OK) catch continue;
        return true;
    }
    return false;
}
