// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Probes nf_tables availability and decodes kernel change events for the inspector.
// Holds: A netlink permission denial remains distinct from an unsupported kernel and a transient probe failure.

const std = @import("std");
const linux = std.os.linux;
const mem = std.mem;

const netlink = @import("netlink.zig");
const nft_message = @import("nftables_message.zig");

pub const NFT_MSG = nft_message.NFT_MSG;
pub const NFT_SET_TIMEOUT = nft_message.NFT_SET_TIMEOUT;
pub const NFT_SET_INTERVAL = nft_message.NFT_SET_INTERVAL;
pub const NFT_TYPE = nft_message.NFT_TYPE;
pub const NF_VERDICT = nft_message.NF_VERDICT;
pub const IPV4_SADDR_OFFSET = nft_message.IPV4_SADDR_OFFSET;
pub const IPV4_SADDR_LEN = nft_message.IPV4_SADDR_LEN;
pub const IPV6_SADDR_OFFSET = nft_message.IPV6_SADDR_OFFSET;
pub const IPV6_SADDR_LEN = nft_message.IPV6_SADDR_LEN;
pub const max_effect_rules = nft_message.max_effect_rules;
pub const buildTablePayload = nft_message.buildTablePayload;
pub const buildSetQueryPayload = nft_message.buildSetQueryPayload;
pub const buildOwnedTablePayload = nft_message.buildOwnedTablePayload;
pub const buildSetPayload = nft_message.buildSetPayload;
pub const buildSetElemAddPayload = nft_message.buildSetElemAddPayload;
pub const buildSetElemDelPayload = nft_message.buildSetElemDelPayload;
pub const buildChainPayload = nft_message.buildChainPayload;
pub const buildDropRulePayload = nft_message.buildDropRulePayload;
pub const buildScopedDropRulePayload = nft_message.buildScopedDropRulePayload;
pub const buildRuleDeletePayload = nft_message.buildRuleDeletePayload;
pub const buildLookupRulePayload = nft_message.buildLookupRulePayload;
pub const buildJumpRulePayload = nft_message.buildJumpRulePayload;
pub const buildRedirectedJumpRulePayload = nft_message.buildRedirectedJumpRulePayload;
pub const buildChainFlushPayload = nft_message.buildChainFlushPayload;
pub const buildRegularChainPayload = nft_message.buildRegularChainPayload;
pub const buildStandingSetPayload = nft_message.buildStandingSetPayload;
pub const buildStandingElemsPayload = nft_message.buildStandingElemsPayload;
pub const max_element_list_bytes = nft_message.max_element_list_bytes;
const NFTA_SET_ELEM_LIST = nft_message.NFTA_SET_ELEM_LIST;
const NFTA_GEN = nft_message.NFTA_GEN;
pub const ProbeResult = enum {
    available,
    kernel_unsupported,
    permission_denied,
    transient,
};

const PROBE_RECV_TIMEOUT_MS: u64 = 2000;

pub const ElementEvent = struct {
    removed: bool,
    family: u8,
    table: []const u8,
    set: []const u8,
    elements: []const u8,
    pid: u32,
    generation: u16,
};
pub const GenerationEvent = struct { id: u32, pid: u32 };
// Does:  A change to a table, chain, rule, set, object or flowtable, named by the family and table it belongs to.
pub const StructureEvent = struct { family: u8, table: []const u8, pid: u32 };
pub const Event = union(enum) { elements: ElementEvent, generation: GenerationEvent, structure: StructureEvent, other: u16 };

pub fn decodeEvent(item: netlink.MessageIterator.View) netlink.Error!Event {
    const kind = @backingInt(item.hdr.type);
    if (kind >> 8 != netlink.NFNL.SUBSYS_NFTABLES) return .{ .other = kind };
    if (item.payload.len < @sizeOf(netlink.nfgenmsg)) return error.TruncatedMessage;
    const message: u16 = kind & 0xff;
    switch (message) {
        NFT_MSG.NEWSETELEM, NFT_MSG.DELSETELEM, NFT_MSG.DESTROYSETELEM => {
            var table: ?[]const u8 = null;
            var set: ?[]const u8 = null;
            var elements: []const u8 = &.{};
            var attrs = netlink.Attributes{ .bytes = item.payload[@sizeOf(netlink.nfgenmsg)..] };
            while (try attrs.next()) |attr| switch (attr.kind) {
                NFTA_SET_ELEM_LIST.TABLE => table = attributeText(attr.value),
                NFTA_SET_ELEM_LIST.SET => set = attributeText(attr.value),
                NFTA_SET_ELEM_LIST.ELEMENTS => elements = attr.value,
                else => {},
            };
            return .{ .elements = .{
                .removed = message != NFT_MSG.NEWSETELEM,
                .family = item.payload[0],
                .table = table orelse return error.TruncatedMessage,
                .set = set orelse return error.TruncatedMessage,
                .elements = elements,
                .pid = item.hdr.pid,
                .generation = mem.readInt(u16, item.payload[2..4], .big),
            } };
        },
        NFT_MSG.NEWGEN => return .{ .generation = .{ .id = try generationId(item.payload), .pid = item.hdr.pid } },
        else => {
            var attrs = netlink.Attributes{ .bytes = item.payload[@sizeOf(netlink.nfgenmsg)..] };
            // Why: Every nf_tables object enum numbers its table name 1, as NFTA_RULE_TABLE (include/uapi/linux/netfilter/nf_tables.h).
            while (try attrs.next()) |attr| if (attr.kind == 1) return .{ .structure = .{
                .family = item.payload[0],
                .table = attributeText(attr.value),
                .pid = item.hdr.pid,
            } };
            return error.TruncatedMessage;
        },
    }
}

fn attributeText(value: []const u8) []const u8 {
    return if (value.len > 0 and value[value.len - 1] == 0) value[0 .. value.len - 1] else value;
}

fn generationId(payload: []const u8) netlink.Error!u32 {
    if (payload.len < @sizeOf(netlink.nfgenmsg)) return error.TruncatedMessage;
    var attrs = netlink.Attributes{ .bytes = payload[@sizeOf(netlink.nfgenmsg)..] };
    while (try attrs.next()) |attr| if (attr.kind == NFTA_GEN.ID) {
        if (attr.value.len != 4) return error.TruncatedMessage;
        return mem.readInt(u32, attr.value[0..4], .big);
    };
    return error.NetlinkError;
}

pub fn probeReason() ProbeResult {
    var sock = netlink.NetlinkSocket.init(linux.NETLINK.NETFILTER) catch |err| {
        return probeReasonFromInitError(err);
    };
    defer sock.close();
    sock.setRecvTimeout(PROBE_RECV_TIMEOUT_MS) catch return .transient;

    var msg_buf: [64]u8 = undefined;
    var builder = netlink.MessageBuilder.init(&msg_buf);
    const seq = sock.nextSeq();
    const ng: netlink.nfgenmsg = .{ .nfgen_family = netlink.NFPROTO.UNSPEC };
    builder.append(
        netlink.nfnlMsgType(netlink.NFNL.SUBSYS_NFTABLES, NFT_MSG.GETGEN),
        linux.NLM_F_REQUEST | linux.NLM_F_ACK,
        seq,
        sock.port_id,
        std.mem.asBytes(&ng),
    ) catch return .transient;
    sock.send(builder.bytes()) catch return .transient;

    var ack_buf: [1024]u8 = undefined;
    sock.drainAck(&[_]u32{seq}, &ack_buf) catch |err| return probeReasonFromAckError(err);
    return .available;
}

pub fn probeReasonFromInitError(err: netlink.Error) ProbeResult {
    return switch (err) {
        error.ProtocolUnsupported => .kernel_unsupported,
        error.PermissionDenied => .permission_denied,
        else => .transient,
    };
}

pub fn probeReasonFromAckError(err: netlink.Error) ProbeResult {
    return switch (err) {
        error.PermissionDenied => .permission_denied,
        error.InvalidArgument => .kernel_unsupported,
        else => .transient,
    };
}
