// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Defines the nf_tables netlink numbers and encodes the table, set, chain, rule and set-element message payloads.
// Holds: Every attribute and payload writer checks the remaining buffer first and returns BufferTooSmall instead of writing past it.

const std = @import("std");
const native_endian = @import("builtin").cpu.arch.endian();
const mem = std.mem;

const netlink = @import("netlink.zig");
const ban_scope = @import("../ban/scope.zig");

// Why: Unless marked otherwise, the numbers below are from include/uapi/linux/netfilter/nf_tables.h.
pub const NFT_MSG = struct {
    pub const NEWTABLE: u16 = 0;
    pub const GETTABLE: u16 = 1;
    pub const NEWCHAIN: u16 = 3;
    pub const GETCHAIN: u16 = 4;
    pub const DELCHAIN: u16 = 5;
    pub const NEWRULE: u16 = 6;
    pub const GETRULE: u16 = 7;
    pub const DELRULE: u16 = 8;
    pub const NEWSET: u16 = 9;
    pub const GETSET: u16 = 10;
    pub const NEWSETELEM: u16 = 12;
    pub const GETSETELEM: u16 = 13;
    pub const DELSETELEM: u16 = 14;
    pub const NEWGEN: u16 = 15;
    pub const GETGEN: u16 = 16;
    pub const DESTROYSETELEM: u16 = 30;
};

pub const NFTA_TABLE = struct {
    pub const NAME: u16 = 1;
};

pub const NFTA_CHAIN = struct {
    pub const TABLE: u16 = 1;
    pub const NAME: u16 = 3;
    pub const HOOK: u16 = 4;
    pub const POLICY: u16 = 5;
    pub const TYPE: u16 = 7;
};

pub const NFTA_HOOK = struct {
    pub const HOOKNUM: u16 = 1;
    pub const PRIORITY: u16 = 2;
};

pub const NFTA_SET = struct {
    pub const TABLE: u16 = 1;
    pub const NAME: u16 = 2;
    pub const FLAGS: u16 = 3;
    pub const KEY_TYPE: u16 = 4;
    pub const KEY_LEN: u16 = 5;
    pub const ID: u16 = 10;
    pub const TIMEOUT: u16 = 11;
};

pub const NFTA_SET_ELEM_LIST = struct {
    pub const TABLE: u16 = 1;
    pub const SET: u16 = 2;
    pub const ELEMENTS: u16 = 3;
};

pub const NFTA_LIST_ELEM: u16 = 1;

pub const NFTA_SET_ELEM = struct {
    pub const KEY: u16 = 1;
    pub const FLAGS: u16 = 3;
    pub const TIMEOUT: u16 = 4;
};

pub const NFTA_GEN = struct {
    pub const ID: u16 = 1;
};

pub const NFTA_DATA_VALUE: u16 = 1;

pub const NLA_F_NESTED: u16 = 1 << 15;

pub const NFT_SET_TIMEOUT: u32 = 16;
pub const NFT_SET_INTERVAL: u32 = 4;
pub const NFT_SET_ELEM_INTERVAL_END: u32 = 1;

// Why: Key types are nft userspace datatype ids (TYPE_IPADDR, TYPE_IP6ADDR in nftables' include/datatype.h), not kernel values.
pub const NFT_TYPE = struct {
    pub const IPV4_ADDR: u32 = 7;
    pub const IPV6_ADDR: u32 = 8;
};

pub const NFTA_RULE = struct {
    pub const TABLE: u16 = 1;
    pub const CHAIN: u16 = 2;
    pub const HANDLE: u16 = 3;
    pub const EXPRESSIONS: u16 = 4;
    pub const USERDATA: u16 = 7;
};

pub const NFTA_EXPR = struct {
    pub const NAME: u16 = 1;
    pub const DATA: u16 = 2;
};

pub const NFTA_PAYLOAD = struct {
    pub const DREG: u16 = 1;
    pub const BASE: u16 = 2;
    pub const OFFSET: u16 = 3;
    pub const LEN: u16 = 4;
};

pub const NFTA_LOOKUP = struct {
    pub const SET: u16 = 1;
    pub const SREG: u16 = 2;
};

pub const NFTA_IMMEDIATE = struct {
    pub const DREG: u16 = 1;
    pub const DATA: u16 = 2;
};

pub const NFTA_DATA = struct {
    pub const VALUE: u16 = 1;
    pub const VERDICT: u16 = 2;
};

pub const NFTA_VERDICT = struct {
    pub const CODE: u16 = 1;
    pub const CHAIN: u16 = 2;
};

pub const NFTA_META = struct {
    pub const DREG: u16 = 1;
    pub const KEY: u16 = 2;
};

pub const NFT_META = struct {
    pub const NFPROTO: u32 = 15;
};

pub const NFTA_CMP = struct {
    pub const SREG: u16 = 1;
    pub const OP: u16 = 2;
    pub const DATA: u16 = 3;
};

pub const NFT_CMP = struct {
    pub const EQ: u32 = 0;
    pub const NEQ: u32 = 1;
};

pub const NFTA_CT = struct {
    pub const DREG: u16 = 1;
    pub const KEY: u16 = 2;
};

pub const NFT_CT = struct {
    pub const DIRECTION: u32 = 1;
    pub const STATUS: u32 = 2;
};

// Why: IPS_DST_NAT is from nf_conntrack_common.h and IP_CT_DIR_ORIGINAL from nf_conntrack_tuple_common.h.
const IPS_DST_NAT: u32 = 1 << 5;
const IP_CT_DIR_ORIGINAL: u8 = 0;

pub const NFTA_BITWISE = struct {
    pub const SREG: u16 = 1;
    pub const DREG: u16 = 2;
    pub const LEN: u16 = 3;
    pub const MASK: u16 = 4;
    pub const XOR: u16 = 5;
};

pub const NFT_PAYLOAD = struct {
    pub const NETWORK_HEADER: u32 = 1;
};

pub const NFT_REG = struct {
    pub const VERDICT: u32 = 0;
    pub const REG_1: u32 = 1;
};

// Why: NF_DROP from include/uapi/linux/netfilter.h; NFT_JUMP and NFT_RETURN from enum nft_verdicts in nf_tables.h.
pub const NF_VERDICT = struct {
    pub const DROP: u32 = 0;
    pub const JUMP: u32 = @bitCast(@as(i32, -3));
    pub const RETURN: u32 = @bitCast(@as(i32, -5));
};

// Why: Source address offsets in the IPv4 header (RFC 791 section 3.1) and the IPv6 header (RFC 8200 section 3).
pub const IPV4_SADDR_OFFSET: u32 = 12;
pub const IPV4_SADDR_LEN: u32 = 4;
pub const IPV6_SADDR_OFFSET: u32 = 8;
pub const IPV6_SADDR_LEN: u32 = 16;

// Why: Attribute alignment and header length from include/uapi/linux/netlink.h.
const NLA_ALIGNTO: usize = 4;
const NLA_HDRLEN: usize = 4;

pub fn nlaAlign(len: usize) usize {
    return (len + NLA_ALIGNTO - 1) & ~@as(usize, NLA_ALIGNTO - 1);
}

pub fn appendAttr(
    buf: []u8,
    offset: usize,
    attr_type: u16,
    value: []const u8,
) netlink.Error!usize {
    const total = NLA_HDRLEN + value.len;
    const aligned = nlaAlign(total);
    if (offset + aligned > buf.len) return error.BufferTooSmall;
    mem.writeInt(u16, buf[offset..][0..2], @intCast(total), native_endian);
    mem.writeInt(u16, buf[offset + 2 ..][0..2], attr_type, native_endian);
    if (value.len > 0) {
        @memcpy(buf[offset + NLA_HDRLEN .. offset + total], value);
    }
    if (aligned > total) {
        @memset(buf[offset + total .. offset + aligned], 0);
    }
    return offset + aligned;
}

pub fn appendU32BE(
    buf: []u8,
    offset: usize,
    attr_type: u16,
    value: u32,
) netlink.Error!usize {
    var bytes: [4]u8 = undefined;
    mem.writeInt(u32, &bytes, value, .big);
    return appendAttr(buf, offset, attr_type, &bytes);
}

fn appendU64BE(
    buf: []u8,
    offset: usize,
    attr_type: u16,
    value: u64,
) netlink.Error!usize {
    var bytes: [8]u8 = undefined;
    mem.writeInt(u64, &bytes, value, .big);
    return appendAttr(buf, offset, attr_type, &bytes);
}

pub fn appendStringNul(
    buf: []u8,
    offset: usize,
    attr_type: u16,
    str: []const u8,
) netlink.Error!usize {
    const total = NLA_HDRLEN + str.len + 1;
    const aligned = nlaAlign(total);
    if (offset + aligned > buf.len) return error.BufferTooSmall;
    mem.writeInt(u16, buf[offset..][0..2], @intCast(total), native_endian);
    mem.writeInt(u16, buf[offset + 2 ..][0..2], attr_type, native_endian);
    @memcpy(buf[offset + NLA_HDRLEN .. offset + NLA_HDRLEN + str.len], str);
    buf[offset + NLA_HDRLEN + str.len] = 0;
    if (aligned > total) {
        @memset(buf[offset + total .. offset + aligned], 0);
    }
    return offset + aligned;
}

fn beginNested(
    buf: []u8,
    offset: usize,
    attr_type: u16,
) netlink.Error!usize {
    if (offset + NLA_HDRLEN > buf.len) return error.BufferTooSmall;
    mem.writeInt(u16, buf[offset..][0..2], 0, native_endian);
    mem.writeInt(u16, buf[offset + 2 ..][0..2], attr_type | NLA_F_NESTED, native_endian);
    return offset + NLA_HDRLEN;
}

fn endNested(buf: []u8, header_offset: usize, cur_offset: usize) netlink.Error!usize {
    const inner_len = cur_offset - header_offset;
    const total = NLA_HDRLEN + inner_len;
    const aligned = nlaAlign(total);
    mem.writeInt(u16, buf[header_offset - NLA_HDRLEN ..][0..2], @intCast(total), native_endian);
    if (aligned > total) {
        if (cur_offset + (aligned - total) > buf.len) return error.BufferTooSmall;
        @memset(buf[cur_offset .. cur_offset + (aligned - total)], 0);
        return cur_offset + (aligned - total);
    }
    return cur_offset;
}

fn writeFamilyHeader(buf: []u8, family: u8) netlink.Error!usize {
    const header: netlink.nfgenmsg = .{ .nfgen_family = family };
    const bytes = mem.asBytes(&header);
    if (buf.len < bytes.len) return error.BufferTooSmall;
    @memcpy(buf[0..bytes.len], bytes);
    return bytes.len;
}

pub fn buildTablePayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, family);
    offset = try appendStringNul(buf, offset, NFTA_TABLE.NAME, table_name);
    return buf[0..offset];
}

pub fn buildSetQueryPayload(buf: []u8, table_name: []const u8, set_name: []const u8) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.SET, set_name);
    return buf[0..offset];
}

pub fn buildOwnedTablePayload(buf: []u8, table_name: []const u8, marker: []const u8) netlink.Error![]const u8 {
    const base = try buildTablePayload(buf, netlink.NFPROTO.INET, table_name);
    // Why: Attribute 6 is NFTA_TABLE_USERDATA; the readback refuses a table under this name without the same marker there.
    const end = try appendAttr(buf, base.len, 6, marker);
    return buf[0..end];
}

pub fn buildSetPayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    set_name: []const u8,
    set_id: u32,
    key_type: u32,
    key_len: u32,
    default_timeout_ms: u64,
) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, family);
    offset = try appendStringNul(buf, offset, NFTA_SET.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_SET.NAME, set_name);
    offset = try appendU32BE(buf, offset, NFTA_SET.FLAGS, NFT_SET_TIMEOUT);
    offset = try appendU32BE(buf, offset, NFTA_SET.KEY_TYPE, key_type);
    offset = try appendU32BE(buf, offset, NFTA_SET.KEY_LEN, key_len);
    offset = try appendU32BE(buf, offset, NFTA_SET.ID, set_id);
    if (default_timeout_ms > 0) {
        offset = try appendU64BE(buf, offset, NFTA_SET.TIMEOUT, default_timeout_ms);
    }
    return buf[0..offset];
}

pub fn buildSetElemAddPayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    set_name: []const u8,
    key_bytes: []const u8,
    timeout_ms: u64,
) netlink.Error![]const u8 {
    return buildSetElemPayload(buf, family, table_name, set_name, key_bytes, timeout_ms);
}

pub fn buildSetElemDelPayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    set_name: []const u8,
    key_bytes: []const u8,
) netlink.Error![]const u8 {
    return buildSetElemPayload(buf, family, table_name, set_name, key_bytes, 0);
}

// Why: An attribute's length is a u16 (struct nlattr, include/uapi/linux/netlink.h), so one element list stays well under 64 KiB.
pub const max_element_list_bytes: usize = 60 * 1024;
pub const StandingElems = struct { payload: []const u8, consumed: usize };

// Does:  Encodes as many of the elements as one element list holds; in an interval set each is its start and its flagged end.
// Holds: An interval whose end passes the top of the address space has no end element, so it runs to the last address.
pub fn buildStandingElemsPayload(buf: []u8, table_name: []const u8, set_name: []const u8, interval: bool, elements: []const ban_scope.Scope) netlink.Error!StandingElems {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.SET, set_name);
    const list_start = try beginNested(buf, offset, NFTA_SET_ELEM_LIST.ELEMENTS);
    offset = list_start;
    var consumed: usize = 0;
    for (elements) |scope| {
        const width: usize = if (scope.set == .ipv4_host or scope.set == .ipv4_range) 4 else 16;
        var end: [16]u8 = undefined;
        const has_end = interval and intervalEnd(scope, &end);
        // Why: Each element is a list element holding a key that holds the value; an end element adds its flags attribute.
        const need = 3 * NLA_HDRLEN + width + if (has_end) 3 * NLA_HDRLEN + width + NLA_HDRLEN + 4 else 0;
        if (offset + need > buf.len or offset + need - list_start > max_element_list_bytes) break;
        offset = try appendElement(buf, offset, scope.addr[0..width], 0);
        if (has_end) offset = try appendElement(buf, offset, end[0..width], NFT_SET_ELEM_INTERVAL_END);
        consumed += 1;
    }
    offset = try endNested(buf, list_start, offset);
    return .{ .payload = buf[0..offset], .consumed = consumed };
}

fn appendElement(buf: []u8, offset: usize, key: []const u8, flags: u32) netlink.Error!usize {
    const element_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    const key_start = try beginNested(buf, element_start, NFTA_SET_ELEM.KEY);
    var cursor = try appendAttr(buf, key_start, NFTA_DATA_VALUE, key);
    cursor = try endNested(buf, key_start, cursor);
    if (flags != 0) cursor = try appendU32BE(buf, cursor, NFTA_SET_ELEM.FLAGS, flags);
    return endNested(buf, element_start, cursor);
}

// Does:  Writes the first address after the scope into end; false when the scope reaches the top of its address space.
fn intervalEnd(scope: ban_scope.Scope, end: *[16]u8) bool {
    if (scope.set == .ipv4_host or scope.set == .ipv4_range) {
        const start: u64 = mem.readInt(u32, scope.addr[0..4], .big);
        const after = start + (@as(u64, 1) << @intCast(32 - @as(u32, scope.prefix)));
        if (after > std.math.maxInt(u32)) return false;
        mem.writeInt(u32, end[0..4], @intCast(after), .big);
        return true;
    }
    if (scope.prefix == 0) return false;
    const start = mem.readInt(u128, &scope.addr, .big);
    const after = @addWithOverflow(start, @as(u128, 1) << @intCast(128 - @as(u32, scope.prefix)));
    if (after[1] != 0) return false;
    mem.writeInt(u128, end, after[0], .big);
    return true;
}

pub fn buildChainPayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    chain_name: []const u8,
    hooknum: u32,
    priority: i32,
    chain_type: []const u8,
    policy: u32,
) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, family);

    offset = try appendStringNul(buf, offset, NFTA_CHAIN.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_CHAIN.NAME, chain_name);

    const hook_start = try beginNested(buf, offset, NFTA_CHAIN.HOOK);
    offset = hook_start;
    offset = try appendU32BE(buf, offset, NFTA_HOOK.HOOKNUM, hooknum);
    offset = try appendU32BE(buf, offset, NFTA_HOOK.PRIORITY, @bitCast(priority));
    offset = try endNested(buf, hook_start, offset);

    offset = try appendStringNul(buf, offset, NFTA_CHAIN.TYPE, chain_type);
    offset = try appendU32BE(buf, offset, NFTA_CHAIN.POLICY, policy);
    return buf[0..offset];
}

pub fn buildDropRulePayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    chain_name: []const u8,
    set_name: []const u8,
    nfproto: u8,
    saddr_offset: u32,
    saddr_len: u32,
) netlink.Error![]const u8 {
    return buildLookupRulePayload(buf, family, table_name, chain_name, set_name, nfproto, saddr_offset, saddr_len, NF_VERDICT.DROP);
}

// Does:  Builds a rule that gives the verdict to a packet whose source address of the family is in the named set.
pub fn buildLookupRulePayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    chain_name: []const u8,
    set_name: []const u8,
    nfproto: u8,
    saddr_offset: u32,
    saddr_len: u32,
    verdict: u32,
) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, family);

    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);

    const exprs_start = try beginNested(buf, offset, NFTA_RULE.EXPRESSIONS);
    offset = exprs_start;

    const e0_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = e0_start;
    offset = try appendStringNul(buf, offset, NFTA_EXPR.NAME, "meta");
    const e0_data = try beginNested(buf, offset, NFTA_EXPR.DATA);
    offset = e0_data;
    offset = try appendU32BE(buf, offset, NFTA_META.DREG, NFT_REG.REG_1);
    offset = try appendU32BE(buf, offset, NFTA_META.KEY, NFT_META.NFPROTO);
    offset = try endNested(buf, e0_data, offset);
    offset = try endNested(buf, e0_start, offset);

    const e1_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = e1_start;
    offset = try appendStringNul(buf, offset, NFTA_EXPR.NAME, "cmp");
    const e1_data = try beginNested(buf, offset, NFTA_EXPR.DATA);
    offset = e1_data;
    offset = try appendU32BE(buf, offset, NFTA_CMP.SREG, NFT_REG.REG_1);
    offset = try appendU32BE(buf, offset, NFTA_CMP.OP, NFT_CMP.EQ);
    const cmp_data_attr = try beginNested(buf, offset, NFTA_CMP.DATA);
    offset = cmp_data_attr;
    offset = try appendAttr(buf, offset, NFTA_DATA.VALUE, &[_]u8{nfproto});
    offset = try endNested(buf, cmp_data_attr, offset);
    offset = try endNested(buf, e1_data, offset);
    offset = try endNested(buf, e1_start, offset);

    const e2_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = e2_start;
    offset = try appendStringNul(buf, offset, NFTA_EXPR.NAME, "payload");
    const e2_data = try beginNested(buf, offset, NFTA_EXPR.DATA);
    offset = e2_data;
    offset = try appendU32BE(buf, offset, NFTA_PAYLOAD.DREG, NFT_REG.REG_1);
    offset = try appendU32BE(buf, offset, NFTA_PAYLOAD.BASE, NFT_PAYLOAD.NETWORK_HEADER);
    offset = try appendU32BE(buf, offset, NFTA_PAYLOAD.OFFSET, saddr_offset);
    offset = try appendU32BE(buf, offset, NFTA_PAYLOAD.LEN, saddr_len);
    offset = try endNested(buf, e2_data, offset);
    offset = try endNested(buf, e2_start, offset);

    const e3_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = e3_start;
    offset = try appendStringNul(buf, offset, NFTA_EXPR.NAME, "lookup");
    const e3_data = try beginNested(buf, offset, NFTA_EXPR.DATA);
    offset = e3_data;
    offset = try appendStringNul(buf, offset, NFTA_LOOKUP.SET, set_name);
    offset = try appendU32BE(buf, offset, NFTA_LOOKUP.SREG, NFT_REG.REG_1);
    offset = try endNested(buf, e3_data, offset);
    offset = try endNested(buf, e3_start, offset);

    const e4_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = e4_start;
    offset = try appendStringNul(buf, offset, NFTA_EXPR.NAME, "immediate");
    const e4_data = try beginNested(buf, offset, NFTA_EXPR.DATA);
    offset = e4_data;
    offset = try appendU32BE(buf, offset, NFTA_IMMEDIATE.DREG, NFT_REG.VERDICT);
    const e4_data_attr = try beginNested(buf, offset, NFTA_IMMEDIATE.DATA);
    offset = e4_data_attr;
    const verdict_outer = try beginNested(buf, offset, NFTA_DATA.VERDICT);
    offset = verdict_outer;
    offset = try appendU32BE(buf, offset, NFTA_VERDICT.CODE, verdict);
    offset = try endNested(buf, verdict_outer, offset);
    offset = try endNested(buf, e4_data_attr, offset);
    offset = try endNested(buf, e4_data, offset);
    offset = try endNested(buf, e4_start, offset);

    offset = try endNested(buf, exprs_start, offset);
    return buf[0..offset];
}

// Does:  Builds a rule whose only expression jumps to the named chain of the same table.
pub fn buildJumpRulePayload(buf: []u8, table_name: []const u8, chain_name: []const u8, target: []const u8) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);
    const exprs_start = try beginNested(buf, offset, NFTA_RULE.EXPRESSIONS);
    offset = exprs_start;
    offset = try appendJump(buf, offset, target);
    offset = try endNested(buf, exprs_start, offset);
    return buf[0..offset];
}

// Does:  Builds a rule that jumps for a packet of a connection whose destination was rewritten, sent by the side that opened it.
pub fn buildRedirectedJumpRulePayload(buf: []u8, table_name: []const u8, chain_name: []const u8, target: []const u8) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);
    const exprs_start = try beginNested(buf, offset, NFTA_RULE.EXPRESSIONS);
    offset = try appendTrackingLoad(buf, exprs_start, NFT_CT.STATUS);
    // Why: The kernel loads the status word in its own byte order (nft_ct.c), unlike the address bytes of a packet.
    offset = try appendBitwiseMask(buf, offset, mem.asBytes(&IPS_DST_NAT));
    offset = try appendCompare(buf, offset, NFT_CMP.NEQ, &.{ 0, 0, 0, 0 });
    offset = try appendTrackingLoad(buf, offset, NFT_CT.DIRECTION);
    offset = try appendCompare(buf, offset, NFT_CMP.EQ, &.{IP_CT_DIR_ORIGINAL});
    offset = try appendJump(buf, offset, target);
    offset = try endNested(buf, exprs_start, offset);
    return buf[0..offset];
}

// Does:  Builds a chain with no hook, reached only by a jump; the same two names delete a chain of either kind.
pub fn buildRegularChainPayload(buf: []u8, table_name: []const u8, chain_name: []const u8) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_CHAIN.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_CHAIN.NAME, chain_name);
    return buf[0..offset];
}

// Does:  Builds a set with no timeout: flags none for hosts and the marker, interval for ranges.
pub fn buildStandingSetPayload(buf: []u8, table_name: []const u8, set_name: []const u8, set_id: u32, key_type: u32, key_len: u32, interval: bool) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_SET.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_SET.NAME, set_name);
    if (interval) offset = try appendU32BE(buf, offset, NFTA_SET.FLAGS, NFT_SET_INTERVAL);
    offset = try appendU32BE(buf, offset, NFTA_SET.KEY_TYPE, key_type);
    offset = try appendU32BE(buf, offset, NFTA_SET.KEY_LEN, key_len);
    offset = try appendU32BE(buf, offset, NFTA_SET.ID, set_id);
    return buf[0..offset];
}

// Why: One change deletes at most this many rules carrying one effect id, which bounds its message buffers.
pub const max_effect_rules: usize = 30;
pub const ScopeBuildError = netlink.Error || error{InvalidRulePart};

fn appendExpressionStart(buf: []u8, offset: usize, name: []const u8) netlink.Error!struct { list: usize, data: usize, offset: usize } {
    const list = try beginNested(buf, offset, NFTA_LIST_ELEM);
    var next = try appendStringNul(buf, list, NFTA_EXPR.NAME, name);
    const data = try beginNested(buf, next, NFTA_EXPR.DATA);
    next = data;
    return .{ .list = list, .data = data, .offset = next };
}

fn appendExpressionEnd(buf: []u8, value: anytype) netlink.Error!usize {
    const data_end = try endNested(buf, value.data, value.offset);
    return endNested(buf, value.list, data_end);
}

fn appendMetaLoad(buf: []u8, offset: usize, key: u32) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "meta");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_META.DREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_META.KEY, key);
    return appendExpressionEnd(buf, expression);
}

fn appendTrackingLoad(buf: []u8, offset: usize, key: u32) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "ct");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_CT.DREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_CT.KEY, key);
    return appendExpressionEnd(buf, expression);
}

fn appendPayloadLoad(buf: []u8, offset: usize, base: u32, at: u32, len: u32) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "payload");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_PAYLOAD.DREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_PAYLOAD.BASE, base);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_PAYLOAD.OFFSET, at);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_PAYLOAD.LEN, len);
    return appendExpressionEnd(buf, expression);
}

fn appendCompare(buf: []u8, offset: usize, operation: u32, value: []const u8) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "cmp");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_CMP.SREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_CMP.OP, operation);
    const data = try beginNested(buf, expression.offset, NFTA_CMP.DATA);
    expression.offset = try appendAttr(buf, data, NFTA_DATA.VALUE, value);
    expression.offset = try endNested(buf, data, expression.offset);
    return appendExpressionEnd(buf, expression);
}

fn appendBitwiseMask(buf: []u8, offset: usize, mask: []const u8) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "bitwise");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_BITWISE.SREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_BITWISE.DREG, NFT_REG.REG_1);
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_BITWISE.LEN, @intCast(mask.len));
    const mask_data = try beginNested(buf, expression.offset, NFTA_BITWISE.MASK);
    expression.offset = try appendAttr(buf, mask_data, NFTA_DATA.VALUE, mask);
    expression.offset = try endNested(buf, mask_data, expression.offset);
    const zero: [16]u8 = @splat(0);
    const xor_data = try beginNested(buf, expression.offset, NFTA_BITWISE.XOR);
    expression.offset = try appendAttr(buf, xor_data, NFTA_DATA.VALUE, zero[0..mask.len]);
    expression.offset = try endNested(buf, xor_data, expression.offset);
    return appendExpressionEnd(buf, expression);
}

fn appendDrop(buf: []u8, offset: usize) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "immediate");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_IMMEDIATE.DREG, NFT_REG.VERDICT);
    const data = try beginNested(buf, expression.offset, NFTA_IMMEDIATE.DATA);
    const verdict = try beginNested(buf, data, NFTA_DATA.VERDICT);
    expression.offset = try appendU32BE(buf, verdict, NFTA_VERDICT.CODE, NF_VERDICT.DROP);
    expression.offset = try endNested(buf, verdict, expression.offset);
    expression.offset = try endNested(buf, data, expression.offset);
    return appendExpressionEnd(buf, expression);
}

fn appendJump(buf: []u8, offset: usize, target: []const u8) netlink.Error!usize {
    var expression = try appendExpressionStart(buf, offset, "immediate");
    expression.offset = try appendU32BE(buf, expression.offset, NFTA_IMMEDIATE.DREG, NFT_REG.VERDICT);
    const data = try beginNested(buf, expression.offset, NFTA_IMMEDIATE.DATA);
    const verdict = try beginNested(buf, data, NFTA_DATA.VERDICT);
    expression.offset = try appendU32BE(buf, verdict, NFTA_VERDICT.CODE, NF_VERDICT.JUMP);
    expression.offset = try appendStringNul(buf, expression.offset, NFTA_VERDICT.CHAIN, target);
    expression.offset = try endNested(buf, verdict, expression.offset);
    expression.offset = try endNested(buf, data, expression.offset);
    return appendExpressionEnd(buf, expression);
}

pub fn buildScopedDropRulePayload(
    buf: []u8,
    table_name: []const u8,
    chain_name: []const u8,
    scope: ban_scope.Scope,
    userdata: []const u8,
) ScopeBuildError![]const u8 {
    // Why: NFT_USERDATA_MAXLEN is 256.
    if (userdata.len == 0 or userdata.len > 256) return error.InvalidRulePart;
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);
    const expressions = try beginNested(buf, offset, NFTA_RULE.EXPRESSIONS);
    offset = expressions;

    offset = try appendMetaLoad(buf, offset, NFT_META.NFPROTO);
    offset = try appendCompare(buf, offset, NFT_CMP.EQ, &.{if (scope.ipv4()) netlink.NFPROTO.IPV4 else netlink.NFPROTO.IPV6});
    const address_len: u32 = if (scope.ipv4()) 4 else 16;
    offset = try appendPayloadLoad(buf, offset, NFT_PAYLOAD.NETWORK_HEADER, if (scope.ipv4()) IPV4_SADDR_OFFSET else IPV6_SADDR_OFFSET, address_len);
    if (scope.range()) {
        var mask: [16]u8 = @splat(0);
        for (0..scope.prefix) |bit_index| mask[bit_index / 8] |= @as(u8, 0x80) >> @intCast(bit_index % 8);
        offset = try appendBitwiseMask(buf, offset, mask[0..address_len]);
    }
    offset = try appendCompare(buf, offset, NFT_CMP.EQ, scope.addr[0..address_len]);
    offset = try appendDrop(buf, offset);
    offset = try endNested(buf, expressions, offset);
    offset = try appendAttr(buf, offset, NFTA_RULE.USERDATA, userdata);
    return buf[0..offset];
}

// Does:  Builds the delete request that empties a chain; a delete that names no handle removes every rule of its chain (nf_tables_api.c).
pub fn buildChainFlushPayload(buf: []u8, table_name: []const u8, chain_name: []const u8) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);
    return buf[0..offset];
}

pub fn buildRuleDeletePayload(buf: []u8, table_name: []const u8, chain_name: []const u8, handle: u64) netlink.Error![]const u8 {
    if (handle == 0) return error.BufferTooSmall;
    var offset = try writeFamilyHeader(buf, netlink.NFPROTO.INET);
    offset = try appendStringNul(buf, offset, NFTA_RULE.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_RULE.CHAIN, chain_name);
    offset = try appendU64BE(buf, offset, NFTA_RULE.HANDLE, handle);
    return buf[0..offset];
}

fn buildSetElemPayload(
    buf: []u8,
    family: u8,
    table_name: []const u8,
    set_name: []const u8,
    key_bytes: []const u8,
    timeout_ms: u64,
) netlink.Error![]const u8 {
    var offset = try writeFamilyHeader(buf, family);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.TABLE, table_name);
    offset = try appendStringNul(buf, offset, NFTA_SET_ELEM_LIST.SET, set_name);

    const elements_start = try beginNested(buf, offset, NFTA_SET_ELEM_LIST.ELEMENTS);
    offset = elements_start;

    const list_elem_start = try beginNested(buf, offset, NFTA_LIST_ELEM);
    offset = list_elem_start;

    const key_start = try beginNested(buf, offset, NFTA_SET_ELEM.KEY);
    offset = key_start;
    offset = try appendAttr(buf, offset, NFTA_DATA_VALUE, key_bytes);
    offset = try endNested(buf, key_start, offset);

    if (timeout_ms > 0) {
        offset = try appendU64BE(buf, offset, NFTA_SET_ELEM.TIMEOUT, timeout_ms);
    }
    offset = try endNested(buf, list_elem_start, offset);
    offset = try endNested(buf, elements_start, offset);
    return buf[0..offset];
}
