// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Creates the nftables table, changes its layout, elements and scoped rules, probes standing elements and applies set events.
// Holds: Each change goes to the kernel as one netlink batch, and progress is marked requested only just before that batch is sent.

const std = @import("std");
const shared = @import("shared");
const nl = @import("netlink.zig");
const nft = @import("nftables.zig");
const linux = @import("std").os.linux;
const mem = @import("std").mem;
const ClockSample = @import("inspection.zig").ClockSample;
const DispatchToken = @import("inspection.zig").DispatchToken;
const Entry = @import("inspection.zig").Entry;
const Error = @import("inspection.zig").Error;
const EventDelta = @import("inspection.zig").EventDelta;
const EventSink = @import("inspection.zig").EventSink;
const MutationProgress = @import("inspection.zig").MutationProgress;
const ScopedRuleMetadata = @import("inspection.zig").ScopedRuleMetadata;
const Snapshot = @import("inspection.zig").Snapshot;
const scoped_rule_metadata_bytes = @import("inspection.zig").scoped_rule_metadata_bytes;
const hostScope = @import("inspection.zig").hostScope;
const legacyAddress = @import("inspection.zig").legacyAddress;
const max_withdraw_messages = @import("inspection.zig").max_withdraw_messages;
const install_batch_bytes = @import("inspection.zig").install_batch_bytes;
const withdraw_batch_bytes = @import("inspection.zig").withdraw_batch_bytes;
const findEntry = @import("inspection_entries.zig").findEntry;
const leaseDeadline = @import("inspection_entries.zig").leaseDeadline;
const timingTransport = @import("inspection_entries.zig").timingTransport;
const decodeSetElement = @import("inspection_nft_read.zig").decodeSetElement;
const AttrMap = @import("inspection_nft_read.zig").AttrMap;
const dump = @import("inspection_nft_read.zig").dump;
const netlinkError = @import("inspection_nft_read.zig").netlinkError;
const payloadAttrs = @import("inspection_nft_read.zig").payloadAttrs;
const rejectedBatch = @import("inspection_nft_read.zig").rejectedBatch;
const scopeBuildError = @import("inspection_nft_read.zig").scopeBuildError;
const validateScopedDropRule = @import("inspection_nft_read.zig").validateScopedDropRule;
const standing = @import("standing.zig");
const layouts = @import("layout.zig");
const Layout = layouts.Layout;
const Token = @import("../ban/marker.zig").Token;
const ban_scope = @import("../ban/scope.zig");

fn nftSetKey(address: shared.IpAddress, buf: *[16]u8) []const u8 {
    switch (address) {
        .ipv4 => |v| {
            mem.writeInt(u32, buf[0..4], v, .big);
            return buf[0..4];
        },
        .ipv6 => |v| {
            mem.writeInt(u128, buf, v, .big);
            return buf;
        },
    }
}

// Does:  Decodes the elements of an event on a standing host set into host scopes; null when they do not all fit in out.
pub fn standingEventHosts(event: nft.ElementEvent, v6: bool, out: []ban_scope.Scope) Error!?usize {
    var count: usize = 0;
    var items = nl.Attributes{ .bytes = event.elements };
    while (items.next() catch return error.Incomplete) |item| {
        if (item.kind != 1 or (item.flags & 0x4000) != 0) return error.UnknownState;
        const element = try AttrMap.parse(item.value, &.{ 1, 3, 4, 5, 8 });
        const key = try AttrMap.parse(try element.get(1), &.{1});
        const bytes = try key.get(1);
        if (bytes.len != (if (v6) @as(usize, 16) else 4)) return error.UnknownState;
        if (count == out.len) return null;
        var addr: [16]u8 = @splat(0);
        @memcpy(addr[0..bytes.len], bytes);
        out[count] = .{ .set = if (v6) .ipv6_host else .ipv4_host, .addr = addr, .prefix = if (v6) 128 else 32 };
        count += 1;
    }
    return count;
}

// Does:  The size of the largest message that adds a range rule: an IPv6 range in the ban chain with the longest name.
const range_message_bytes: usize = size: {
    @setEvalBranchQuota(20_000);
    var largest: usize = 0;
    for (std.enums.values(Layout)) |layout| {
        var buf: [1024]u8 = undefined;
        const scope = ban_scope.Scope{ .set = .ipv6_range, .addr = @splat(0), .prefix = 64 };
        const payload = nft.buildScopedDropRulePayload(&buf, &@as([28]u8, @splat('f')), layouts.banChain(layout), scope, &@as([scoped_rule_metadata_bytes]u8, @splat(0))) catch |err| @compileError(@errorName(err));
        largest = @max(largest, nl.NLMSG_HDRLEN + payload.len);
    }
    break :size largest;
};

pub fn Methods(comptime Inspector: type) type {
    return struct {
        pub fn installSocket(self: *Inspector) nl.Error!*nl.NetlinkSocket {
            if (self.install == null) {
                var sock = try nl.NetlinkSocket.init(linux.NETLINK.NETFILTER);
                errdefer sock.close();
                try sock.setSendBuffer(install_batch_bytes * 2);
                self.install = sock;
            }
            self.rememberPort(self.install.?.port_id);
            return &self.install.?;
        }
        // Does:  Opens a short-lived socket for one change batch and records its port, so the events that batch causes count as own.
        fn changeSocket(self: *Inspector) Error!nl.NetlinkSocket {
            const sock = nl.NetlinkSocket.init(linux.NETLINK.NETFILTER) catch |err| return netlinkError(err);
            self.rememberPort(sock.port_id);
            return sock;
        }
        pub fn ownedTable(self: *const Inspector, family: u8, table: []const u8) bool {
            var name_buf: [28]u8 = undefined;
            // Why: nft(8) scopes a table by its address family, so a same-named table outside inet is another object.
            return family == nl.NFPROTO.INET and mem.eql(u8, table, self.installation.name(&name_buf));
        }
        pub fn drainEvents(self: *Inspector, sink: EventSink, max_datagrams: usize) Error!usize {
            const sock = &(self.events orelse return 0);
            var bytes: [16384]u8 = undefined;
            var datagrams: usize = 0;
            while (datagrams < max_datagrams) : (datagrams += 1) {
                const data = (nl.recvEvents(sock, &bytes) catch |err| return switch (err) {
                    error.EventsOverflowed => error.EventsLost,
                    else => netlinkError(err),
                }) orelse break;
                var messages = nl.StrictMessages{ .bytes = data };
                while (messages.next() catch return error.Incomplete) |item| {
                    const event = nft.decodeEvent(item) catch |err| return netlinkError(err);
                    try sink.apply(sink.context, event);
                }
            }
            return datagrams;
        }
        pub fn applyEvent(self: *Inspector, snapshot: *Snapshot, event: nft.ElementEvent, offset_ms: i64) Error!?EventDelta {
            if (!self.ownedTable(event.family, event.table)) return null;
            const index: usize = if (mem.eql(u8, event.set, "banned_ipv4")) 0 else if (mem.eql(u8, event.set, "banned_ipv6")) 1 else return error.ForeignState;
            const capacity = self.limits.max_bytes / @sizeOf(Entry);
            var delta = EventDelta{};
            var items = nl.Attributes{ .bytes = event.elements };
            while (items.next() catch return error.Incomplete) |item| {
                if (item.kind != 1 or (item.flags & 0x4000) != 0) return error.UnknownState;
                var entry = try decodeSetElement(item.value, index);
                if (entry.remaining_ms) |remaining| entry.remaining_ms = @intCast(@max(0, @as(i64, @intCast(remaining)) + offset_ms));
                if (event.removed) {
                    if (try snapshot.removeHost(entry)) delta.removed += 1 else delta.missing += 1;
                } else {
                    if (snapshot.entries.len >= capacity) return error.LimitExceeded;
                    if (try snapshot.upsertHost(entry)) delta.added += 1 else delta.replaced += 1;
                }
            }
            return delta;
        }
        pub fn withdrawNft(self: *Inspector, present: []const DispatchToken, layout: Layout, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const ban_chain = layouts.banChain(layout);
            var sock = try changeSocket(self);
            defer sock.close();
            var host_count: usize = 0;
            var scoped_count: usize = 0;
            for (present) |token| {
                if (hostScope(token.scope) and !token.legacy_full_prefix) host_count += 1 else scoped_count += 1;
            }
            var handles: [max_withdraw_messages]u64 = undefined;
            var handle_count: usize = 0;
            if (scoped_count != 0) {
                var request_buf: [256]u8 align(4) = undefined;
                const request = nft.buildTablePayload(&request_buf, nl.NFPROTO.INET, name) catch |err| return netlinkError(err);
                var rules = try dump(self, &sock, nft.NFT_MSG.GETRULE, nft.NFT_MSG.NEWRULE, request, timer, 0);
                defer rules.deinit();
                var per_token = @as([max_withdraw_messages]usize, @splat(0));
                var collected: usize = 0;
                for (rules.values.items) |payload| {
                    const attributes = try payloadAttrs(payload, &.{ 1, 2, 3, 4, 6, 7, 8 });
                    if (!mem.eql(u8, try attributes.text(1), name) or !mem.eql(u8, try attributes.text(2), ban_chain) or attributes.values[7] == null) continue;
                    const metadata = try ScopedRuleMetadata.decode(try attributes.get(7));
                    const owner = for (present, 0..) |token, index| {
                        if (mem.eql(u8, &metadata.effect_id, &token.effect_id) and (token.legacy_full_prefix or !hostScope(token.scope))) break index;
                    } else continue;
                    if (!std.meta.eql(metadata.scope, present[owner].scope) or metadata.legacy_full_prefix != present[owner].legacy_full_prefix) return error.ForeignState;
                    try validateScopedDropRule(name, attributes, metadata);
                    const handle = try attributes.number(u64, 3);
                    if (handle == 0) return error.UnknownState;
                    if (per_token[owner] == nft.max_effect_rules) continue;
                    per_token[owner] += 1;
                    collected += 1;
                    if (collected <= handles.len) {
                        handles[handle_count] = handle;
                        handle_count += 1;
                    }
                }
                if (host_count + collected > max_withdraw_messages) return error.LimitExceeded;
            }
            var payloads: [max_withdraw_messages][128]u8 align(4) = undefined;
            var batch_bytes: [withdraw_batch_bytes]u8 align(4) = undefined;
            var related: [max_withdraw_messages + 2]u32 = undefined;
            var batch = nl.Batch.init(&batch_bytes);
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            var count: usize = 1;
            for (present) |token| {
                if (token.legacy_full_prefix) continue;
                const address = legacyAddress(token.scope) catch continue;
                var key_buf: [16]u8 = undefined;
                const payload = nft.buildSetElemDelPayload(
                    &payloads[count - 1],
                    nl.NFPROTO.INET,
                    name,
                    if (address == .ipv4) "banned_ipv4" else "banned_ipv6",
                    nftSetKey(address, &key_buf),
                ) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                // Why: NFT_MSG_DESTROYSETELEM succeeds for an element already gone, where DELSETELEM fails the batch (nf_tables_api.c).
                batch.add(
                    nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.DESTROYSETELEM),
                    linux.NLM_F_REQUEST | linux.NLM_F_ACK,
                    related[count],
                    sock.port_id,
                    payload,
                ) catch |err| return netlinkError(err);
                count += 1;
            }
            for (handles[0..handle_count]) |handle| {
                const payload = nft.buildRuleDeletePayload(&payloads[count - 1], name, ban_chain, handle) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.DELRULE), linux.NLM_F_REQUEST | linux.NLM_F_ACK, related[count], sock.port_id, payload) catch |err| return netlinkError(err);
                count += 1;
            }
            if (count == 1) return error.Changed;
            related[count] = sock.nextSeq();
            const bytes = batch.commit(related[count], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = @min(try self.remainingMs(timer), 2000);
            progress.requested = true;
            nl.sendKernel(&sock, bytes, send_timeout) catch |err| return netlinkError(err);
            nl.receiveAcknowledgments(&sock, related[count .. count + 1], related[0 .. count + 1], @min(try self.remainingMs(timer), 2000)) catch |err| return rejectedBatch(err, progress);
        }
        // Why: NLM_F_EXCL refuses an element already present, so one found in the baseline is deleted first in the same batch.
        pub fn installNft(self: *Inspector, tokens: []const DispatchToken, clock: ClockSample, baseline: *const Snapshot, elapsed: *shared.clock.Timer, timer: *shared.clock.Timer, progress: *MutationProgress) Error!usize {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const sock = self.installSocket() catch |err| return netlinkError(err);
            var payload_buf: [512]u8 align(4) = undefined;
            // Why: Each host needs at most a delete and an insert between the netlink batch begin and end.
            const message_count = 2 * tokens.len + 2;
            const batch_bytes = self.allocator.alignedAlloc(u8, .@"4", @min(install_batch_bytes, message_count * payload_buf.len)) catch return error.OutOfMemory;
            defer self.allocator.free(batch_bytes);
            const related = self.allocator.alloc(u32, message_count) catch return error.OutOfMemory;
            defer self.allocator.free(related);
            var batch = nl.Batch.init(batch_bytes);
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const now = try self.clockAt(clock, elapsed);
            var count: usize = 1;
            var consumed: usize = 0;
            for (tokens) |token| {
                const address = try legacyAddress(token.scope);
                const existed = (try findEntry(baseline.entries, token.scope, token.effect_id)) != null;
                const units = try self.kernelUnits(token.operation, timingTransport(.nftables, token.scope), now);
                var key_buf: [16]u8 = undefined;
                const key = nftSetKey(address, &key_buf);
                const set = if (address == .ipv4) "banned_ipv4" else "banned_ipv6";
                const messages: usize = if (existed) 2 else 1;
                if (batch.builder.offset + messages * payload_buf.len > batch_bytes.len) break;
                if (existed) {
                    const payload = nft.buildSetElemDelPayload(&payload_buf, nl.NFPROTO.INET, name, set, key) catch |err| return netlinkError(err);
                    related[count] = sock.nextSeq();
                    batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.DESTROYSETELEM), linux.NLM_F_REQUEST, related[count], sock.port_id, payload) catch |err| return netlinkError(err);
                    count += 1;
                }
                const payload = nft.buildSetElemAddPayload(&payload_buf, nl.NFPROTO.INET, name, set, key, units) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                batch.add(
                    nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.NEWSETELEM),
                    linux.NLM_F_REQUEST | linux.NLM_F_CREATE | linux.NLM_F_EXCL,
                    related[count],
                    sock.port_id,
                    payload,
                ) catch |err| return netlinkError(err);
                count += 1;
                consumed += 1;
            }
            if (consumed == 0) return error.LimitExceeded;
            related[count] = sock.nextSeq();
            const bytes = batch.commit(related[count], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = @min(try self.remainingMs(timer), 2000);
            progress.requested = true;
            nl.sendKernel(sock, bytes, send_timeout) catch |err| {
                self.dropInstallSocket();
                return netlinkError(err);
            };
            nl.receiveAcknowledgments(sock, related[count .. count + 1], related[0 .. count + 1], @min(try self.remainingMs(timer), 2000)) catch |err| {
                self.dropInstallSocket();
                return rejectedBatch(err, progress);
            };

            return consumed;
        }
        pub fn mutateNft(self: *Inspector, token: DispatchToken, name: []const u8, layout: Layout, existed: bool, timeout_ms: u64, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            if (legacyAddress(token.scope)) |_| return self.mutateLegacyNft(token, name, existed, timeout_ms, timer, progress) else |_| {}
            return self.mutateScopedNft(token, name, layout, timer, progress);
        }
        pub fn mutateLegacyNft(self: *Inspector, token: DispatchToken, name: []const u8, existed: bool, timeout_ms: u64, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var sock = try changeSocket(self);
            defer sock.close();
            var key_buf: [16]u8 = undefined;
            const scoped_address = try legacyAddress(token.scope);
            const key = nftSetKey(scoped_address, &key_buf);
            const set = if (scoped_address == .ipv4) "banned_ipv4" else "banned_ipv6";
            var payloads: [2][512]u8 align(4) = undefined;
            var batch_buf: [2048]u8 align(4) = undefined;
            var batch = nl.Batch.init(&batch_buf);
            var related: [4]u32 = undefined;
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            var count: usize = 1;
            if (existed) {
                const payload = nft.buildSetElemDelPayload(&payloads[0], nl.NFPROTO.INET, name, set, key) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                count += 1;
                batch.add(
                    nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.DESTROYSETELEM),
                    linux.NLM_F_REQUEST | linux.NLM_F_ACK,
                    related[count - 1],
                    sock.port_id,
                    payload,
                ) catch |err| return netlinkError(err);
            }
            if (token.operation == .ensure_present) {
                const payload = nft.buildSetElemAddPayload(&payloads[1], nl.NFPROTO.INET, name, set, key, timeout_ms) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                count += 1;
                batch.add(
                    nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.NEWSETELEM),
                    linux.NLM_F_REQUEST | linux.NLM_F_ACK | linux.NLM_F_CREATE | linux.NLM_F_EXCL,
                    related[count - 1],
                    sock.port_id,
                    payload,
                ) catch |err| return netlinkError(err);
            }
            related[count] = sock.nextSeq();
            const bytes = batch.commit(related[count], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = @min(try self.remainingMs(timer), 2000);
            progress.requested = true;
            nl.sendKernel(&sock, bytes, send_timeout) catch |err| return netlinkError(err);
            nl.receiveAcknowledgments(&sock, related[count .. count + 1], related[0 .. count + 1], @min(try self.remainingMs(timer), 2000)) catch |err| return rejectedBatch(err, progress);
        }

        pub fn mutateScopedNft(self: *Inspector, token: DispatchToken, name: []const u8, layout: Layout, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            const ban_chain = layouts.banChain(layout);
            var sock = try changeSocket(self);
            defer sock.close();

            var request_buf: [256]u8 align(4) = undefined;
            const request = nft.buildTablePayload(&request_buf, nl.NFPROTO.INET, name) catch |err| return netlinkError(err);
            var rules = try dump(self, &sock, nft.NFT_MSG.GETRULE, nft.NFT_MSG.NEWRULE, request, timer, 0);
            defer rules.deinit();
            var handles: [nft.max_effect_rules]u64 = undefined;
            var handle_count: usize = 0;
            for (rules.values.items) |payload| {
                const attributes = try payloadAttrs(payload, &.{ 1, 2, 3, 4, 6, 7, 8 });
                if (!mem.eql(u8, try attributes.text(1), name) or !mem.eql(u8, try attributes.text(2), ban_chain) or attributes.values[7] == null) continue;
                const metadata = try ScopedRuleMetadata.decode(try attributes.get(7));
                if (!mem.eql(u8, &metadata.effect_id, &token.effect_id)) continue;
                if (!std.meta.eql(metadata.scope, token.scope)) return error.ForeignState;
                try validateScopedDropRule(name, attributes, metadata);
                const handle = try attributes.number(u64, 3);
                if (handle == 0) return error.UnknownState;
                if (handle_count == handles.len) continue;
                handles[handle_count] = handle;
                handle_count += 1;
            }

            var payloads: [nft.max_effect_rules + 1][2048]u8 align(4) = undefined;
            var batch_bytes: [128 * 1024]u8 align(4) = undefined;
            var related: [nft.max_effect_rules + 3]u32 = undefined;
            var batch = nl.Batch.init(&batch_bytes);
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            var count: usize = 1;
            for (handles[0..handle_count], 0..) |handle, index| {
                const payload = nft.buildRuleDeletePayload(&payloads[index], name, ban_chain, handle) catch |err| return netlinkError(err);
                related[count] = sock.nextSeq();
                batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.DELRULE), linux.NLM_F_REQUEST | linux.NLM_F_ACK, related[count], sock.port_id, payload) catch |err| return netlinkError(err);
                count += 1;
            }
            if (token.operation == .ensure_present) {
                const metadata = ScopedRuleMetadata{ .effect_id = token.effect_id, .deadline_us = leaseDeadline(token.operation.ensure_present), .scope = token.scope };
                const userdata = try metadata.encode();
                const payload = nft.buildScopedDropRulePayload(&payloads[handle_count], name, ban_chain, token.scope, &userdata) catch |err| return scopeBuildError(err);
                related[count] = sock.nextSeq();
                // Why: 0x800 is NLM_F_APPEND (include/uapi/linux/netlink.h), which adds the rule at the end of the chain.
                batch.add(
                    nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.NEWRULE),
                    linux.NLM_F_REQUEST | linux.NLM_F_ACK | linux.NLM_F_CREATE | linux.NLM_F_EXCL | 0x800,
                    related[count],
                    sock.port_id,
                    payload,
                ) catch |err| return netlinkError(err);
                count += 1;
            }
            if (count == 1) return error.Changed;
            related[count] = sock.nextSeq();
            const bytes = batch.commit(related[count], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = @min(try self.remainingMs(timer), 2000);
            progress.requested = true;
            nl.sendKernel(&sock, bytes, send_timeout) catch |err| return netlinkError(err);
            nl.receiveAcknowledgments(&sock, related[count .. count + 1], related[0 .. count + 1], @min(try self.remainingMs(timer), 2000)) catch |err| return rejectedBatch(err, progress);
        }
        // Does:  Creates the table in the host layout; admission then changes it when another one is wanted.
        pub fn createNft(self: *Inspector, name: []const u8, marker: []const u8, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var sock = try changeSocket(self);
            defer sock.close();
            var payloads: [3][1024]u8 align(4) = undefined;
            const data = [_][]const u8{
                nft.buildOwnedTablePayload(&payloads[0], name, marker) catch |err| return netlinkError(err),
                nft.buildSetPayload(&payloads[1], nl.NFPROTO.INET, name, "banned_ipv4", 1, nft.NFT_TYPE.IPV4_ADDR, 4, 0) catch |err| return netlinkError(err),
                nft.buildSetPayload(&payloads[2], nl.NFPROTO.INET, name, "banned_ipv6", 2, nft.NFT_TYPE.IPV6_ADDR, 16, 0) catch |err| return netlinkError(err),
            };
            var batch_bytes: [16384]u8 align(4) = undefined;
            var batch = nl.Batch.init(&batch_bytes);
            var related: [standing_messages + 8]u32 = undefined;
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const kinds = [_]u16{ nft.NFT_MSG.NEWTABLE, nft.NFT_MSG.NEWSET, nft.NFT_MSG.NEWSET };
            var count: usize = 1;
            for (data, kinds) |payload, kind| try addChange(&batch, &sock, kind, 0, payload, &related, &count);
            for (layouts.chains(.host)) |chain| {
                var payload: [1024]u8 align(4) = undefined;
                try addChange(&batch, &sock, nft.NFT_MSG.NEWCHAIN, 0, try chainPayload(&payload, name, chain), &related, &count);
                for (chain.rules) |rule| if (rule != .standing) {
                    const built = layouts.buildRule(&payload, name, chain.name, rule) catch |err| return netlinkError(err);
                    try addChange(&batch, &sock, nft.NFT_MSG.NEWRULE, rulePlace(rule), built, &related, &count);
                };
            }
            if (self.standing_available) try addStanding(&batch, &sock, name, .host, &related, &count);
            try sendChange(self, &sock, &batch, related[0 .. count + 1], timer, progress);
        }
        // Does:  Adds the full standing scaffold or restores the missing marker of an otherwise complete scaffold.
        pub fn createStandingNft(self: *Inspector, name: []const u8, layout: Layout, marker_only: bool, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var sock = try changeSocket(self);
            defer sock.close();
            var batch_bytes: [16384]u8 align(4) = undefined;
            var batch = nl.Batch.init(&batch_bytes);
            var related: [standing_messages + 2]u32 = undefined;
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            var count: usize = 1;
            if (marker_only) {
                try addStandingSet(&batch, &sock, name, standing.marker_set, &related, &count);
            } else try addStanding(&batch, &sock, name, layout, &related, &count);
            try sendChange(self, &sock, &batch, related[0 .. count + 1], timer, progress);
        }
        // Does:  Replaces the chains of an owned table with those of the wanted layout, holding the same bans, in one batch.
        // Holds: Every range rule is rebuilt from the entries of the snapshot; no set and no element is touched.
        pub fn changeLayoutNft(self: *Inspector, found: *const Snapshot, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            if (found.state != .owned) return error.InvalidInstallation;
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const old = layouts.chains(found.layout);
            const new = layouts.chains(self.layout_wanted);
            var ranges: usize = 0;
            for (found.entries) |entry| ranges += @intFromBool(entry.scope != null);
            const size = layout_fixed_bytes + ranges * range_message_bytes;
            const batch_bytes = self.allocator.alignedAlloc(u8, .@"4", size) catch return error.OutOfMemory;
            defer self.allocator.free(batch_bytes);
            var sock = try changeSocket(self);
            defer sock.close();
            sock.setSendBuffer(std.math.cast(u32, size) orelse return error.LimitExceeded) catch |err| return netlinkError(err);
            var batch = nl.Batch.init(batch_bytes);
            // Why: One number for every message before the end keeps the acknowledgement check the same size for any count of ranges.
            var related = [2]u32{ sock.nextSeq(), 0 };
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const change = LayoutBatch{ .batch = &batch, .seq = related[0], .port_id = sock.port_id };
            var payload: [1024]u8 align(4) = undefined;
            for (old) |chain| try change.add(nft.NFT_MSG.DELRULE, 0, nft.buildChainFlushPayload(&payload, name, chain.name));
            for (new) |chain| if (layouts.find(old, chain.name) == null)
                try change.add(nft.NFT_MSG.NEWCHAIN, linux.NLM_F_CREATE | linux.NLM_F_EXCL, try chainPayload(&payload, name, chain));
            for (new) |chain| {
                for (chain.rules) |rule| if (rule != .standing or found.standing != .absent)
                    try change.add(nft.NFT_MSG.NEWRULE, linux.NLM_F_CREATE | rulePlace(rule), layouts.buildRule(&payload, name, chain.name, rule));
                if (chain.ranges) for (found.entries) |entry| {
                    const scope = entry.scope orelse continue;
                    // Why: A rule for one whole address comes from an older release, and the entry does not keep its original bytes.
                    if (!scope.range()) return error.UnsupportedScope;
                    const metadata = ScopedRuleMetadata{ .effect_id = entry.effect_id orelse return error.UnknownState, .deadline_us = entry.deadline_us, .scope = scope };
                    const userdata = try metadata.encode();
                    const built = nft.buildScopedDropRulePayload(&payload, name, chain.name, scope, &userdata) catch |err| return scopeBuildError(err);
                    try change.add(nft.NFT_MSG.NEWRULE, linux.NLM_F_CREATE | append, built);
                };
            }
            for (old) |chain| if (layouts.find(new, chain.name) == null)
                try change.add(nft.NFT_MSG.DELCHAIN, 0, nft.buildRegularChainPayload(&payload, name, chain.name));
            try sendChange(self, &sock, &batch, &related, timer, progress);
        }
        const LayoutBatch = struct {
            batch: *nl.Batch,
            seq: u32,
            port_id: u32,
            fn add(self: LayoutBatch, kind: u16, flags: u16, payload: nl.Error![]const u8) Error!void {
                const bytes = payload catch |err| return netlinkError(err);
                self.batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, kind), linux.NLM_F_REQUEST | flags, self.seq, self.port_id, bytes) catch |err| return netlinkError(err);
            }
        };
        // Why: Emptying, creating and deleting the chains of both layouts and adding their fixed rules takes under 2 KiB.
        const layout_fixed_bytes: usize = 4096;
        // Does:  Sends one standing batch as one netlink batch: the strict delete of the current token, the change, the next token.
        // Holds: The kernel commits it whole or not at all, so a current token that is absent leaves every set as it was.
        pub fn standingBatchNft(self: *Inspector, change: standing.Change, current: ?Token, next: Token, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const sock = self.installSocket() catch |err| return netlinkError(err);
            const batch_bytes = self.allocator.alignedAlloc(u8, .@"4", install_batch_bytes) catch return error.OutOfMemory;
            defer self.allocator.free(batch_bytes);
            var payload: [nft.max_element_list_bytes + 512]u8 align(4) = undefined;
            var related: [standing_batch_messages]u32 = undefined;
            var batch = nl.Batch.init(batch_bytes);
            related[0] = sock.nextSeq();
            batch.begin(related[0], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            var count: usize = 1;
            const marker_name = standing.sets[standing.marker_set].nft;
            // Why: DELSETELEM fails the batch for an absent element and flushes the set given no elements (nf_tables_api.c).
            const first = if (current) |token| nft.buildSetElemDelPayload(&payload, nl.NFPROTO.INET, name, marker_name, &token) else nft.buildSetQueryPayload(&payload, name, marker_name);
            try addElements(&batch, sock, nft.NFT_MSG.DELSETELEM, 0, first catch |err| return netlinkError(err), &related, &count);
            const set = standing.sets[change.set];
            switch (change.op) {
                .none => {},
                .flush => try addElements(&batch, sock, nft.NFT_MSG.DELSETELEM, 0, nft.buildSetQueryPayload(&payload, name, set.nft) catch |err| return netlinkError(err), &related, &count),
                .add, .delete => {
                    var rest = change.elements;
                    while (rest.len != 0) {
                        const built = nft.buildStandingElemsPayload(&payload, name, set.nft, set.kind == .range, rest) catch |err| return netlinkError(err);
                        if (built.consumed == 0) return error.LimitExceeded;
                        // Why: An add without NLM_F_EXCL keeps a present element; DESTROYSETELEM skips one already gone (nf_tables_api.c).
                        if (change.op == .add) {
                            try addElements(&batch, sock, nft.NFT_MSG.NEWSETELEM, linux.NLM_F_CREATE, built.payload, &related, &count);
                        } else try addElements(&batch, sock, nft.NFT_MSG.DESTROYSETELEM, 0, built.payload, &related, &count);
                        rest = rest[built.consumed..];
                    }
                },
            }
            const last = nft.buildSetElemAddPayload(&payload, nl.NFPROTO.INET, name, marker_name, &next, 0) catch |err| return netlinkError(err);
            try addElements(&batch, sock, nft.NFT_MSG.NEWSETELEM, linux.NLM_F_CREATE | linux.NLM_F_EXCL, last, &related, &count);
            related[count] = sock.nextSeq();
            const bytes = batch.commit(related[count], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = @min(try self.remainingMs(timer), 2000);
            progress.requested = true;
            nl.sendKernel(sock, bytes, send_timeout) catch |err| {
                self.dropInstallSocket();
                return netlinkError(err);
            };
            nl.receiveAcknowledgments(sock, related[count .. count + 1], related[0 .. count + 1], @min(try self.remainingMs(timer), 2000)) catch |err| {
                self.dropInstallSocket();
                return rejectedBatch(err, progress);
            };
        }
        // Why: The largest batch is 4,096 IPv6 intervals, five element lists, plus the batch begin, two marker messages and the end.
        const standing_batch_messages = 16;
        // Holds: Leaves room for the batch end, so the commit after the last add always has its sequence slot.
        fn addElements(batch: *nl.Batch, sock: *nl.NetlinkSocket, kind: u16, flags: u16, payload: []const u8, related: []u32, count: *usize) Error!void {
            if (count.* + 1 >= related.len) return error.LimitExceeded;
            related[count.*] = sock.nextSeq();
            batch.add(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, kind), linux.NLM_F_REQUEST | flags, related[count.*], sock.port_id, payload) catch |err| return netlinkError(err);
            count.* += 1;
        }
        // Does:  Asks the kernel for one element of a standing set; true when it answers with it, false when it answers ENOENT.
        pub fn standingHoldsNft(self: *Inspector, set: standing.Set, element: ban_scope.Scope, timer: *shared.clock.Timer) Error!bool {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var sock = nl.NetlinkSocket.init(linux.NETLINK.NETFILTER) catch |err| return netlinkError(err);
            defer sock.close();
            var payload: [256]u8 align(4) = undefined;
            const width: usize = if (set.v6) 16 else 4;
            const data = nft.buildSetElemDelPayload(&payload, nl.NFPROTO.INET, name, set.nft, element.addr[0..width]) catch |err| return netlinkError(err);
            var request_bytes: [512]u8 align(4) = undefined;
            var request = nl.MessageBuilder.init(&request_bytes);
            const seq = sock.nextSeq();
            request.append(nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.GETSETELEM), linux.NLM_F_REQUEST | linux.NLM_F_ACK, seq, sock.port_id, data) catch |err| return netlinkError(err);
            nl.sendKernel(&sock, request.bytes(), @min(try self.remainingMs(timer), 2000)) catch |err| return netlinkError(err);
            var found = false;
            var scratch: [8192]u8 align(4) = undefined;
            // Why: A get without NLM_F_DUMP answers with a NEWSETELEM message then the ack, or ENOENT alone (nf_tables_api.c).
            for (0..4) |_| {
                sock.setRecvTimeout(try self.remainingMs(timer)) catch |err| return netlinkError(err);
                var messages = nl.StrictMessages{ .bytes = nl.recvKernel(&sock, &scratch) catch |err| return netlinkError(err) };
                while (messages.next() catch return error.Incomplete) |item| {
                    if (item.hdr.seq != seq or (item.hdr.pid != 0 and item.hdr.pid != sock.port_id)) return error.UnknownState;
                    const kind = @backingInt(item.hdr.type);
                    if (kind == nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, nft.NFT_MSG.NEWSETELEM)) {
                        found = true;
                        continue;
                    }
                    // Why: Type 2 is NLMSG_ERROR (include/uapi/linux/netlink.h); a zero code is the acknowledgement.
                    if (kind != 2) return error.UnknownState;
                    const code = nl.parseNlmsgerr(item.payload) catch return error.Incomplete;
                    if (code == 0) return found;
                    return switch (nl.errnoToError(code)) {
                        error.NotFound => false,
                        else => |err| netlinkError(err),
                    };
                }
            }
            return error.Incomplete;
        }
        // Does:  Dumps the marker set, which holds one 16-byte element at rest, and says what it holds.
        pub fn standingMarkerNft(self: *Inspector, timer: *shared.clock.Timer) Error!standing.Marker {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var sock = nl.NetlinkSocket.init(linux.NETLINK.NETFILTER) catch |err| return netlinkError(err);
            defer sock.close();
            var query_buf: [256]u8 = undefined;
            const query = nft.buildSetQueryPayload(&query_buf, name, standing.sets[standing.marker_set].nft) catch |err| return netlinkError(err);
            var elements = try dump(self, &sock, nft.NFT_MSG.GETSETELEM, nft.NFT_MSG.NEWSETELEM, query, timer, 0);
            defer elements.deinit();
            var found: standing.Marker = .empty;
            for (elements.values.items) |payload| {
                const a = try payloadAttrs(payload, &.{ 1, 2, 3 });
                var items = nl.Attributes{ .bytes = try a.get(3) };
                while (items.next() catch return error.Incomplete) |item| {
                    if (item.kind != 1 or (item.flags & 0x4000) != 0) return error.UnknownState;
                    const element = try AttrMap.parse(item.value, &.{ 1, 3, 4, 5, 8 });
                    const key = try AttrMap.parse(try element.get(1), &.{1});
                    const bytes = try key.get(1);
                    if (bytes.len != 16) return error.UnknownState;
                    found = if (found == .empty) .{ .one = bytes[0..16].* } else .several;
                }
            }
            return found;
        }
        const standing_messages = standing.sets.len + 1 + standing.rules.len + 1;
        fn addStandingSet(batch: *nl.Batch, sock: *nl.NetlinkSocket, name: []const u8, index: usize, related: []u32, count: *usize) Error!void {
            var payload: [256]u8 align(4) = undefined;
            const set = standing.sets[index];
            const key_type = if (set.v6) nft.NFT_TYPE.IPV6_ADDR else nft.NFT_TYPE.IPV4_ADDR;
            // Why: Set ids name a set inside one batch; the active sets of a new table take 1 and 2.
            const data = nft.buildStandingSetPayload(&payload, name, set.nft, @intCast(3 + index), key_type, if (set.v6) 16 else 4, set.kind == .range) catch |err| return netlinkError(err);
            try addChange(batch, sock, nft.NFT_MSG.NEWSET, 0, data, related, count);
        }
        // Does:  Adds the eleven sets, the chain, its ten rules in their order and the jump after the active drop rules of the ban chain.
        fn addStanding(batch: *nl.Batch, sock: *nl.NetlinkSocket, name: []const u8, layout: Layout, related: []u32, count: *usize) Error!void {
            var payload: [1024]u8 align(4) = undefined;
            for (0..standing.sets.len) |index| try addStandingSet(batch, sock, name, index, related, count);
            try addChange(batch, sock, nft.NFT_MSG.NEWCHAIN, 0, nft.buildRegularChainPayload(&payload, name, standing.nft_chain) catch |err| return netlinkError(err), related, count);
            for (standing.rules) |rule| {
                const set = standing.sets[rule.set];
                const data = nft.buildLookupRulePayload(
                    &payload,
                    nl.NFPROTO.INET,
                    name,
                    standing.nft_chain,
                    set.nft,
                    if (set.v6) nl.NFPROTO.IPV6 else nl.NFPROTO.IPV4,
                    if (set.v6) nft.IPV6_SADDR_OFFSET else nft.IPV4_SADDR_OFFSET,
                    if (set.v6) nft.IPV6_SADDR_LEN else nft.IPV4_SADDR_LEN,
                    if (rule.verdict == .drop) nft.NF_VERDICT.DROP else nft.NF_VERDICT.RETURN,
                ) catch |err| return netlinkError(err);
                try addChange(batch, sock, nft.NFT_MSG.NEWRULE, append, data, related, count);
            }
            const jump = layouts.buildRule(&payload, name, layouts.banChain(layout), .standing) catch |err| return netlinkError(err);
            try addChange(batch, sock, nft.NFT_MSG.NEWRULE, rulePlace(.standing), jump, related, count);
        }
        fn chainPayload(buf: []u8, name: []const u8, chain: layouts.Chain) Error![]const u8 {
            const hook = chain.hook orelse return nft.buildRegularChainPayload(buf, name, chain.name) catch |err| netlinkError(err);
            // Why: Policy 1 is NF_ACCEPT (include/uapi/linux/netfilter.h).
            return nft.buildChainPayload(buf, nl.NFPROTO.INET, name, chain.name, hook.number, hook.priority, "filter", 1) catch |err| netlinkError(err);
        }
        // Why: Without the append flag a rule goes to the head, so a table changed back lists its drops in the order a new one has.
        fn rulePlace(rule: layouts.Rule) u16 {
            return switch (rule) {
                .drop_ipv4, .drop_ipv6 => 0,
                .standing, .banned, .redirected => append,
            };
        }
        // Why: 0x800 is NLM_F_APPEND (include/uapi/linux/netlink.h); without it a new rule goes to the head of its chain.
        const append: u16 = 0x800;
        fn addChange(batch: *nl.Batch, sock: *nl.NetlinkSocket, kind: u16, flags: u16, payload: []const u8, related: []u32, count: *usize) Error!void {
            related[count.*] = sock.nextSeq();
            batch.add(
                nl.nfnlMsgType(nl.NFNL.SUBSYS_NFTABLES, kind),
                linux.NLM_F_REQUEST | linux.NLM_F_ACK | linux.NLM_F_CREATE | linux.NLM_F_EXCL | flags,
                related[count.*],
                sock.port_id,
                payload,
            ) catch |err| return netlinkError(err);
            count.* += 1;
        }
        fn sendChange(self: *Inspector, sock: *nl.NetlinkSocket, batch: *nl.Batch, related: []u32, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            const last = related.len - 1;
            related[last] = sock.nextSeq();
            const bytes = batch.commit(related[last], sock.port_id, nl.NFNL.SUBSYS_NFTABLES) catch |err| return netlinkError(err);
            const send_timeout = try self.remainingMs(timer);
            progress.requested = true;
            nl.sendKernel(sock, bytes, send_timeout) catch |err| return netlinkError(err);
            nl.receiveAcknowledgments(sock, related[last..], related, try self.remainingMs(timer)) catch |err| return netlinkError(err);
        }
    };
}
