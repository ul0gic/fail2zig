// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Changes this installation's iptables, ip6tables and ipset state through their tools, routes exact changes, probes standing sets.
// Holds: A mutating tool command that prints anything to stdout fails as UnknownState and is not counted as a mutation.

const std = @import("std");
const shared = @import("shared");
const mem = @import("std").mem;
const ClockSample = @import("inspection.zig").ClockSample;
const DispatchToken = @import("inspection.zig").DispatchToken;
const Entry = @import("inspection.zig").Entry;
const Error = @import("inspection.zig").Error;
const MutationProgress = @import("inspection.zig").MutationProgress;
const ScopedRuleMetadata = @import("inspection.zig").ScopedRuleMetadata;
const Snapshot = @import("inspection.zig").Snapshot;
const legacyAddress = @import("inspection.zig").legacyAddress;
const max_inventory_entries = @import("inspection.zig").max_inventory_entries;
const scoped_comment_bytes = @import("inspection.zig").scoped_comment_bytes;
const findEntry = @import("inspection_entries.zig").findEntry;
const leaseDeadline = @import("inspection_entries.zig").leaseDeadline;
const timingTransport = @import("inspection_entries.zig").timingTransport;
const FixedScopedOperation = @import("inspection_tool_read.zig").FixedScopedOperation;
const FixedScopedVariants = @import("inspection_tool_read.zig").FixedScopedVariants;
const Tokens = @import("inspection_tool_read.zig").Tokens;
const buildFixedScopedArgv = @import("inspection_tool_read.zig").buildFixedScopedArgv;
const fixedScopedMetadata = @import("inspection_tool_read.zig").fixedScopedMetadata;
const setName = @import("inspection_tool_read.zig").setName;
const parseMarkerSave = @import("inspection_tool_read.zig").parseMarkerSave;
const standing = @import("standing.zig");
const command = @import("command.zig");
const ban_scope = @import("../ban/scope.zig");
const Token = @import("../ban/marker.zig").Token;

// Does:  The marker token as the IPv6 address the inet6 marker set holds.
fn tokenAddress(token: Token) shared.IpAddress {
    return .{ .ipv6 = mem.readInt(u128, &token, .big) };
}

pub fn Methods(comptime Inspector: type) type {
    return struct {
        pub const restore_line_bytes: usize = 128;
        // Why: iptables-nft sends one netlink batch per COMMIT; on 1.8.11 a 768-rule COMMIT failed with "Message too long" and 512 passed.
        pub const iptables_rules_per_commit: usize = 256;
        pub fn installIpset(self: *Inspector, tokens: []const DispatchToken, clock: ClockSample, elapsed: *shared.clock.Timer, timer: *shared.clock.Timer, progress: *MutationProgress) Error!usize {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const input = self.allocator.alloc(u8, tokens.len * restore_line_bytes) catch return error.OutOfMemory;
            defer self.allocator.free(input);
            var stream = std.Io.Writer.fixed(input);
            const now = try self.clockAt(clock, elapsed);
            for (tokens) |token| {
                const address = try legacyAddress(token.scope);
                var set_buf: [31]u8 = undefined;
                const set = try setName(name, address == .ipv6, &set_buf);
                const units = try self.kernelUnits(token.operation, timingTransport(.ipset, token.scope), now);
                stream.print("add {s} {f} timeout {d} -exist\n", .{ set, address, units }) catch return error.LimitExceeded;
            }
            try self.restore(&.{ self.ipset_path, "restore" }, stream.buffered(), timer, progress);
            return tokens.len;
        }
        pub fn installIptables(self: *Inspector, tokens: []const DispatchToken, baseline: *const Snapshot, timer: *shared.clock.Timer, progress: *MutationProgress) Error!usize {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const input = self.allocator.alloc(u8, tokens.len * restore_line_bytes + restore_line_bytes) catch return error.OutOfMemory;
            defer self.allocator.free(input);
            for ([_]bool{ false, true }) |v6| {
                var stream = std.Io.Writer.fixed(input);
                const writer = &stream;
                var rules: usize = 0;
                for (tokens) |token| {
                    const address = try legacyAddress(token.scope);
                    if ((address == .ipv6) != v6) continue;
                    if (try findEntry(baseline.entries, token.scope, token.effect_id) != null) continue;
                    if (rules % iptables_rules_per_commit == 0) writer.writeAll(if (rules == 0) "*filter\n" else "COMMIT\n*filter\n") catch return error.LimitExceeded;
                    writer.print("-I {s} 1 -s {f} -j DROP\n", .{ name, address }) catch return error.LimitExceeded;
                    rules += 1;
                }
                if (rules == 0) continue;
                writer.writeAll("COMMIT\n") catch return error.LimitExceeded;
                // Why: Without --noflush, iptables-restore deletes every existing rule in the filter table first (iptables-restore(8)).
                try self.restore(&.{ if (v6) self.ip6tables_restore_path else self.iptables_restore_path, "--wait=1", "--noflush" }, stream.buffered(), timer, progress);
            }
            return tokens.len;
        }
        pub fn restore(self: *Inspector, argv: []const []const u8, input: []const u8, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            const result = try self.runTool(argv, input, timer, progress);
            defer result.deinit(self.allocator);
            if (result.stdout.len != 0) return error.UnknownState;
            try self.afterMutation(1);
        }
        pub fn mutateExact(self: *Inspector, token: DispatchToken, existing: ?Entry, units: u64, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            if (self.installation.transport == .nftables) {
                try self.mutateNft(token, name, existing != null, units, timer, progress);
                try self.afterMutation(1);
                return;
            }
            if (token.legacy_full_prefix) return self.mutateFixedScoped(token, name, timer, progress);
            const scoped_address = legacyAddress(token.scope) catch return self.mutateFixedScoped(token, name, timer, progress);
            var address_buf: [64]u8 = undefined;
            const address = std.fmt.bufPrint(&address_buf, "{f}", .{scoped_address}) catch return error.UnsupportedScope;
            var count: usize = 0;
            if (self.installation.transport == .ipset) {
                var set_buf: [31]u8 = undefined;
                const set = try setName(name, scoped_address == .ipv6, &set_buf);
                if (token.operation == .ensure_absent) {
                    // Why: With -exist, ipset del ignores an element that is already gone instead of failing (ipset(8)).
                    try self.mutateCommand(&.{ self.ipset_path, "del", set, address, "-exist" }, timer, &count, progress);
                } else {
                    var timeout_buf: [24]u8 = undefined;
                    const timeout = std.fmt.bufPrint(&timeout_buf, "{d}", .{units}) catch return error.UnsupportedDeadline;
                    try self.mutateCommand(&.{ self.ipset_path, "add", set, address, "timeout", timeout, "-exist" }, timer, &count, progress);
                }
            } else {
                const binary = if (scoped_address == .ipv4) self.iptables_path else self.ip6tables_path;
                if (token.operation == .ensure_absent) try self.mutateCommand(&.{ binary, "-w", "1", "-D", name, "-s", address, "-j", "DROP" }, timer, &count, progress) else try self.mutateCommand(
                    &.{ binary, "-w", "1", "-I", name, "1", "-s", address, "-j", "DROP" },
                    timer,
                    &count,
                    progress,
                );
            }
        }
        pub fn mutateFixedScoped(self: *Inspector, token: DispatchToken, name: []const u8, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            const v6 = !token.scope.ipv4();
            const binary = if (v6) self.ip6tables_path else self.iptables_path;
            const installed = try self.listFixedScoped(token, name, binary, v6, timer);
            var metadata = ScopedRuleMetadata{ .effect_id = token.effect_id, .deadline_us = null, .scope = token.scope, .legacy_full_prefix = token.legacy_full_prefix };
            var mutations: usize = 0;
            if (token.operation == .ensure_present) {
                metadata.deadline_us = leaseDeadline(token.operation.ensure_present);
                if (installed.count(metadata.deadline_us) == 0) try self.runFixedScoped(binary, name, metadata, .insert, timer, &mutations, progress);
            }
            for (installed.variants[0..installed.len]) |variant| {
                const kept: u16 = @intFromBool(token.operation == .ensure_present and variant.deadline_us == leaseDeadline(token.operation.ensure_present));
                metadata.deadline_us = variant.deadline_us;
                for (kept..variant.count) |_| try self.runFixedScoped(binary, name, metadata, .delete, timer, &mutations, progress);
            }
            if (mutations == 0) return error.Changed;
        }
        pub fn runFixedScoped(self: *Inspector, binary: []const u8, chain: []const u8, metadata: ScopedRuleMetadata, operation: FixedScopedOperation, timer: *shared.clock.Timer, mutations: *usize, progress: *MutationProgress) Error!void {
            var argv: [24][]const u8 = undefined;
            var subject_buf: [64]u8 = undefined;
            var comment_buf: [scoped_comment_bytes]u8 = undefined;
            try self.mutateCommand(try buildFixedScopedArgv(&argv, &subject_buf, &comment_buf, binary, chain, metadata, operation), timer, mutations, progress);
        }
        pub fn listFixedScoped(self: *Inspector, token: DispatchToken, name: []const u8, binary: []const u8, v6: bool, timer: *shared.clock.Timer) Error!FixedScopedVariants {
            const result = try self.run(&.{ binary, "-w", "1", "-S" }, timer);
            defer result.deinit(self.allocator);
            if (result.stdout.len == 0 or result.stdout[result.stdout.len - 1] != '\n') return error.Incomplete;
            var found = FixedScopedVariants{};
            var lines = mem.splitScalar(u8, result.stdout, '\n');
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                const t = try Tokens.parse(line);
                if (t.count < 2) return error.UnknownState;
                if (!mem.eql(u8, t.values[0], "-A") or !mem.eql(u8, t.values[1], name)) continue;
                const metadata = (try fixedScopedMetadata(t, name, v6)) orelse continue;
                if (!mem.eql(u8, &metadata.effect_id, &token.effect_id)) continue;
                if (!std.meta.eql(metadata.scope, token.scope)) return error.ForeignState;
                found.note(metadata.deadline_us);
            }
            return found;
        }
        pub fn mutateCommand(self: *Inspector, argv: []const []const u8, timer: *shared.clock.Timer, count: *usize, progress: *MutationProgress) Error!void {
            const result = try self.runTracked(argv, timer, progress);
            defer result.deinit(self.allocator);
            if (result.stdout.len != 0) return error.UnknownState;
            count.* += 1;
            try self.afterMutation(count.*);
        }
        pub fn createInstallation(self: *Inspector, standing_seen: u32, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var marker_buf: [44]u8 = undefined;
            const marker = self.installation.marker(&marker_buf);
            if (self.installation.transport == .nftables) {
                try self.createNft(name, marker, timer, progress);
                try self.afterMutation(1);
                return;
            }
            var mutations: usize = 0;
            for ([_][]const u8{ self.iptables_path, self.ip6tables_path }, 0..) |binary, index| {
                try self.mutateCommand(&.{ binary, "-w", "1", "-N", name }, timer, &mutations, progress);
                // Why: parseIptables reads the chain as owned only when it holds this marked RETURN rule.
                try self.mutateCommand(&.{ binary, "-w", "1", "-A", name, "-m", "comment", "--comment", marker, "-j", "RETURN" }, timer, &mutations, progress);
                if (self.installation.transport == .ipset) {
                    var set_buf: [31]u8 = undefined;
                    const set = try setName(name, index == 1, &set_buf);
                    // Why: maxelem equals max_inventory_entries, the most entries a readback accepts.
                    try self.mutateCommand(
                        &.{ self.ipset_path, "create", set, "hash:ip", "family", if (index == 0) "inet" else "inet6", "timeout", "0", "maxelem", std.fmt.comptimePrint("{d}", .{max_inventory_entries}) },
                        timer,
                        &mutations,
                        progress,
                    );
                    try self.mutateCommand(&.{ binary, "-w", "1", "-I", name, "1", "-m", "set", "--match-set", set, "src", "-j", "DROP" }, timer, &mutations, progress);
                }
                try self.mutateCommand(&.{ binary, "-w", "1", "-I", "INPUT", "1", "-m", "comment", "--comment", marker, "-j", name }, timer, &mutations, progress);
            }
            if (self.standing_available) try self.createStandingTools(standing_seen, timer, progress);
        }
        // Does:  Creates the standing objects a readback did not see: marker set, content sets, each chain and its rules, then the jumps.
        // Holds: No jump exists until every set, chain and rule does, and a chain is emptied and refilled only while no jump reaches it.
        pub fn createStandingTools(self: *Inspector, seen: u32, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var chain_buf: [28]u8 = undefined;
            const chain = standing.toolChain(name, &chain_buf);
            var mutations: usize = 0;
            for (standing.sets, 0..) |set, index| {
                if (seen & (@as(u32, 1) << @intCast(index)) != 0) continue;
                var set_buf: [31]u8 = undefined;
                const set_name = try standing.ipsetName(name, set, &set_buf);
                const kind = if (set.kind == .range) "hash:net" else "hash:ip";
                try self.mutateCommand(&.{ self.ipset_path, "create", set_name, kind, "family", if (set.v6) "inet6" else "inet", "maxelem", standing.ipset_maxelem }, timer, &mutations, progress);
            }
            for ([_]bool{ false, true }) |v6| {
                const binary = if (v6) self.ip6tables_path else self.iptables_path;
                const family_rules = standing.ruleBits(v6);
                if (seen & standing.chainBit(v6) != 0 and seen & family_rules == family_rules) continue;
                if (seen & standing.chainBit(v6) == 0)
                    try self.mutateCommand(&.{ binary, "-w", "1", "-N", chain }, timer, &mutations, progress)
                else
                    try self.mutateCommand(&.{ binary, "-w", "1", "-F", chain }, timer, &mutations, progress);
                for (standing.rules) |rule| {
                    const set = standing.sets[rule.set];
                    if (set.v6 != v6) continue;
                    var set_buf: [31]u8 = undefined;
                    const set_name = try standing.ipsetName(name, set, &set_buf);
                    const verdict = if (rule.verdict == .drop) "DROP" else "RETURN";
                    try self.mutateCommand(&.{ binary, "-w", "1", "-A", chain, "-m", "set", "--match-set", set_name, "src", "-j", verdict }, timer, &mutations, progress);
                }
            }
            for ([_]bool{ false, true }) |v6| {
                if (seen & standing.jumpBit(v6) != 0) continue;
                const binary = if (v6) self.ip6tables_path else self.iptables_path;
                const listed = try self.run(&.{ binary, "-w", "1", "-S", name }, timer);
                defer listed.deinit(self.allocator);
                // Why: The ownership marker is the chain's last rule, so inserting at its position puts the jump directly before it.
                const marker_position = mem.count(u8, listed.stdout, "\n-A ");
                if (marker_position == 0) return error.ForeignState;
                var position_buf: [12]u8 = undefined;
                const position = std.fmt.bufPrint(&position_buf, "{d}", .{marker_position}) catch return error.LimitExceeded;
                try self.mutateCommand(&.{ binary, "-w", "1", "-I", name, position, "-j", chain }, timer, &mutations, progress);
            }
        }
        // Does:  Sends one standing batch as one ipset restore: the strict delete of the current token, the change, the next token.
        // Holds: A stop at the token's delete fails as ForeignState with no change; a stop after it fails as Incomplete.
        pub fn standingBatchTools(self: *Inspector, change: standing.Change, current: ?Token, next: Token, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            const input = self.allocator.alloc(u8, (change.elements.len + 3) * restore_line_bytes) catch return error.OutOfMemory;
            defer self.allocator.free(input);
            var stream = std.Io.Writer.fixed(input);
            var marker_buf: [31]u8 = undefined;
            const marker_name = try standing.ipsetName(name, standing.sets[standing.marker_set], &marker_buf);
            // Why: ipset restore stops at the first line that fails, and a del of an absent element fails without -exist (ipset(8)).
            if (current) |token| {
                stream.print("del {s} {f}\n", .{ marker_name, tokenAddress(token) }) catch return error.LimitExceeded;
            } else stream.print("flush {s}\n", .{marker_name}) catch return error.LimitExceeded;
            var set_buf: [31]u8 = undefined;
            const set_name = try standing.ipsetName(name, standing.sets[change.set], &set_buf);
            switch (change.op) {
                .none => {},
                .flush => stream.print("flush {s}\n", .{set_name}) catch return error.LimitExceeded,
                .add, .delete => for (change.elements) |scope| {
                    const verb = if (change.op == .add) "add" else "del";
                    const address = scope.address();
                    const host = scope.set == .ipv4_host or scope.set == .ipv6_host;
                    if (host) {
                        stream.print("{s} {s} {f} -exist\n", .{ verb, set_name, address }) catch return error.LimitExceeded;
                    } else stream.print("{s} {s} {f}/{d} -exist\n", .{ verb, set_name, address, scope.prefix }) catch return error.LimitExceeded;
                },
            }
            stream.print("add {s} {f}\n", .{ marker_name, tokenAddress(next) }) catch return error.LimitExceeded;
            self.restore(&.{ self.ipset_path, "restore" }, stream.buffered(), timer, progress) catch |err| {
                // Why: Line 1 is the token's strict delete, so a stop there changed nothing; a later stop left the marker set without it.
                if (err == error.UnknownState) if (self.tool_failed_line) |line| return if (line == 1) error.ForeignState else error.Incomplete;
                return err;
            };
        }
        // Does:  Tests one entry of a standing set with ipset test; true when it is in the set, false when ipset reports it is not.
        pub fn standingHoldsTools(self: *Inspector, set: standing.Set, element: ban_scope.Scope, timer: *shared.clock.Timer) Error!bool {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var set_buf: [31]u8 = undefined;
            const set_name = try standing.ipsetName(name, set, &set_buf);
            var entry_buf: [64]u8 = undefined;
            const address = element.address();
            const host = element.set == .ipv4_host or element.set == .ipv6_host;
            const entry = (if (host) std.fmt.bufPrint(&entry_buf, "{f}", .{address}) else std.fmt.bufPrint(&entry_buf, "{f}/{d}", .{ address, element.prefix })) catch return error.UnsupportedScope;
            const argv = [_][]const u8{ self.ipset_path, "test", set_name, entry };
            std.Io.Dir.accessAbsolute(shared.runtime.io(), argv[0], .{}) catch return error.ToolUnavailable;
            const result = command.runBounded(self.allocator, &argv, @min(try self.remainingMs(timer), 2000), 4096, 4096) catch |err| return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.PermissionDenied => error.PermissionDenied,
                error.Timeout => error.Timeout,
                error.OutputLimit => error.LimitExceeded,
                error.SpawnFailed => error.ToolUnavailable,
                else => error.SystemError,
            };
            defer result.deinit(self.allocator);
            if (result.code == 0) return true;
            // Why: ipset test fails for a missing entry and for an error; only a missing one prints "is NOT in set" (ipset lib/session.c).
            if (mem.indexOf(u8, result.stderr, " is NOT in set ") != null) return false;
            return error.UnknownState;
        }
        // Does:  Saves the marker set alone, never every set, and says what it holds.
        pub fn standingMarkerTools(self: *Inspector, timer: *shared.clock.Timer) Error!standing.Marker {
            var name_buf: [28]u8 = undefined;
            const name = self.installation.name(&name_buf);
            var marker_buf: [31]u8 = undefined;
            const marker_name = try standing.ipsetName(name, standing.sets[standing.marker_set], &marker_buf);
            const result = try self.run(&.{ self.ipset_path, "save", marker_name }, timer);
            defer result.deinit(self.allocator);
            return parseMarkerSave(result.stdout, marker_name);
        }
        // Does:  Adds the standing objects the readback did not see; on nftables that is all of them in one batch.
        pub fn createStanding(self: *Inspector, seen: u32, timer: *shared.clock.Timer, progress: *MutationProgress) Error!void {
            if (self.installation.transport != .nftables) return self.createStandingTools(seen, timer, progress);
            var name_buf: [28]u8 = undefined;
            try self.createStandingNft(self.installation.name(&name_buf), timer, progress);
            try self.afterMutation(1);
        }
    };
}
