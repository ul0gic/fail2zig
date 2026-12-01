// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Verifies effect recovery on an existing state file and kernel firewall, including restoration of a previously confirmed batch.
// Holds: It refuses to run unless F2Z_NATIVE_PARENT_NETNS names a namespace other than the current network namespace.

const std = @import("std");
const shared = @import("shared");
const sys = @import("shared").sys;
const engine = @import("engine_test");
const effects = engine.core.native_effect;
const Store = engine.core.record_store.Store;
const inspection = engine.firewall.inspection;

pub fn main(init: std.process.Init) !void {
    shared.runtime.set(init.io);
    const allocator = std.heap.page_allocator;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 3) return error.InvalidArguments;
    const legacy = std.mem.eql(u8, args[1], "legacy");
    const runtime_mode = std.meta.stringToEnum(RuntimeMode, args[1]);
    const rollback = std.mem.eql(u8, args[1], "rollback");
    if (!legacy and runtime_mode == null and !rollback and !std.mem.eql(u8, args[1], "reject")) return error.InvalidArguments;
    var ns: [std.fs.max_path_bytes]u8 = undefined;
    const parent_ns = sys.getenv("F2Z_NATIVE_PARENT_NETNS") orelse return error.NamespaceRequired;
    if (std.mem.eql(u8, ns[0..try std.Io.Dir.readLinkAbsolute(init.io, "/proc/self/ns/net", &ns)], parent_ns)) return error.NamespaceRequired;
    var store = try Store.openExisting(allocator, args[2]);
    defer store.close();
    if (runtime_mode) |mode| {
        if (mode != .drift) {
            store.runtime_path = args[2];
            try store.configureRuntimeLimits();
        }
        return verifyRuntime(&store, mode);
    }
    if (rollback) return verifyRepairRollback(&store);
    const installation = try store.readInstallation() orelse return error.MissingInstallation;
    var entries: [effects.max_page]effects.Entry = undefined;
    const page = try store.effectPage(null, null, &entries);
    if (page.count == 0) return error.EmptyFixture;
    var entry = for (entries[0..page.count]) |candidate| {
        if (candidate.desired != .absent) break candidate;
    } else return error.MissingLiveOwner;
    if (!legacy) try verifyOwnerRefusals(&store, entry);
    var inspector = try inspection.Inspector.open(allocator, .{ .id = installation.id, .transport = .nftables }, .{});
    defer inspector.close();
    var admitted = try inspector.admitInstallation(.{ .installation = inspector.installation, .intent_id = entry.intent_id, .revision = entry.revision });
    defer admitted.deinit();
    if (admitted != .installed or admitted.installed.snapshot.state != .owned or admitted.installed.snapshot.entries.len != 0) return error.ExpectedEmptyOwnedFirewall;
    const observed = shared.clock.microTimestamp();
    const fingerprint = admitted.installed.snapshot.fingerprint;
    // Why: The release intents must be created at a later microsecond than the observation, so the observation is stale when settled.
    shared.clock.sleep(std.time.ns_per_ms);
    var owners: [effects.max_page]effects.Owner = undefined;
    const count = try store.effectOwners(entry.scope_key, entry.revision, &owners);
    var released: usize = 0;
    for (owners[0..count]) |owner| {
        if (owner.lease == .absent) continue;
        const now = shared.clock.microTimestamp();
        entry = try store.transitionOwner(.{
            .scope = entry.scope.canonical,
            .jail = owner.jail.slice(),
            .current_generation = owner.generation,
            .next_generation = owner.generation,
            .expected_owner_revision = owner.revision,
            .transition_id = effects.hashParts("effect-recovery-verifier-release", &.{ &entry.intent_id, owner.jail.slice() }),
            .mode = .release,
            .occurred_us = now,
        }, .{ .prepared_us = now });
        released += 1;
    }
    if (entry.desired != .absent or entry.status != .pending or observed >= entry.intent_us) return error.ExpectedNewPendingAbsence;
    const outcome = store.settleOutcome(entry.token(), observed, .{
        .installation = installation.id,
        .scope_key = entry.scope_key,
        .fingerprint = fingerprint,
        .observed_us = observed,
        .qualification = .complete_owned,
        .state = .absent,
    }, .{ .prepared_us = shared.clock.microTimestamp() });
    if (legacy) {
        if (try outcome != .verified) return error.ExpectedLegacySettlement;
        if (store.readEffect(entry.scope_key, installation)) |_| return error.ExpectedInvalidStoredEvidence else |failure| {
            if (failure != error.InvalidEffect) return failure;
        }
    } else {
        if (outcome) |_| return error.StaleEvidenceWasCommitted else |failure| {
            if (failure != error.InvalidEffect) return failure;
        }
        const unchanged = try store.readEffect(entry.scope_key, installation) orelse return error.MissingEffect;
        if (!std.meta.eql(entry, unchanged)) return error.RollbackChangedEffect;
        var row = try store.statement("SELECT dispatch_us,observed_us,fingerprint,(SELECT count(*) FROM effect_observations WHERE intent_id=?1) FROM effect_intents WHERE intent_id=?1;");
        defer row.deinit();
        try row.blob(1, &entry.intent_id);
        if (!try row.row() or try row.optionalSigned(0) != null or try row.optionalSigned(1) != null or store.api.column_type(row.ptr, 2) != 5 or try row.signed(3) != 0) return error.RollbackLeftEvidence;
    }
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &.{});
    try std.json.Stringify.value(.{ .mode = args[1], .released_owners = released, .scope_key = .{ .data = @as([]const u8, &entry.scope_key) }, .intent_id = .{ .data = @as([]const u8, &entry.intent_id) }, .observation_us = observed, .created_us = entry.intent_us, .result = if (legacy) "invalid evidence committed by legacy writer" else "writer rejected stale evidence transactionally" }, .{}, &stdout.interface);
    try stdout.interface.writeByte('\n');
}

const HeldClock = struct {
    now: i64,
    fn read(context: ?*anyopaque) i64 {
        const self: *HeldClock = @ptrCast(@alignCast(context.?));
        return self.now;
    }
};

const RuntimeMode = enum { drift, batch, expiry };

fn verifyRuntime(store: *Store, mode: RuntimeMode) !void {
    if (comptime @hasDecl(engine, "native_effect_runtime")) {
        const runtime = engine.native_effect_runtime;
        const Name = engine.core.native_detection_record.Name;
        var names: [64]Name = undefined;
        var bindings: [64]runtime.Binding = undefined;
        var count: usize = 0;
        {
            var row = try store.statement("SELECT jail,generation FROM retry_policies ORDER BY jail;");
            defer row.deinit();
            while (try row.row()) {
                if (count == bindings.len) return error.FixtureCapacity;
                names[count] = try Name.init(try row.boundedBytes(0, 64));
                bindings[count] = .{ .jail = names[count].slice(), .generation = try Store.effectBlob(&row, 1, 32) };
                count += 1;
            }
        }
        const installation = try store.readInstallation() orelse return error.MissingInstallation;
        var manager = try runtime.Manager.create(std.heap.page_allocator, store, installation);
        defer manager.destroy();
        try manager.inspector.subscribe();
        manager.events_subscribed = manager.inspector.subscribed();
        manager.verify_interval_ns = 60 * std.time.ns_per_s;
        switch (mode) {
            .batch => return verifyBatch(store, manager, bindings[0..count]),
            .expiry => return verifyExpiry(store, manager, bindings[0..count]),
            .drift => {},
        }
        try advance(manager, bindings[0..count], 10);
        if (!manager.events_subscribed or !manager.events_healthy) return error.EventSubscriptionRequired;
        const held = manager.inventory orelse return error.MissingInventory;
        const entry = for (manager.live[0..manager.count]) |candidate| {
            if (candidate.desired == .permanent) break candidate;
        } else return error.MissingPermanentOwner;
        var row = try store.statement("SELECT observed_us FROM effect_intents WHERE intent_id=?1;");
        defer row.deinit();
        try row.blob(1, &entry.intent_id);
        if (!try row.row()) return error.MissingEffect;
        const observed = try row.signed(0);
        var stdout = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
        try stdout.interface.print("cached_end_us={d} accepted_us={d} acknowledged_batches={d}\n", .{ held.end_us, observed, manager.counters.acknowledged_batches });
        if (held.end_us >= observed) return error.CachedEvidenceBranchNotReached;
        var inspector = try inspection.Inspector.open(std.heap.page_allocator, manager.inspector.installation, .{});
        defer inspector.close();
        var removed = try inspector.applyExact(.{ .installation = inspector.installation, .effect_id = entry.scope_key, .aggregate_revision = entry.revision, .scope = entry.scope.canonical, .operation = .ensure_absent }, .{ .wall_us = shared.clock.microTimestamp() });
        defer removed.deinit();
        if (removed != .verified or !removed.verified.changed) return error.ExpectedExternalRemoval;
        shared.clock.sleep(2 * std.time.ns_per_ms);
        try advance(manager, bindings[0..count], 10);
        if (!manager.appliedKey(entry.scope_key, shared.clock.microTimestamp())) return error.ProtectionNotRestored;
        var restored = try inspector.inspect();
        defer restored.deinit();
        if (try restored.find(entry.scope.canonical) == null) return error.KernelBanNotRestored;
        try stdout.interface.print("restored=true full_readbacks={d} events_applied={d}\n", .{ manager.counters.full_readbacks, manager.counters.events_applied });
        var clock = HeldClock{ .now = manager.last_wall_us - 1 };
        manager.wall = HeldClock.read;
        manager.wall_context = &clock;
        const slice = manager.runSlice(bindings[0..count], .{ .max_steps = 32 }, null);
        if (slice.outcome != .fatal or slice.outcome.fatal != error.EffectClockReversed) return error.ExpectedClockRegressionRefusal;
        try stdout.interface.writeAll("clock_regression_refused=true\n");
    } else return error.RuntimeApiUnavailable;
}

fn verifyBatch(store: *Store, manager: anytype, bindings: anytype) !void {
    const expected = try store.integer("SELECT count(*) FROM native_effects WHERE lease_kind<>0;");
    const confirmed = try store.integer(
        "SELECT count(*) FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id " ++
            "WHERE e.lease_kind<>0 AND i.status=3 AND EXISTS " ++
            "(SELECT 1 FROM confirmation_markers m JOIN effect_owners o USING(scope_key,jail,decision_id) WHERE m.scope_key=e.scope_key AND o.lease_kind<>0);",
    );
    if (expected - 1 <= Store.attribution_batch or confirmed != expected) return error.ExpectedPreviouslyConfirmedBatch;
    try manager.admit();
    {
        var empty = try manager.inspector.inspect();
        defer empty.deinit();
        if (empty.state != .owned or empty.entries.len != 0) return error.ExpectedEmptyOwnedFirewall;
    }
    // Why: Keeping one interior host in the kernel makes the acknowledged indices skip a live entry.
    const kept_key = blk: {
        var row = try store.statement("SELECT scope_key FROM native_effects WHERE lease_kind<>0 ORDER BY scope_key LIMIT 1 OFFSET 32;");
        defer row.deinit();
        if (!try row.row()) return error.MissingEffect;
        break :blk try Store.effectBlob(&row, 0, 32);
    };
    {
        const kept = try store.readEffect(kept_key, manager.installation) orelse return error.MissingEffect;
        var result = try manager.inspector.applyExact(manager.token(kept, kept.desired), .{ .wall_us = shared.clock.microTimestamp() });
        defer result.deinit();
        if (result != .verified or !result.verified.changed) return error.ExpectedOneInstalledHost;
    }
    const started = shared.clock.microTimestamp();
    const revision = try store.integer("SELECT revision FROM effect_clock WHERE singleton=1;");
    try advance(manager, bindings, 180);
    if (manager.counters.acknowledged_batches == 0) return error.ExpectedAcknowledgedBatch;
    const revisions = try store.integer("SELECT revision FROM effect_clock WHERE singleton=1;") - revision;
    var kernel = try manager.inspector.inspect();
    defer kernel.deinit();
    if (kernel.state != .owned or kernel.entries.len != @as(usize, @intCast(expected))) return error.KernelBatchIncomplete;
    const now = shared.clock.microTimestamp();
    for (manager.live[0..manager.count]) |entry| {
        if (entry.desired == .absent) continue;
        if (!entry.desired.live(now) or entry.status != .applied or try kernel.find(entry.scope.canonical) == null) return error.KernelBatchIncomplete;
    }
    var receipts = try store.statement(
        "SELECT count(*) FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id WHERE e.lease_kind<>0 AND e.scope_key<>?2 " ++
            "AND i.status=3 AND i.observed_us>=?1 AND EXISTS (SELECT 1 FROM effect_observations o WHERE o.intent_id=i.intent_id " ++
            "AND o.observed_us=i.observed_us AND o.dispatch_us=i.dispatch_us AND o.fingerprint=i.fingerprint " ++
            "AND o.outcome=i.status AND o.state_kind=e.lease_kind AND o.deadline_us IS e.deadline_us);",
    );
    defer receipts.deinit();
    try receipts.int(1, started);
    try receipts.blob(2, &kept_key);
    if (!try receipts.row() or try receipts.signed(0) != expected - 1) return error.MissingRecoveryReceipt;
    var stdout = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
    try stdout.interface.print("ready=true kernel_entries={d} fresh_receipts={d} effect_revisions={d} acknowledged_batches={d}\n", .{ expected, expected - 1, revisions, manager.counters.acknowledged_batches });
}

const ExpiryClock = struct {
    start_us: i64,
    elapsed: shared.clock.Timer,

    fn read(context: ?*anyopaque) i64 {
        const self: *ExpiryClock = @ptrCast(@alignCast(context.?));
        return self.start_us +| @as(i64, @intCast(self.elapsed.read() / std.time.ns_per_us));
    }
};

fn verifyExpiry(store: *Store, manager: anytype, bindings: anytype) !void {
    const expected = try store.integer("SELECT count(*) FROM native_effects WHERE lease_kind<>0;");
    if (expected < 2 * Store.max_expiry_batch or expected > effects.max_effects) return error.ExpectedPreviouslyConfirmedBatch;
    const keys = try store.allocator.alloc(effects.Hash, @intCast(expected));
    defer store.allocator.free(keys);
    var last_deadline = shared.clock.microTimestamp();
    {
        var rows = try store.statement(
            "SELECT e.scope_key,e.canonical_scope,e.deadline_us FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id " ++
                "WHERE e.lease_kind=1 AND i.status=3 AND EXISTS (SELECT 1 FROM confirmation_markers m JOIN effect_owners o USING(scope_key,jail,decision_id) " ++
                "WHERE m.scope_key=e.scope_key AND o.lease_kind<>0);",
        );
        defer rows.deinit();
        for (keys) |*key| {
            if (!try rows.row()) return error.ExpectedPreviouslyConfirmedBatch;
            _ = try inspection.legacyAddress((try store.decodeStoredScope(&rows, 1)).canonical);
            key.* = try Store.effectBlob(&rows, 0, 32);
            last_deadline = @max(last_deadline, try rows.signed(2));
        }
        if (try rows.row()) return error.ExpectedPreviouslyConfirmedBatch;
    }
    var clock = ExpiryClock{ .start_us = try std.math.add(i64, last_deadline, 1), .elapsed = try shared.clock.Timer.start() };
    manager.wall = ExpiryClock.read;
    manager.wall_context = &clock;
    try manager.admit();
    var empty = try manager.inspector.inspect();
    defer empty.deinit();
    if (empty.state != .owned or empty.entries.len != 0) return error.ExpectedEmptyOwnedFirewall;
    var full_batches: usize = 0;
    while (!manager.status.ready) {
        if (clock.elapsed.read() >= 180 * std.time.ns_per_s) return error.ReadinessTimeout;
        if (!manager.events_subscribed) return error.EventSubscriptionRequired;
        const epoch = store.effect_publication_epoch;
        const prepared = manager.counters.expiry_batches;
        const step = manager.runSlice(bindings, .{ .max_steps = 1 }, null);
        switch (step.outcome) {
            .fatal => |failure| return failure,
            .stop => return error.UnexpectedStop,
            .wait => shared.clock.sleep(100 * std.time.ns_per_ms),
            .idle, .progress => {},
        }
        // Why: A full commit outside expiry preparation settles absent hosts while this empty kernel has no installs to perform.
        if (store.effect_publication_epoch == epoch + 1 and manager.counters.expiry_batches == prepared) {
            const change = store.attributedChange(store.effect_publication_epoch) orelse continue;
            if (change.count == Store.max_expiry_batch) {
                if (!manager.events_healthy or manager.counters.install_batches != 0) return error.UnexpectedExpiryPath;
                full_batches += 1;
            }
        }
    }
    if (full_batches < 2 or manager.counters.expiries_prepared != keys.len or !manager.events_healthy) return error.ExpectedSubscribedExpiryBatches;
    var kernel = try manager.inspector.inspect();
    defer kernel.deinit();
    if (kernel.state != .owned or kernel.entries.len != 0) return error.ExpectedEmptyOwnedFirewall;
    for (keys) |key| {
        var receipt = try store.statement(
            "SELECT 1 FROM native_effects e JOIN effect_intents i ON i.intent_id=e.intent_id JOIN effect_observations o ON o.intent_id=i.intent_id " ++
                "WHERE e.scope_key=?1 AND e.lease_kind=0 AND e.deadline_us IS NULL AND i.status=4 AND i.lease_kind=0 AND i.deadline_us IS NULL " ++
                "AND i.created_us>=?2 AND i.dispatch_us>=i.created_us AND i.observed_us>=i.dispatch_us AND o.dispatch_us=i.dispatch_us " ++
                "AND o.observed_us=i.observed_us AND o.fingerprint=i.fingerprint AND i.fingerprint=?3 AND o.outcome=i.status AND o.state_kind=0 AND o.deadline_us IS NULL;",
        );
        defer receipt.deinit();
        try receipt.blob(1, &key);
        try receipt.int(2, clock.start_us);
        try receipt.blob(3, &kernel.fingerprint);
        if (!try receipt.row()) return error.MissingRecoveryReceipt;
    }
    var stdout = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
    try stdout.interface.print("ready=true subscribed=true kernel_entries=0 fresh_absence_receipts={d} full_expiry_settlements={d} batch_limit={d}\n", .{ keys.len, full_batches, Store.max_expiry_batch });
}

fn verifyOwnerRefusals(store: *Store, entry: effects.Entry) !void {
    var owners: [effects.max_page]effects.Owner = undefined;
    const count = try store.effectOwners(entry.scope_key, entry.revision, &owners);
    const owner = for (owners[0..count]) |candidate| {
        if (candidate.lease != .absent) break candidate;
    } else return error.MissingLiveOwner;
    var empty: [0]effects.Owner = .{};
    if (store.effectOwners(entry.scope_key, entry.revision - 1, &empty)) |_| return error.StaleOwnerRevisionAccepted else |failure| {
        if (failure != error.StaleEffect) return failure;
    }
    if (store.effectOwners(entry.scope_key, entry.revision, &empty)) |_| return error.OwnerOutputTruncated else |failure| {
        if (failure != error.EffectCapacity) return failure;
    }
    const revision = try store.integer("SELECT revision FROM effect_clock;");
    var generation = owner.generation;
    generation[0] ^= 1;
    const now = shared.clock.microTimestamp();
    var change = effects.OwnerChange{ .scope = entry.scope, .jail = owner.jail.slice(), .generation = generation, .decision_id = effects.hashParts("effect-recovery-owner-refusal", &.{&entry.intent_id}), .expected_revision = owner.revision, .lease = owner.lease, .decided_us = now, .origin = .manual };
    if (store.setOwner(change, .{ .prepared_us = now })) |_| return error.LiveOwnerGenerationAccepted else |failure| {
        if (failure != error.EffectGenerationMismatch) return failure;
    }
    change.generation = owner.generation;
    change.expected_revision += 1;
    if (store.setOwner(change, .{ .prepared_us = now })) |_| return error.StaleOwnerRevisionAccepted else |failure| {
        if (failure != error.StaleEffect) return failure;
    }
    const after = try store.readEffect(entry.scope_key, entry.installation) orelse return error.MissingEffect;
    if (!std.meta.eql(entry, after) or revision != try store.integer("SELECT revision FROM effect_clock;")) return error.RefusalChangedEffect;
    var after_owners: [effects.max_page]effects.Owner = undefined;
    const after_count = try store.effectOwners(entry.scope_key, entry.revision, &after_owners);
    if (after_count != count) return error.RefusalChangedOwner;
    for (owners[0..count], after_owners[0..after_count]) |before, after_owner| if (!std.meta.eql(before, after_owner)) return error.RefusalChangedOwner;
    var stdout = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
    try stdout.interface.writeAll("live_generation_refused=true stale_revision_refused=true\n");
}

fn verifyRepairRollback(store: *Store) !void {
    if (comptime @hasDecl(Store, "effectEvidencePage")) {
        const before = try store.effectEvidencePage(null, false, .{ .prepared_us = shared.clock.microTimestamp() });
        if (before.eligible != 1 or !before.done) return error.ExpectedOneEligibleIntent;
        const observations = try store.integer("SELECT count(*) FROM effect_observations;");
        const revision = try store.integer("SELECT revision FROM effect_clock;");
        store.fail_at = .before_effect_receipt_commit;
        const result = store.effectEvidencePage(null, true, .{ .prepared_us = shared.clock.microTimestamp() });
        store.fail_at = null;
        if (result) |_| return error.ExpectedInjectedFailure else |failure| {
            if (failure != error.InjectedFailure) return failure;
        }
        const after = try store.effectEvidencePage(null, false, .{ .prepared_us = shared.clock.microTimestamp() });
        if (!std.meta.eql(before, after) or observations != try store.integer("SELECT count(*) FROM effect_observations;") or revision != try store.integer("SELECT revision FROM effect_clock;")) return error.RollbackChangedEvidence;
        var stdout = std.Io.File.stdout().writerStreaming(shared.runtime.io(), &.{});
        try stdout.interface.writeAll("repair_precommit_rollback=true\n");
    } else return error.RepairApiUnavailable;
}

fn advance(manager: anytype, bindings: anytype, timeout_s: u64) !void {
    var timer = try shared.clock.Timer.start();
    while (timer.read() < timeout_s * std.time.ns_per_s) {
        const slice = manager.runSlice(bindings, .{ .max_steps = 32 }, null);
        switch (slice.outcome) {
            .fatal => |failure| return failure,
            .stop => return error.UnexpectedStop,
            .wait => shared.clock.sleep(100 * std.time.ns_per_ms),
            .idle, .progress => {},
        }
        if (manager.status.ready) return;
    }
    return error.ReadinessTimeout;
}
