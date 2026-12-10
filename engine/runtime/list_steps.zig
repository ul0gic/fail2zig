// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs a list edition's standing work one batch a turn: its publish over the host sets, and its retire page by page to its close.
// Holds: A retire deletes a host from its set only when no in-force membership holds it, so an entry in both editions is never removed.

const firewall = @import("../firewall/inspection.zig");
const store_mod = @import("../store/store.zig");
const ban_scope = @import("../ban/scope.zig");
const placement = @import("../ban/placement.zig");
const evidence = @import("../store/standing_evidence.zig");
const walk = @import("../store/standing_build_walk.zig");
const list_edition = @import("../store/list_edition.zig");
const EvidenceMethods = evidence.Methods(store_mod.Store);
const EditionMethods = list_edition.Methods(store_mod.Store);
const Single = store_mod.Store.standing_work.Single;
const Key = walk.Key;
const SetKind = ban_scope.SetKind;
const Scope = ban_scope.Scope;
const standing = firewall.standing;

// Why: Rows 3 and 4 of standing_evidence, in set_id order, are the IPv4 and IPv6 range families.
const range_rows = [2]usize{ 2, 3 };

// Does:  An edition's publish in progress: the host set walked, the key read, the rows added, and the builds it waits for.
pub const Publish = struct {
    id: i64,
    set: SetKind = .ipv4_host,
    after: Key = Key.start(.ipv4_host),
    done: u64 = 0,
    // Does:  Each range family's wanted_gen when the publish began; a build at or past it started after the edition's commit.
    target: [2]i64,
    walked: bool = false,
};

// Does:  An edition's retire in progress: the set walked, the key read and the rows deleted.
pub const Retire = struct {
    id: i64,
    // Does:  Whether the edition was in force, so its hosts may be in a host set; a loading edition only deletes rows.
    kernel: bool,
    set: SetKind = .ipv4_host,
    after: Key = Key.start(.ipv4_host),
    done: u64 = 0,
};

// Does:  The list work the effect runtime holds; settled is set when an edition was published or closed and cleared by its reader.
pub const Work = struct {
    publish: ?Publish = null,
    retire: ?Retire = null,
    settled: bool = false,
};

// Does:  The durable step of a publish batch: the host set's probe set to its first element when it has none.
const Probe = struct {
    tag: placement.StandingSet,
    scope: Scope,
    pub fn durable(self: Probe, store: *store_mod.Store) !void {
        try EvidenceMethods.noteStandingProbe(store, self.tag, self.scope);
    }
};

// Does:  The durable step of a retire batch: the page's rows deleted after the hosts they alone held left their set.
const Rows = struct {
    items: []const Single,
    pub fn durable(self: Rows, store: *store_mod.Store) !void {
        try EditionMethods.deleteEditionRows(store, self.items);
    }
};

fn hostSet(set: SetKind) usize {
    return if (set == .ipv6_host) standing.hosts6_set else standing.hosts4_set;
}

fn hostTag(set: SetKind) placement.StandingSet {
    return if (set == .ipv6_host) .hosts6 else .hosts4;
}

// Does:  Takes a retire past a page: the next set when this one is walked, the edition closed after the last; true once it closed.
pub fn retireAdvance(store: *store_mod.Store, retire: *Retire, page: list_edition.Page, now_us: i64) !bool {
    retire.done += page.kept;
    retire.after = page.next;
    if (!page.done) return false;
    retire.set = switch (retire.set) {
        .ipv4_host => .ipv6_host,
        .ipv6_host => .ipv4_range,
        .ipv4_range => .ipv6_range,
        .ipv6_range => {
            try EditionMethods.closeEdition(store, retire.id, now_us);
            return true;
        },
    };
    retire.after = Key.start(retire.set);
    return false;
}

pub fn Methods(comptime Manager: type) type {
    return struct {
        // Does:  Adds one page of a pending edition's hosts, or marks it standing once walked and its range builds are done.
        // Holds: A page is added only while its edition still waits to be published, so a replaced edition adds nothing more.
        pub fn listPublishStep(self: *Manager, now_us: i64) !bool {
            const work = &self.standing_lists;
            if (work.publish) |current| if (try EditionMethods.editionState(self.store, current.id) != .standing_pending) {
                work.publish = null;
            };
            if (work.publish == null) {
                const edition = try EditionMethods.firstEdition(self.store, .standing_pending) orelse return false;
                const rows = try EvidenceMethods.readStandingEvidence(self.store);
                work.publish = .{ .id = edition.id, .target = .{ rows[range_rows[0]].wanted_gen, rows[range_rows[1]].wanted_gen } };
            }
            const publish = &work.publish.?;
            if (!publish.walked) {
                const page = try EditionMethods.editionPage(self.store, publish.id, publish.set, publish.after, self.standing_rows, false);
                if (page.kept != 0) {
                    for (self.standing_rows[0..page.kept], self.standing_scopes[0..page.kept]) |item, *scope| scope.* = item.scope;
                    const scopes = self.standing_scopes[0..page.kept];
                    const change = standing.Change{ .set = hostSet(publish.set), .op = .add, .elements = scopes };
                    if (!try self.runStanding(change, Probe{ .tag = hostTag(publish.set), .scope = scopes[0] })) return true;
                    publish.done += page.kept;
                }
                publish.after = page.next;
                if (page.done) {
                    if (publish.set == .ipv4_host) {
                        publish.set = .ipv6_host;
                        publish.after = Key.start(.ipv6_host);
                    } else publish.walked = true;
                }
                return true;
            }
            const rows = try EvidenceMethods.readStandingEvidence(self.store);
            for (range_rows, publish.target) |row, target| if (rows[row].built_gen < target) return false;
            if (!try EditionMethods.publishEdition(self.store, publish.id, now_us)) return error.InvalidEffect;
            work.publish = null;
            work.settled = true;
            return true;
        }

        // Does:  Retires one page of the first retiring edition, deleting from the host sets the hosts no in-force row holds.
        // Holds: A page's rows are deleted only in the transaction after the batch that deleted its hosts, so a refused batch keeps them.
        pub fn listRetireStep(self: *Manager, now_us: i64) !bool {
            const work = &self.standing_lists;
            if (work.retire == null) {
                const edition = try EditionMethods.firstEdition(self.store, .retiring) orelse return false;
                work.retire = .{ .id = edition.id, .kernel = edition.end_reason != .abandoned };
            }
            const retire = &work.retire.?;
            const page = try EditionMethods.editionPage(self.store, retire.id, retire.set, retire.after, self.standing_rows, retire.kernel);
            const items = self.standing_rows[0..page.kept];
            var deletes: usize = 0;
            for (items) |item| if (item.delete) {
                self.standing_scopes[deletes] = item.scope;
                deletes += 1;
            };
            if (deletes != 0) {
                const change = standing.Change{ .set = hostSet(retire.set), .op = .delete, .elements = self.standing_scopes[0..deletes] };
                if (!try self.runStanding(change, Rows{ .items = items })) return true;
            } else if (items.len != 0) try EditionMethods.deleteEditionRowsNow(self.store, items);
            if (try retireAdvance(self.store, retire, page, now_us)) {
                work.retire = null;
                work.settled = true;
            }
            return true;
        }
    };
}
