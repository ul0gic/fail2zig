// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Runs the queries that need stored facts on one thread, which owns the read-only SQLite connection from open to close.
// Holds: A staged request is the reader's own copy, so a connection that closes or is used again cannot change a running query.

const std = @import("std");
const shared = @import("shared");
const durable = @import("../store/store.zig");
const ipc = @import("../net/ipc.zig");
const query_v1 = @import("../net/query_v1.zig");
const resource = @import("../runtime/resource_budget.zig");
const daemon = @import("daemon.zig");

// Does:  A request body with the role and ticket of the connection that sent it.
const Request = struct { body: shared.Command.Body, class: query_v1.PeerClass, ticket: ipc.Ticket };

// Does:  The one place between the event loop and the reader.
// Holds: Changed only under the coordinator mutex: the loop fills empty and empties done, and the reader turns staged into done.
const Slot = union(enum) {
    empty,
    staged: Request,
    done: struct { ticket: ipc.Ticket, response: anyerror!shared.Response },
};

pub const Reader = struct {
    // Does:  The running reader; null when it could not start or has ended, and then no query reaches SQLite.
    thread: ?std.Thread = null,
    slot: Slot = .empty,
    // Does:  Set when there is a request to take or the daemon stops.
    wake: std.Io.Event = .unset,
    // Holds: False only while the reader is outside SQLite, so a stop that reads false can join it without waiting on a lock.
    in_store: bool = true,
    stopping: bool = false,
};

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        // Does:  Whether answering the kind reads SQLite, which only the reader does.
        fn readsStore(kind: query_v1.Kind) bool {
            return switch (kind) {
                .status, .config, .health, .firewall, .stats => false,
                .scopes, .history, .ignore, .continuity, .records, .activity, .activity_offenders, .activity_candidates, .lookup, .standing => true,
                .blocklists, .blocklist_plan, .blocklist_entries => true,
            };
        }

        // Does:  Starts the reader; without one the daemon still protects, and the queries that need it answer 503.
        pub fn startReader(self: *Coordinator) void {
            const thread = std.Thread.spawn(.{ .stack_size = resource.reader_stack_bytes }, serve, .{self}) catch |failure| {
                std.log.err("native: query reader not started: {s}; queries that read storage are unavailable", .{@errorName(failure)});
                return;
            };
            daemon.nameThread(thread, "f2z-reader");
            self.query_reader.thread = thread;
        }

        fn serve(self: *Coordinator) void {
            const path = self.cfg.global.state_file;
            var detail: durable.OpenDiagnostic = .{};
            self.history_reader = durable.Store.openReadOnlyDetailed(self.allocator, path, &detail) catch |failure| blk: {
                daemon.logStateOpenFailure("history reader open", path, failure, detail);
                break :blk null;
            };
            defer if (self.history_reader) |*store| store.close();
            while (take(self)) |request| {
                // Why: Completing overwrites the slot that request points into, and Zig may pass a struct argument by reference.
                const ticket = request.ticket;
                complete(self, ticket, self.queryResponse(self.allocator, request.body.slice(), request.class));
            }
        }

        // Does:  Waits for a staged request; null when the daemon stops.
        fn take(self: *Coordinator) ?*const Request {
            const reader = &self.query_reader;
            while (true) {
                {
                    self.mutex.lockUncancelable(shared.runtime.io());
                    defer self.mutex.unlock(shared.runtime.io());
                    reader.in_store = false;
                    if (reader.stopping) return null;
                    switch (reader.slot) {
                        .staged => |*request| {
                            reader.in_store = true;
                            return request;
                        },
                        .empty, .done => reader.wake.reset(),
                    }
                }
                reader.wake.waitUncancelable(shared.runtime.io());
            }
        }

        fn complete(self: *Coordinator, ticket: ipc.Ticket, response: anyerror!shared.Response) void {
            self.mutex.lockUncancelable(shared.runtime.io());
            defer self.mutex.unlock(shared.runtime.io());
            self.query_reader.slot = .{ .done = .{ .ticket = ticket, .response = response } };
            // Why: A stop sets stopping under this mutex before it frees the loop, so the loop still exists here.
            if (!self.query_reader.stopping) self.wakeLoop();
        }

        // Does:  Answers a query that needs no storage, hands any other to the reader, and holds it while the reader has one.
        pub fn querySubmit(self: *Coordinator, a: std.mem.Allocator, body: shared.Command.Body, peer: ipc.Peer) !ipc.Reply {
            const class: query_v1.PeerClass = switch (peer.class) {
                .admin => .admin,
                .monitor => .monitor,
            };
            var arena = std.heap.ArenaAllocator.init(a);
            defer arena.deinit();
            const query = switch (try query_v1.admit(arena.allocator(), body.slice(), class)) {
                .query => |admitted| admitted,
                .failure => |failure| return .{ .now = .{ .err = .{ .code = failure.code, .message = try a.dupe(u8, failure.message) } } },
            };
            if (self.query_reader.thread == null or !readsStore(query.kind)) return .{ .now = try self.queryAnswer(a, query, class) };
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (self.query_reader.slot != .empty) return .held;
                self.query_reader.slot = .{ .staged = .{ .body = body, .class = class, .ticket = peer.ticket } };
            }
            self.query_reader.wake.set(shared.runtime.io());
            return .deferred;
        }

        // Does:  Sends a finished query's reply on the event loop, then gives the reader the request that has waited longest.
        pub fn deliverQuery(self: *Coordinator) void {
            const server = self.reply_server orelse return;
            {
                self.mutex.lockUncancelable(shared.runtime.io());
                const done = switch (self.query_reader.slot) {
                    .done => |value| value,
                    .empty, .staged => return self.mutex.unlock(shared.runtime.io()),
                };
                self.query_reader.slot = .empty;
                self.mutex.unlock(shared.runtime.io());
                const delivered = if (done.response) |response| sent: {
                    defer response.deinit(self.allocator);
                    break :sent server.completeDeferred(done.ticket, response);
                } else |failure| failed: {
                    std.log.warn("native query: handler error: {s}", .{@errorName(failure)});
                    break :failed server.completeDeferred(done.ticket, .{ .err = .{ .code = 500, .message = "handler error" } });
                };
                if (!delivered) std.log.info("native query: client disconnected before the reply", .{});
            }
            while (server.dispatchHeld()) {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                if (self.query_reader.slot != .empty) return;
            }
        }

        // Does:  Ends the reader and frees what it left; false, with nothing freed, while it is inside SQLite.
        // Holds: After either result the reader never wakes the event loop again.
        pub fn stopReader(self: *Coordinator) bool {
            const reader = &self.query_reader;
            const thread = reader.thread orelse return true;
            const in_store = in_store: {
                self.mutex.lockUncancelable(shared.runtime.io());
                defer self.mutex.unlock(shared.runtime.io());
                reader.stopping = true;
                break :in_store reader.in_store;
            };
            if (in_store) return false;
            reader.wake.set(shared.runtime.io());
            thread.join();
            reader.thread = null;
            switch (reader.slot) {
                .done => |done| if (done.response) |response| response.deinit(self.allocator) else |failure| std.log.warn("native query: handler error: {s}", .{@errorName(failure)}),
                .empty, .staged => {},
            }
            return true;
        }
    };
}
