// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Delivers admin and reload outcomes from the worker to their caller on the event loop and enforces each reply deadline.
// Holds: A request leaves its slot and is freed only on the event loop, after its one reply and its completion audit line.

const std = @import("std");
const shared = @import("shared");
const loop_mod = @import("../platform/event_loop.zig");

pub fn Methods(comptime Coordinator: type) type {
    return struct {
        const AdminRequest = Coordinator.AdminRequest;
        const AdminOutcomeView = Coordinator.AdminOutcomeView;
        const ReloadRequest = Coordinator.ReloadRequest;
        const ReloadOutcome = Coordinator.ReloadOutcome;

        // Does:  True when the store is open with no transaction left open, no failed rollback and no reopen pending.
        pub fn storeClean(self: *Coordinator) bool {
            return self.store_open and !self.store.reopen_required and self.store.rollback_error_code == null and self.store.api.get_autocommit(self.store.db) != 0;
        }

        pub fn wakeLoop(self: *Coordinator) void {
            if (self.reply_loop) |loop| loop.wake();
        }

        pub fn armReplyDeadline(self: *Coordinator, wait_ms: u64, callback: loop_mod.TimerCallback) !loop_mod.TimerHandle {
            const loop = self.reply_loop orelse return error.EventLoopUnavailable;
            return loop.addTimer(wait_ms, callback, self, true);
        }

        fn disarm(self: *Coordinator, handle: *loop_mod.TimerHandle) void {
            if (handle.* == .invalid) return;
            const loop = self.reply_loop orelse return;
            loop.cancelTimer(handle.*) catch |failure| std.log.warn("native: reply deadline timer not removed: {s}", .{@errorName(failure)});
            handle.* = .invalid;
        }

        // Does:  Runs on the event loop after a worker wake: takes every finished request out of its slot and delivers it.
        pub fn onLoopWake(userdata: ?*anyopaque) void {
            const self: *Coordinator = @ptrCast(@alignCast(userdata.?));
            self.mutex.lockUncancelable(shared.runtime.io());
            const admin: ?*AdminRequest = if (self.admin_request) |request| (if (request.phase == .done) request else null) else null;
            if (admin != null) self.admin_request = null;
            const reload: ?*ReloadRequest = if (self.reload_active) |request| (if (request.done) request else null) else null;
            if (reload != null) self.reload_active = null;
            self.mutex.unlock(shared.runtime.io());
            if (admin) |request| finishAdmin(self, request);
            if (reload) |request| finishReload(self, request);
            self.deliverChunk();
        }

        fn finishAdmin(self: *Coordinator, request: *AdminRequest) void {
            disarm(self, &self.admin_reply_timer);
            const view = request.outcome.?;
            if (request.deadline_replied) {
                std.log.info("native admin: request={s} finished after its deadline reply: outcome={s}", .{ &std.fmt.bytesToHex(request.request_id, .lower), @tagName(view.outcome) });
            } else deliverAdmin(self, request, view, .final);
            Coordinator.auditAdmin(request, @tagName(view.outcome));
            self.freeAdminRequest(request);
        }

        fn deliverAdmin(self: *Coordinator, request: *const AdminRequest, view: AdminOutcomeView, mode: Coordinator.ReplyMode) void {
            const ticket = request.ticket orelse return;
            const server = self.reply_server orelse return;
            const id = std.fmt.bytesToHex(request.request_id, .lower);
            const response = Coordinator.adminReply(self.allocator, request, view, mode) catch |failure| {
                std.log.err("native admin: request={s} reply not rendered: {s}", .{ &id, @errorName(failure) });
                if (!server.completeDeferred(ticket, .{ .err = .{ .code = 500, .message = "handler error" } })) logGone("admin", &id);
                return;
            };
            defer response.deinit(self.allocator);
            if (!server.completeDeferred(ticket, response)) logGone("admin", &id);
        }

        fn logGone(comptime what: []const u8, id: []const u8) void {
            std.log.info("native " ++ what ++ ": request={s} client disconnected before the reply; the audit line records the outcome", .{id});
        }

        // Does:  On an admin reply deadline: withdraws a request the worker never took, or replies pending and lets it finish.
        pub fn onAdminDeadline(_: u64, userdata: ?*anyopaque) void {
            const self: *Coordinator = @ptrCast(@alignCast(userdata.?));
            disarm(self, &self.admin_reply_timer);
            self.mutex.lockUncancelable(shared.runtime.io());
            const request = self.admin_request orelse {
                self.mutex.unlock(shared.runtime.io());
                return;
            };
            const generation = self.published_generation;
            switch (request.phase) {
                .done => {
                    self.admin_request = null;
                    self.mutex.unlock(shared.runtime.io());
                    finishAdmin(self, request);
                },
                .staged => {
                    self.admin_request = null;
                    self.mutex.unlock(shared.runtime.io());
                    const view = (AdminOutcomeView{ .outcome = .rejected, .kind = request.kind }).withReason(
                        "worker did not accept the request within {d} ms; no state was changed",
                        .{request.reply_wait_ms},
                    );
                    deliverAdmin(self, request, view, .final);
                    Coordinator.auditAdmin(request, @tagName(view.outcome));
                    self.freeAdminRequest(request);
                },
                .executing, .awaiting => {
                    request.deadline_replied = true;
                    self.mutex.unlock(shared.runtime.io());
                    const view = (AdminOutcomeView{ .outcome = .uncertain, .kind = request.kind, .generation = generation }).withReason(
                        "no outcome within {d} ms; the worker still holds the request and its audit line records the outcome; check status before retrying",
                        .{request.reply_wait_ms},
                    );
                    deliverAdmin(self, request, view, .pending);
                    Coordinator.auditAdmin(request, "pending");
                },
            }
        }

        fn finishReload(self: *Coordinator, request: *ReloadRequest) void {
            disarm(self, &self.reload_reply_timer);
            const outcome = request.outcome.?;
            if (request.deadline_replied) {
                std.log.info("native reload: request={s} finished after its deadline reply: outcome={s}", .{ &std.fmt.bytesToHex(request.request_id, .lower), @tagName(outcome.kind) });
            } else deliverReload(self, request, outcome);
            if (request.ticket == null) logSignalOutcome(request, outcome);
            Coordinator.auditReload(@tagName(outcome.kind), request.peer_uid, request.request_id);
            self.freeRequest(request);
        }

        fn deliverReload(self: *Coordinator, request: *const ReloadRequest, outcome: ReloadOutcome) void {
            const ticket = request.ticket orelse return;
            const server = self.reply_server orelse return;
            const id = std.fmt.bytesToHex(request.request_id, .lower);
            const response = self.reloadReply(self.allocator, outcome, request.request_id) catch |failure| {
                std.log.err("native reload: request={s} reply not rendered: {s}", .{ &id, @errorName(failure) });
                if (!server.completeDeferred(ticket, .{ .err = .{ .code = 500, .message = "handler error" } })) logGone("reload", &id);
                return;
            };
            defer response.deinit(self.allocator);
            if (!server.completeDeferred(ticket, response)) logGone("reload", &id);
        }

        pub fn logSignalOutcome(request: *const ReloadRequest, outcome: ReloadOutcome) void {
            for (outcome.reasonSlice()) |reason| std.log.warn("native reload (SIGHUP): {s}", .{reason.slice()});
            std.log.info("native reload (SIGHUP): outcome={s} request={s}", .{ @tagName(outcome.kind), &std.fmt.bytesToHex(request.request_id, .lower) });
        }

        // Does:  Runs when the reload reply deadline passes: withdraws a reload still queued, or replies pending and leaves it to finish.
        pub fn onReloadDeadline(_: u64, userdata: ?*anyopaque) void {
            const self: *Coordinator = @ptrCast(@alignCast(userdata.?));
            disarm(self, &self.reload_reply_timer);
            self.mutex.lockUncancelable(shared.runtime.io());
            const request = self.reload_active orelse {
                self.mutex.unlock(shared.runtime.io());
                return;
            };
            if (request.done) {
                self.reload_active = null;
                self.mutex.unlock(shared.runtime.io());
                finishReload(self, request);
                return;
            }
            // Why: A reload still in the worker's slot is unstarted or requeued with its refusal, so withdrawing it changes nothing.
            if (self.reload_request == request) {
                self.reload_request = null;
                self.reload_active = null;
                const withdrawn = request.outcome orelse ReloadOutcome.single(
                    .rejected,
                    "worker did not accept the reload within {d} ms; no state was changed",
                    .{Coordinator.reload_wait_ms},
                );
                request.outcome = withdrawn;
                request.done = true;
                self.mutex.unlock(shared.runtime.io());
                finishReload(self, request);
                return;
            }
            request.deadline_replied = true;
            self.mutex.unlock(shared.runtime.io());
            const pending = ReloadOutcome.single(
                .pending,
                "no outcome within {d} ms; the worker is still applying the reload and its audit line records the outcome; run fail2zig status",
                .{Coordinator.reload_wait_ms},
            );
            deliverReload(self, request, pending);
            if (request.ticket == null) logSignalOutcome(request, pending);
            Coordinator.auditReload("pending", request.peer_uid, request.request_id);
        }
    };
}
