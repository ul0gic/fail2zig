#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a monitor peer (socket group, neither root nor the daemon's uid) is refused every mutation while its queries still answer.
# Holds: Every mutation sent here must be refused, so the installed service's policy and bans are left exactly as they were.

require "json"
require_relative "../proof"

Proof.run "CTL-045" do
  socket = "/run/fail2zig/fail2zig.sock"
  monitor = { as: "nobody", group: "fail2zig" }
  before = status_json(socket)
  as_monitor = ->(*args) { fail2zig("--socket", socket, *args, **monitor) }

  accepts "a monitor peer's status query answers" do
    as_monitor.call "status"
  end

  holds "refused: a monitor peer's ban" do
    result = as_monitor.call "ban", "192.0.2.250", "--jail", "sshd"
    [!result.success?, "exit #{result.status.exitstatus}: #{result.first_line}"]
  end

  holds "refused: a monitor peer's unban" do
    result = as_monitor.call "unban", "192.0.2.250", "--jail", "sshd"
    [!result.success?, "exit #{result.status.exitstatus}: #{result.first_line}"]
  end

  holds "refused: a monitor peer's reload" do
    result = as_monitor.call "reload"
    [!result.success?, "exit #{result.status.exitstatus}: #{result.first_line}"]
  end

  holds "refused: a monitor peer's JSON-mode reload printing a non-JSON reply on stdout" do
    result = command "bash", "-c", "setpriv --reuid=#{uid "nobody"} --regid=#{Etc.getgrnam("fail2zig").gid} --clear-groups " \
                                   "#{executable} --socket #{socket} --output json reload 2>/tmp/f2z-proof-reload-err; " \
                                   "echo \"stderr=$(cat /tmp/f2z-proof-reload-err)\"; rm -f /tmp/f2z-proof-reload-err"
    stdout, stderr = result.output.split("stderr=", 2)
    error = JSON.parse(stderr.to_s.strip) rescue nil
    [stdout.to_s.strip.empty? && error.is_a?(Hash) && error.dig("error", "code") == 403, "stdout #{stdout.to_s.strip.inspect}; stderr #{stderr.to_s.strip[0, 90]}"]
  end

  holds "accepted: the daemon logged each refusal and its policy is unchanged" do
    after = status_json(socket)
    logged = command("journalctl", "-u", "fail2zig.service", "--since", "-2min", "--no-pager", "-o", "cat").output
                 .scan(/attempted mutation tag \d+; refused/).size
    listed = fail2zig("--socket", socket, "list").output.include?("192.0.2.250")
    same = after["active_bans"] == before["active_bans"] && after["generation"] == before["generation"]
    [logged >= 3 && same && !listed, "#{logged} refusals logged; active_bans #{before["active_bans"]} -> #{after["active_bans"]}"]
  end
end
