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

  {
    "permanent ban" => ["ban", "192.0.2.250", "--permanent", "--force"],
    "promotion" => ["promote", "192.0.2.250", "--force"],
    "release" => ["release", "192.0.2.250"],
    "list removal" => ["blocklist", "remove", "probe-list"]
  }.each do |name, args|
    holds "refused: a monitor peer's #{name}" do
      result = as_monitor.call(*args)
      [result.status.exitstatus == 1 && result.output.include?("mutation requires root or daemon uid"), "exit #{result.status.exitstatus}: #{result.first_line}"]
    end
  end

  holds "refused: a monitor peer's administrative frame is parsed before it is refused" do
    # Why: The frame is the administrative protocol's: kind byte 8, a 32-byte request id, then the little-endian body length and body.
    script = <<~'RUBY'
      body = '{"schema_version":1,"kind":"ban_permanent","address":'.b
      frame = [8].pack("C") + ("\x24".b * 32) + [body.bytesize].pack("V") + body
      UNIXSocket.open(ARGV.fetch(0)) do |connection|
        connection.write([frame.bytesize].pack("V") + frame)
        reply = connection.read(connection.read(4).unpack1("V"))
        puts reply.getbyte(0).zero? ? 0 : reply.byteslice(1, 2).unpack1("v")
      end
    RUBY
    result = command "ruby", "-rsocket", "-e", script, socket, **monitor
    [result.output.strip == "403", "protocol status #{result.output.strip} for a truncated ban_permanent body"]
  end

  lists_before = fail2zig("--socket", socket, "--output", "json", "blocklist", "list").output
  # Why: A truncated body cannot be parsed, so a 403 shows the refusal came before the body was read; the load frame has no request id.
  frame_status = <<~'RUBY'
    tag = Integer(ARGV.fetch(1))
    body = ARGV.fetch(2).b
    id = tag == 8 ? "\x25".b * 32 : "".b
    frame = [tag].pack("C") + id + [body.bytesize].pack("V") + body
    UNIXSocket.open(ARGV.fetch(0)) do |connection|
      connection.write([frame.bytesize].pack("V") + frame)
      reply = connection.read(connection.read(4).unpack1("V"))
      puts reply.getbyte(0).zero? ? 0 : reply.byteslice(1, 2).unpack1("v")
    end
  RUBY
  {
    "a list chunk, the load frame" => [11, '{"schema_version":1,"load_id":1,"chunk":0,"entries":["198.51.100.7'],
    "a list load begin" => [8, '{"schema_version":1,"kind":"blocklist_load_begin","name":"probe-list'],
    "a list load commit" => [8, '{"schema_version":1,"kind":"blocklist_load_commit","load_id":1'],
    "a list load abort" => [8, '{"schema_version":1,"kind":"blocklist_load_abort","load_id":1'],
    "a list removal" => [8, '{"schema_version":1,"kind":"blocklist_remove","name":"probe-list']
  }.each do |name, (tag, body)|
    holds "refused: a monitor peer's #{name} is answered 403 before its body is parsed" do
      result = command "ruby", "-rsocket", "-e", frame_status, socket, tag.to_s, body, **monitor
      [result.output.strip == "403", "protocol status #{result.output.strip} for tag #{tag}"]
    end
  end

  holds "accepted: the lists and the standing count are exactly as they were after the monitor's list mutations" do
    lists_after = fail2zig("--socket", socket, "--output", "json", "blocklist", "list").output
    [lists_after == lists_before && status_json(socket).dig("standing", "entries") == before.dig("standing", "entries"),
     "blocklist list unchanged=#{lists_after == lists_before}; standing entries #{before.dig('standing', 'entries')} -> #{status_json(socket).dig('standing', 'entries')}"]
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
    looked = JSON.parse(fail2zig("--socket", socket, "--output", "json", "lookup", "192.0.2.250").output)
    same = after["active_bans"] == before["active_bans"] && after["generation"] == before["generation"] &&
           after.dig("standing", "entries") == before.dig("standing", "entries")
    [logged >= 13 && same && !listed && looked["state"] == "not_banned",
     "#{logged} refusals logged; active_bans #{before["active_bans"]} -> #{after["active_bans"]}; " \
     "standing entries #{before.dig("standing", "entries")} -> #{after.dig("standing", "entries")}; lookup #{looked["state"]}"]
  end
end
