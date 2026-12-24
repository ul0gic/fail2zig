#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a monitor peer is refused every mutation while its queries answer, and any peer is refused a retired command number.
# Holds: Every mutation sent here must be refused, so the installed service's policy and bans are left exactly as they were.

require "json"
require_relative "../proof"

Proof.run "CTL-045" do
  daemon = operator_fixture
  socket = daemon.fetch(:socket)
  monitor = { as: "nobody", group: "fail2zig" }
  before = firewall_status(daemon)
  probe = "192.0.2.250"
  lists_before = proof_json(daemon.fetch(:client).call("blocklist", "list"), "read initial blocklists")
  lookup_before = proof_json(daemon.fetch(:client).call("lookup", probe), "look up unbanned probe")
  initial_owners = proof_json(daemon.fetch(:client).call("list"), "read initial active owners")
  raise "probe must start unbanned" unless lookup_before.fetch("state") == "not_banned" && initial_owners.none? { |row| row.fetch("ip") == probe }
  as_monitor = lambda do |*args|
    daemon.fetch(:kernel).call("setpriv", "--reuid=#{uid("nobody")}", "--regid=#{Etc.getgrnam("fail2zig").gid}",
                               "--clear-groups", executable, "--socket", socket, *args)
  end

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
      result = daemon.fetch(:kernel).call("setpriv", "--reuid=#{uid("nobody")}", "--regid=#{Etc.getgrnam("fail2zig").gid}",
                                          "--clear-groups", "ruby", "-rsocket", "-e", frame_status, socket, tag.to_s, body)
      [result.output.strip == "403", "protocol status #{result.output.strip} for tag #{tag}"]
    end
  end

  # Why: Each frame is one an old client sent, whole and valid, so only the retired number can be the reason for its refusal.
  retired_reply = <<~'RUBY'
    frame = [ARGV.fetch(1)].pack("H*")
    UNIXSocket.open(ARGV.fetch(0)) do |connection|
      connection.write([frame.bytesize].pack("V") + frame)
      reply = connection.read(connection.read(4).unpack1("V"))
      puts reply.getbyte(0).zero? ? "answered" : "#{reply.byteslice(1, 2).unpack1("v")} #{reply.byteslice(7..)}"
    end
  RUBY
  peers = { "root" => [], "monitor" => ["setpriv", "--reuid=#{uid("nobody")}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups"] }
  {
    "ban, number 1," => "0104c00002fa046c69766500",
    "unban, number 2," => "0204c00002fa00",
    "list, number 3," => "0300",
    "reload, number 5," => "05"
  }.each do |name, frame|
    holds "refused: the retired #{name} is an unknown command to root and to a monitor" do
      replies = peers.transform_values { |prefix| daemon.fetch(:kernel).call(*prefix, "ruby", "-rsocket", "-e", retired_reply, socket, frame).output.strip }
      [replies.values.uniq == ["400 bad command"], replies.map { |peer, reply| "#{peer}: #{reply}" }.join("; ")]
    end
  end

  holds "accepted: the lists, lookup and standing count are unchanged after the monitor's list mutations" do
    lists_after = proof_json(daemon.fetch(:client).call("blocklist", "list"), "read blocklists after monitor frames")
    lookup_after = proof_json(daemon.fetch(:client).call("lookup", probe), "look up probe after monitor frames")
    owners_after = proof_json(daemon.fetch(:client).call("list"), "read active owners after monitor frames")
    after = firewall_status(daemon)
    [lists_after == lists_before && lookup_after.fetch("state") == "not_banned" && owners_after.none? { |row| row.fetch("ip") == probe } &&
       after.fetch("active_bans") == before.fetch("active_bans") &&
       after.dig("standing", "entries") == before.dig("standing", "entries"),
     "blocklist list unchanged=#{lists_after == lists_before}; lookup=#{lookup_after.fetch('state')}; probe active=#{owners_after.any? { |row| row.fetch('ip') == probe }}; " \
       "active bans #{before.fetch('active_bans')} -> #{after.fetch('active_bans')}; " \
       "standing entries #{before.dig('standing', 'entries')} -> #{after.dig('standing', 'entries')}"]
  end

  holds "refused: a monitor's JSON-mode reload emits empty stdout and a 403 JSON error on stderr" do
    stdout, stderr, status = Open3.capture3("timeout", "10", "setpriv", "--reuid=#{uid('nobody')}",
                                             "--regid=#{Etc.getgrnam('fail2zig').gid}", "--clear-groups",
                                             executable, "--socket", socket, "--output", "json", "reload")
    error = JSON.parse(stderr).fetch("error")
    [stdout.empty? && status.exitstatus == 1 && error.fetch("code") == 403,
     "stdout=#{stdout.inspect}; exit=#{status.exitstatus}; stderr error code=#{error.fetch('code')}"]
  end

  holds "accepted: the daemon logged each refusal and its policy is unchanged" do
    after = firewall_status(daemon)
    lookup_final = proof_json(daemon.fetch(:client).call("lookup", probe), "look up probe for final policy check")
    owners_final = proof_json(daemon.fetch(:client).call("list"), "read active owners for final policy check")
    entries = journal(daemon.fetch(:unit))
    logged = entries.scan(/attempted mutation tag \d+; refused/).size
    unknown = entries.scan(/unknown command tag [1235] from/).size
    same = after["active_bans"] == before["active_bans"] && after["generation"] == before["generation"] &&
           after.dig("standing", "entries") == before.dig("standing", "entries") && lookup_final.fetch("state") == "not_banned" &&
           owners_final.none? { |row| row.fetch("ip") == probe }
    [logged == 14 && unknown == 8 && same,
     "#{logged} refusals logged (expected 14); #{unknown} retired numbers logged as unknown (expected 8); initial list and lookup succeeded; final lookup=#{lookup_final.fetch('state')}; " \
       "active_bans #{before["active_bans"]} -> #{after["active_bans"]}; " \
     "standing entries #{before.dig("standing", "entries")} -> #{after.dig("standing", "entries")}"]
  end
end
