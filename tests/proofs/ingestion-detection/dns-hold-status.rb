#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a line held for a hostname answer shows as a waiting source with its cause and age, and clears on the first definite answer.
# Holds: The daemon and both test resolvers run in a network namespace the proof creates and deletes; nothing leaves the host.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-105" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-dns-#{token}"
  unit = "f2z-proof-dns-#{token}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  rules = scratch_dir "rules"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  log = "#{logs}/app.log"

  File.write log, ""
  File.write "#{rules}/app.json", JSON.generate(
    id: "login", source: "app", format: "template", template: "login failed for {host:hostname} user {user:word}",
    subject: "host", subject_kind: "hostname", conditions: [{ field: "user", text: "root" }]
  )
  File.chmod 0o644, "#{rules}/app.json"
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    dns_server = "127.0.0.1"
    dns_port = 5353
    [defaults]
    enforce = false
    [jails.app]
    filter = "app"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
    rule_files = ["#{rules}/app.json"]
  TOML

  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  # Why: A resolver that reads queries and never replies makes every lookup time out, the case the hold exists for.
  silent = background "ip", "netns", "exec", netns, "ruby", "-rsocket", "-e",
                      "s = UDPSocket.new; s.bind('127.0.0.1', 5353); loop { s.recvfrom(512) }"
  start_daemon unit, config, network: "NetworkNamespacePath=/run/netns/#{netns}"
  held = -> { status_json(socket).fetch("sources", []).find { |row| row["jail"] == "app" && row["state"] == "waiting" } }

  File.write log, "login failed for attacker.example user root\n", mode: "a"

  holds "accepted: a held line shows as a waiting source naming the resolver's cause" do
    wait_until(20, "the source to show as held") { held.call }
    row = held.call
    [row["cause"] == "DnsUnresolved" && !row["resolver_cause"].to_s.empty?, "cause #{row["cause"]}, resolver #{row["resolver_cause"]}"]
  end

  holds "accepted: the hold's age grows and protection is not degraded" do
    first = held.call.fetch("held_ms")
    sleep 3
    second = held.call.fetch("held_ms")
    protection = status_json(socket)["protection"]
    [second > first && protection != "degraded", "held_ms #{first} -> #{second}; protection #{protection}"]
  end

  holds "accepted: the table and plain outputs name the hold" do
    table = fail2zig("--socket", socket, "status").output.lines.grep(/^Waiting: app /).first.to_s.strip
    plain = fail2zig("--socket", socket, "status", "--output", "plain").output.lines.grep(/^source_dns_hold\tapp\t/).first.to_s.strip
    fields = plain.split("\t")
    [!table.empty? && fields.size == 5 && fields[2] == log && !fields[3].empty? && fields[4].to_i.positive?, "table #{table[0, 40]}; plain #{fields.drop(3).inspect}"]
  end

  Process.kill "TERM", silent
  Process.wait silent
  # Why: An address record with a nonzero TTL is a cacheable, definite answer (RFC 1035 section 3.2.1), so it must release the hold.
  background "ip", "netns", "exec", netns, "ruby", "-rsocket", "-rresolv", "-e", <<~RUBY
    s = UDPSocket.new; s.bind("127.0.0.1", 5353)
    log = File.open("#{logs}/resolver.txt", "a"); log.sync = true
    loop do
      data, peer = s.recvfrom(512)
      reply = Resolv::DNS::Message.decode(data)
      log.puts reply.question.map { |name, type| name.to_s + " " + type.name.split("::").last }.join(",")
      reply.qr = 1; reply.ra = 1
      name, type = reply.question.first
      reply.add_answer(name, 300, Resolv::DNS::Resource::IN::A.new("192.0.2.200")) if type == Resolv::DNS::Resource::IN::A
      reply.add_answer(name, 300, Resolv::DNS::Resource::IN::AAAA.new("2001:db8::200")) if type == Resolv::DNS::Resource::IN::AAAA
      s.send(reply.encode, 0, peer[3], peer[1])
    end
  RUBY

  holds "accepted: the first definite answer clears the hold" do
    cleared = begin
      wait_until(20, "the hold to clear") { held.call.nil? }
      true
    rescue RuntimeError
      false
    end
    queries = File.exist?("#{logs}/resolver.txt") ? File.read("#{logs}/resolver.txt").lines.map(&:strip).uniq : []
    [cleared, "cleared=#{cleared}; resolver saw #{queries.first(4).inspect}; row #{JSON.generate(held.call.to_h)[0, 120]}"]
  end
end
