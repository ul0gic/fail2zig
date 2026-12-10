#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves changes to a same-named nftables table in another address family never alter what the daemon reports it enforces.
# Holds: The daemon under test enforces in its own network namespace, so the host's ruleset and installed service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-087" do
  unit = "f2z-proof-family-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  ours = "198.51.100.7"
  foreign = "203.0.113.99"

  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML

  netns = -> { "/proc/#{command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip}/ns/net" }
  nft = ->(*args) { command "nsenter", "--net=#{netns.call}", "nft", *args }
  status = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output) : {}
  end
  listed = -> { fail2zig("--socket", socket, "list").output }

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: The shipped unit's capabilities let the daemon program nftables; PrivateNetwork gives it a ruleset of its own (systemd.exec(5)).
  accepts "an enforcing daemon starts in its own network namespace" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=15", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH",
            "--property=PrivateNetwork=yes", executable, "--config", config
  end

  table = nft.call("list", "tables").output[/^table inet (\S+)$/, 1]
  fail2zig "--socket", socket, "ban", ours, "--jail", "sshd"
  wait_until(15, "the manual ban to be confirmed") { status.call.fetch("active_bans", 0) == 1 }

  holds "accepted: the daemon's ban is in its own inet set" do
    set = nft.call("list", "set", "inet", table.to_s, "banned_ipv4").output
    [!table.nil? && set.include?(ours), table ? "table inet #{table}" : "no inet table"]
  end

  # Why: nftables scopes a table by family (nft(8)), so an ip table with the same name and set is a different object.
  nft.call "add", "table", "ip", table.to_s
  nft.call "add", "set", "ip", table.to_s, "banned_ipv4", "{ type ipv4_addr; }"
  nft.call "add", "element", "ip", table.to_s, "banned_ipv4", "{ #{foreign}, #{ours} }"
  nft.call "delete", "element", "ip", table.to_s, "banned_ipv4", "{ #{ours} }"
  sleep 3

  holds "accepted: protection stays active after foreign-family changes" do
    current = status.call
    [current["protection"] == "active" && current["cause"] == "none", "protection=#{current["protection"]} cause=#{current["cause"]}"]
  end

  holds "accepted: the ban count is unchanged" do
    count = status.call.fetch("active_bans", -1)
    [count == 1, "active_bans=#{count}"]
  end

  accepts "an address added in the foreign table is not reported as a ban", without: foreign do
    Proof::Result.new(listed.call, nil)
  end

  holds "accepted: a delete in the foreign table leaves the daemon's ban in place" do
    set = nft.call("list", "set", "inet", table.to_s, "banned_ipv4").output
    [listed.call.include?(ours) && set.include?(ours), set.include?(ours) ? "#{ours} still in inet set" : "#{ours} missing"]
  end

  standing_ours = "198.51.100.8"
  standing_foreign = "203.0.113.98"
  confirmed = -> { status.call.dig("standing", "sets")&.all? { |row| row.fetch("confirmed") } }
  in_inet = -> { nft.call("list", "set", "inet", table.to_s, "standing_ipv4").output.include?(standing_ours) }
  fail2zig "--socket", socket, "ban", standing_ours, "--permanent", "--force"
  wait_until(15, "the permanent ban in the daemon's standing set") { confirmed.call && in_inet.call }
  reloads = -> { journal(unit).scan("is not confirmed").size }
  before_reloads = reloads.call
  nft.call "add", "set", "ip", table.to_s, "standing_ipv4", "{ type ipv4_addr; }"
  nft.call "add", "element", "ip", table.to_s, "standing_ipv4", "{ #{standing_foreign}, #{standing_ours} }"
  nft.call "delete", "element", "ip", table.to_s, "standing_ipv4", "{ #{standing_ours} }"
  nft.call "add", "set", "ip", table.to_s, "standing_marker", "{ type ipv6_addr; }"
  nft.call "add", "element", "ip", table.to_s, "standing_marker", "{ 2001:db8::98 }"
  sleep 3

  holds "accepted: the daemon's standing sets stay confirmed and unreloaded after foreign-family changes to same-named sets" do
    reloaded = reloads.call - before_reloads
    [confirmed.call && reloaded.zero? && in_inet.call, "confirmed=#{confirmed.call}; reload lines #{reloaded}; #{standing_ours} in the inet set=#{in_inet.call}"]
  end

  accepts "an address added to a foreign same-named standing set is not reported as standing", without: standing_foreign do
    Proof::Result.new(fail2zig("--socket", socket, "standing").output, nil)
  end
end
