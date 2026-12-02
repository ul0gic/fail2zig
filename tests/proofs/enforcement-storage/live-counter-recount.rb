#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves each start recounts the live-ban counter from the owner rows, corrects a drifted count and escalates when drift repeats.
# Holds: The daemon, its state file and firewall live in a network namespace and scratch directory the proof creates and deletes.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-113" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-count-#{token}"
  dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  File.write "#{logs}/auth.log", ""
  config = "#{dir}/config.toml"
  socket = "#{dir}/fail2zig.sock"
  state = "#{dir}/state.sqlite"
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{state}"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [defaults]
    bantime = 3600
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML
  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  caps = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  run = 0
  unit = nil
  start = lambda do
    run += 1
    unit = "f2z-proof-count-#{token}-#{run}.service"
    start_daemon unit, config, capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}"
  end
  stop = -> { command "systemctl", "stop", unit, seconds: 20 }
  client = ->(*args) { command "ip", "netns", "exec", netns, executable, "--socket", socket, *args }
  sql = ->(query) { command("sqlite3", "-readonly", state, query).output.strip }
  stored = -> { sql.call("SELECT live, mismatch_streak FROM effect_owner_live WHERE id = 1;") }
  owners = -> { sql.call("SELECT count(*) FROM effect_owners WHERE lease_kind <> 0;").to_i }
  # Why: The counter is kept by triggers on the owner table, so a direct update stands in for any writer that bypasses them.
  drift = -> { command "sqlite3", state, "UPDATE effect_owner_live SET live = live + 5 WHERE id = 1;" }
  counter_lines = -> { journal(unit).lines.grep(/live-owner counter/).map(&:strip) }

  start.call
  %w[198.18.0.1 198.18.0.2 198.18.0.3].each { |address| client.call "ban", address, "--jail", "sshd" }
  wait_until(10, "three live bans") { status_json(socket).fetch("active_bans", 0) == 3 }
  stop.call

  holds "accepted: a clean restart keeps the counter and logs no counter warning" do
    start.call
    lines = counter_lines.call
    stop.call
    [lines.empty? && stored.call == "#{owners.call}|0", "stored #{stored.call}, owners #{owners.call}, warnings #{lines.size}"]
  end

  holds "refused: a drifted counter surviving the next start" do
    drift.call
    drifted = stored.call
    start.call
    banned = status_json(socket).fetch("active_bans", -1)
    lines = counter_lines.call
    stop.call
    [stored.call == "#{owners.call}|1" && banned == owners.call && lines.any? { |l| l.include?("did not match") },
     "drifted #{drifted} -> stored #{stored.call}, active_bans #{banned}; #{lines.first.to_s[0, 100]}"]
  end

  holds "accepted: drift again on the next start is logged as a writer bypassing the counter" do
    drift.call
    start.call
    lines = counter_lines.call
    stop.call
    [stored.call == "#{owners.call}|2" && lines.any? { |l| l.include?("again (2 consecutive startups)") }, lines.first.to_s[0, 140]]
  end

  holds "accepted: a clean start after the drift resets the streak without a warning" do
    start.call
    lines = counter_lines.call
    stop.call
    [stored.call == "#{owners.call}|0" && lines.empty?, "stored #{stored.call}, warnings #{lines.size}"]
  end
end
