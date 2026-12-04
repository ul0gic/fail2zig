#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a deleted owned nftables table stops status claiming freshness at once and comes back with every ban, without a restart.
# Holds: The daemon enforces in its own network namespace, so every destructive nft command touches only that namespace's ruleset.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-102" do
  unit = "f2z-proof-table-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  bans = %w[198.51.100.31 198.51.100.32 198.51.100.33]

  File.write "#{logs}/auth.log", ""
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

  nft = lambda do |*args|
    pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip
    command "nsenter", "--net=/proc/#{pid}/ns/net", "nft", *args
  end
  ruleset = -> { nft.call("list", "ruleset").output }
  table = -> { ruleset.call[/^table inet (f2z_\S+)/, 1] }
  knowledge = -> { fail2zig("--socket", socket, "status").output[/^Knowledge:\s*(\S+)/, 1].to_s }
  all_bans_live = -> { bans.all? { |ip| ruleset.call.include?(ip) } }
  # Why: The budget the user set is 2 s from deletion to status no longer claiming freshness.
  leaves_fresh_within = lambda do |seconds|
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    until knowledge.call != "fresh"
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) - started > seconds
      sleep 0.05
    end
    Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end
  recovers = lambda do |name, *destroy|
    holds "accepted: after #{name}, status leaves fresh within 2 s and every ban returns without a restart" do
      wait_until(70, "status to be fresh before #{name}") { knowledge.call == "fresh" }
      main_pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip
      nft.call(*destroy.map { |a| a == :table ? table.call.to_s : a })
      left = leaves_fresh_within.call(2.0)
      wait_until(60, "the bans to return after #{name}") { all_bans_live.call }
      same_process = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip == main_pid
      [!left.nil? && same_process, left ? format("not fresh after %.2f s; all %d bans back; same process", left, bans.size) : "still fresh after 2 s"]
    end
  end

  start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  bans.each { |ip| fail2zig "--socket", socket, "ban", ip, "--jail", "sshd" }

  holds "accepted: the daemon's bans are in its own table" do
    wait_until(15, "the manual bans in the kernel") { all_bans_live.call }
    [true, "#{bans.size} bans in table inet #{table.call}"]
  end

  recovers.call "nft delete table", "delete", "table", "inet", :table
  recovers.call "nft flush ruleset", "flush", "ruleset"
  recovers.call "nft destroy table", "destroy", "table", "inet", :table

  holds "accepted: a ban removed with nft destroy element returns without waiting for the audit" do
    nft.call "destroy", "element", "inet", table.call.to_s, "banned_ipv4", "{ #{bans.first} }"
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    wait_until(20, "the destroyed element to return") { ruleset.call.include?(bans.first) }
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    [took < 20, format("element back after %.1f s", took)]
  end

  holds "refused: rebuilding a table whose rules another tool flushed" do
    wait_until(70, "status to be fresh before the flush") { knowledge.call == "fresh" }
    nft.call "flush", "table", "inet", table.call.to_s
    sleep 3
    wait_until(70, "the audit to notice the flushed table") { fail2zig("--socket", socket, "status").output.match?(/ForeignState|unknown/) }
    status = fail2zig("--socket", socket, "status").output
    chains_rules = ruleset.call.scan(/^\s*(ip saddr|ip6 saddr)/).size
    [status.include?("ForeignState") && chains_rules.zero?, "status names #{status[/ForeignState|InstallationLost|unknown/]}; #{chains_rules} rules recreated"]
  end

  # Why: Every administrative mutation is audited; firewall withdraw was one of four that wrote no audit line.
  holds "accepted: firewall withdraw writes an audit line" do
    fail2zig "--socket", socket, "firewall", "withdraw"
    line = journal(unit).lines.grep(/audit: command="firewall withdraw"/).first.to_s.strip
    [!line.empty?, line.empty? ? "no audit line" : line[0, 120]]
  end
end
