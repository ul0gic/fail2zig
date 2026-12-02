#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves only one enforcing daemon can own a network namespace's firewall: a second one in the same namespace refuses to start.
# Holds: Both daemons run in a network namespace the proof creates and deletes, so the host firewall and service are untouched.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-065" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-nslock-#{token}"
  caps = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  logs = scratch_dir "logs"
  File.write "#{logs}/auth.log", ""
  configs = %w[first second].map do |name|
    dir = scratch_dir name, owner: "fail2zig", mode: 0o750
    File.write "#{dir}/config.toml", <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "#{dir}/fail2zig.sock"
      metrics_enabled = false
      firewall = "nftables"
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{logs}/auth.log"]
    TOML
    "#{dir}/config.toml"
  end
  units = %w[a b].map { |n| "f2z-proof-nslock-#{token}-#{n}.service" }

  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"

  accepts "the first enforcing daemon owns the namespace" do
    start_daemon units[0], configs[0], capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}"
  end

  holds "refused: a second enforcing daemon in the same namespace" do
    result = start_daemon units[1], configs[1], capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}"
    sleep 1
    line = journal(units[1]).lines.grep(/namespace|refusing to start/i).first.to_s.strip
    [!result.success? && !line.empty?, line.empty? ? "second start exit #{result.status.exitstatus}, no refusal line" : line[0, 140]]
  end

  holds "accepted: the first daemon keeps its tables after the refusal" do
    tables = command("ip", "netns", "exec", netns, "nft", "list", "tables").output
    active = command("systemctl", "is-active", units[0]).output.strip
    [active == "active" && tables.include?("inet f2z_"), "first unit #{active}; #{tables.lines.grep(/f2z_/).size} owned table(s)"]
  end
end
