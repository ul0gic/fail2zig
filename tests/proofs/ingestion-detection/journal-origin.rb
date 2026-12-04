#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a journal jail counts only entries the trusted sshd executable wrote, never the same text from another program.
# Holds: The daemon is log-only in its own network namespace; the forged and genuine entries are ordinary journal lines from this host.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-038" do
  unit = "f2z-proof-journal-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  forged_address = "192.0.2.66"
  host_address = command("hostname", "-I").output.split.first.to_s

  # Why: ignoreself is off so the target's own address, the only peer a local ssh attempt can have, is counted.
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    ignoreself = false
    maxretry = 2
    findtime = 600
    bantime = 60
    [jails.sshd]
    filter = "sshd"
    source = "journald"
    journal_executables = ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"]
  TOML

  decisions = lambda do
    result = fail2zig "--socket", socket, "jails", "--output", "json"
    rows = result.success? ? JSON.parse(result.output) : []
    (rows.find { |row| row["name"] == "sshd" } || {}).fetch("decisions", -1)
  end

  accepts "a journal jail with an sshd origin profile starts" do
    start_daemon unit, config, extra: ["SupplementaryGroups=systemd-journal"]
  end
  sleep 2

  holds "refused: sshd-shaped lines written by another program" do
    3.times do
      command "systemd-cat", "-t", "sshd", "bash", "-c",
              "echo 'Failed password for root from #{forged_address} port 50022 ssh2'"
    end
    sleep 4
    count = decisions.call
    [count.zero?, "decisions=#{count} after three forged failures from #{forged_address}"]
  end

  holds "accepted: genuine sshd failures from the same host make a decision" do
    3.times do
      command "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
              "-o", "PreferredAuthentications=password", "f2z-proof-nouser@#{host_address}", "true", seconds: 15
    end
    wait_until(20, "a decision from the genuine sshd entries") { decisions.call >= 1 }
    [true, "decisions=#{decisions.call} after genuine failures from #{host_address}"]
  end
end
