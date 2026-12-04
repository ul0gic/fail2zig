#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves recidive still receives every confirmed ban when the daemon is killed while the history consumer is behind.
# Holds: Each daemon enforces in a network namespace the proof creates and deletes; the host firewall and service are untouched.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-022" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-history-#{token}"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  log = "#{logs}/auth.log"
  attacker = "192.0.2.77"
  # Why: Under undated the sshd patterns see the whole line and are anchored at the message body, so the line carries no tag.
  failure = "Failed password for root from #{attacker} port 50022 ssh2\n"

  File.write log, ""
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
    maxretry = 1
    findtime = 600
    bantime = 4
    logpath = ["#{log}"]
    [jails.recidive]
    filter = "recidive"
    source = "internal"
    maxretry = 3
    findtime = 600
    bantime = 600
  TOML

  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  generation = 0
  # Why: Each start uses a new transient unit, since systemd removes a transient unit once its process is killed.
  start = lambda do
    generation += 1
    unit = "f2z-proof-history-#{token}-#{generation}.service"
    start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH], network: "NetworkNamespacePath=/run/netns/#{netns}"
    unit
  end
  # Why: SIGKILL gives the daemon no chance to finish a transaction or advance a checkpoint, the interruption the control must survive.
  crash = ->(unit) { command "systemctl", "kill", "--signal=KILL", unit }
  banned_in = ->(jail) { fail2zig("--socket", socket, "list").output.lines.any? { |l| l.include?(attacker) && l.include?(jail) } }
  sshd_bans = -> { fail2zig("--socket", socket, "--output", "plain", "history", "--jail", "sshd").output.lines.count { |l| l.include?(attacker) } }
  ban_once = lambda do
    wait_until(30, "the previous sshd ban to expire") { !banned_in.call("sshd") }
    File.write log, failure, mode: "a"
  end

  unit = start.call
  ban_once.call
  wait_until(15, "the first sshd ban") { banned_in.call("sshd") }

  ban_once.call
  crash.call unit
  unit = start.call

  holds "accepted: a ban whose line was read just before a kill is confirmed after the restart" do
    wait_until(30, "the second sshd ban after the restart") { sshd_bans.call >= 2 }
    [true, "sshd history holds #{sshd_bans.call} bans of #{attacker}"]
  end

  ban_once.call
  wait_until(15, "the third sshd ban") { banned_in.call("sshd") }
  crash.call unit
  unit = start.call

  holds "accepted: recidive bans after the third confirmed ban although the daemon was killed while consuming history" do
    wait_until(30, "the recidive ban") { banned_in.call("recidive") }
    [true, "recidive banned #{attacker} after #{sshd_bans.call} sshd bans and two kills"]
  end

  holds "refused: a duplicate or lost sshd ban across the kills" do
    count = sshd_bans.call
    [count == 3, "sshd history holds #{count} bans of #{attacker}; expected 3"]
  end
end
