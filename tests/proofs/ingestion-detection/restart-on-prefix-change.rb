#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a log whose first bytes change restarts from offset 0 under on_truncation = "restart" and pauses under the default.
# Holds: Both daemons are log-only transient units in their own network namespaces, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-101" do
  token = SecureRandom.hex(4)
  logs = scratch_dir "logs"
  failure = "sshd[4242]: Failed password for root from 192.0.2.10 port 50022 ssh2\n"

  daemon = lambda do |name, policy|
    dir = scratch_dir name, owner: "fail2zig", mode: 0o750
    log = "#{logs}/#{name}.log"
    File.write log, ""
    File.write "#{dir}/config.toml", <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "#{dir}/fail2zig.sock"
      metrics_enabled = false
      [defaults]
      enforce = false
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      #{policy ? %(on_truncation = "#{policy}") : ""}
      logpath = ["#{log}"]
    TOML
    start_daemon "f2z-proof-prefix-#{token}-#{name}.service", "#{dir}/config.toml"
    { log: log, socket: "#{dir}/fail2zig.sock" }
  end
  # Why: Overwriting the first byte in place keeps the inode and size, so only the prefix digest tells the daemon the file changed.
  change_prefix = lambda do |log|
    command "bash", "-c", "printf X | dd of='#{log}' conv=notrunc bs=1 count=1 status=none"
  end

  restart = daemon.call("restart", "restart")
  refuse = daemon.call("refuse", nil)
  [restart, refuse].each { |d| File.write d[:log], failure * 3, mode: "a" }
  wait_until(10, "both daemons to read the first lines") do
    [restart, refuse].all? { |d| status_json(d[:socket]).fetch("committed_records", 0) >= 3 }
  end

  holds "accepted: under restart a changed prefix is read again from the start and recorded as a loss" do
    before = status_json(restart[:socket]).fetch("committed_records", 0)
    change_prefix.call restart[:log]
    File.write restart[:log], failure, mode: "a"
    wait_until(10, "the restarted source to read on") { status_json(restart[:socket]).fetch("committed_records", 0) > before }
    text = fail2zig("--socket", restart[:socket], "status").output
    [text.include?("Loss events"), text.lines.grep(/Loss events|paused/i).first.to_s.strip]
  end

  holds "refused: under the default policy a changed prefix is read on without the operator" do
    change_prefix.call refuse[:log]
    File.write refuse[:log], failure, mode: "a"
    wait_until(10, "the default source to pause") { status_json(refuse[:socket]).fetch("paused_sources", 0) == 1 }
    row = status_json(refuse[:socket]).fetch("sources", []).first.to_h
    [row["state"] == "paused" && row["loss_reason"] == "prefix_changed", "state #{row["state"]}, cause #{row["cause"]}, loss_reason #{row["loss_reason"]}"]
  end
end
