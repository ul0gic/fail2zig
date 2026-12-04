#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the daemon refuses a symlinked log and a log or log directory any user can write, while other jails keep reading.
# Holds: The daemon under test is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-084" do
  unit = "f2z-proof-logpath-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  shared = scratch_dir "shared", mode: 0o777
  team = scratch_dir "team", mode: 0o775
  private_dir = scratch_dir "private", mode: 0o700
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  failure = "sshd[4242]: Failed password for root from 192.0.2.10 port 50022 ssh2\n"

  # Why: The protected file stands in for a log another account must not reach; only the daemon's file access could read it.
  secret = "#{private_dir}/secret.log"
  File.write secret, failure * 3
  File.chmod 0o600, secret

  jails = {
    "plain" => "#{logs}/plain.log",
    "group" => "#{team}/group.log",
    "linked" => "#{logs}/linked.log",
    "shared" => "#{shared}/shared.log",
    "openfile" => "#{logs}/openfile.log",
    "rotated" => "#{logs}/rotated.log"
  }
  %w[plain group shared openfile rotated].each { |jail| File.write jails[jail], "" }
  File.chmod 0o664, jails["group"]
  File.chmod 0o646, jails["openfile"]
  File.symlink secret, jails["linked"]

  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    maxretry = 3
    findtime = 600
    bantime = 60
  TOML
  jails.each do |jail, path|
    File.write config, <<~TOML, mode: "a"
      [jails.#{jail}]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{path}"]
    TOML
  end

  jail_rows = lambda do
    result = fail2zig "--socket", socket, "jails", "--output", "json"
    return [] unless result.success?

    data = JSON.parse(result.output)
    data.is_a?(Hash) ? data.fetch("jails", []) : data
  end
  row = ->(jail) { jail_rows.call.find { |entry| entry["name"] == jail } || {} }
  describe = ->(entry) { "source_healthy=#{entry["source_healthy"].inspect} paused=#{entry["source_paused"].inspect} cause=#{entry["cause"].inspect}" }
  committed = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output).fetch("committed_records", 0) : 0
  end
  read = lambda do |jail|
    entry = row.call(jail)
    [entry["source_healthy"] == true && entry["source_paused"] == false, describe.call(entry)]
  end
  refused = lambda do |jail, cause|
    entry = row.call(jail)
    [entry["source_healthy"] == false && entry["source_paused"] == true && entry["cause"] == cause, describe.call(entry)]
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: The shipped unit grants CAP_DAC_READ_SEARCH to read protected logs, which is what makes a planted symlink worth refusing.
  accepts "the daemon starts with refused logs configured" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=AmbientCapabilities=CAP_DAC_READ_SEARCH", "--property=CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
            "--property=PrivateNetwork=yes", executable, "--config", config
  end

  File.write jails["plain"], failure * 3, mode: "a"
  File.write jails["group"], failure * 3, mode: "a"
  wait_until(10, "the accepted logs to be read") { committed.call >= 6 }

  holds("accepted: a root-owned log in a closed directory is read") { read.call("plain") }
  holds("accepted: a group-writable log in a group-writable directory is read") { read.call("group") }

  holds("refused: a symlink to a protected file") { refused.call("linked", "LogPathSymlink") }
  holds("refused: a log in a directory any user can write") { refused.call("shared", "LogPathWritableByOthers") }
  holds("refused: a log file any user can write") { refused.call("openfile", "LogPathWritableByOthers") }

  # Why: Rotation reopens the path, so a symlink swapped in after start must meet the same refusal as one present at start.
  File.unlink jails["rotated"]
  File.symlink secret, jails["rotated"]
  wait_until(10, "the swapped log to be refused") { row.call("rotated")["source_healthy"] == false }
  holds("refused: a log replaced by a symlink after start") { refused.call("rotated", "LogPathSymlink") }

  # Why: A refusal must not strand the source: once the operator fixes the path, a restart reads it like any other log.
  File.chmod 0o755, shared
  File.chmod 0o644, jails["openfile"]
  command "systemctl", "restart", unit
  before = committed.call
  File.write jails["shared"], failure * 3, mode: "a"
  File.write jails["openfile"], failure * 3, mode: "a"
  wait_until(15, "the fixed logs to be read") { committed.call >= before + 6 }
  holds("accepted: a fixed directory is read after a restart") { read.call("shared") }
  holds("accepted: a fixed file is read after a restart") { read.call("openfile") }
end
