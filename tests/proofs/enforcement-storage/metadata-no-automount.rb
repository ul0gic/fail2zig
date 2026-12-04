#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves every file-status lookup the daemon makes passes AT_NO_AUTOMOUNT, so a lookup never mounts an automount point.
# Holds: The traced daemon is a log-only transient unit in its own network namespace, removed with its trace when the proof ends.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-088" do
  unit = "f2z-proof-automount-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  log = "#{logs}/app.log"
  trace = "#{run_dir}/statx.trace"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"

  File.write log, ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML

  committed = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output).fetch("committed_records", 0) : 0
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: statx(2) mounts an automount point at the final component unless AT_NO_AUTOMOUNT is set, which stat(2) never does.
  accepts "the daemon starts under a system-call trace" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=all",
            "--property=TimeoutStartSec=15", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=AmbientCapabilities=CAP_DAC_READ_SEARCH", "--property=CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
            "--property=PrivateNetwork=yes", "/usr/bin/strace", "-f", "-e", "trace=statx", "-o", trace,
            executable, "--config", config
  end

  File.write log, "sshd[4242]: Failed password for root from 192.0.2.10 port 50022 ssh2\n" * 3, mode: "a"
  wait_until(15, "the traced daemon to commit the records") { committed.call >= 3 }

  holds "accepted: the trace saw the daemon's file-status lookups" do
    calls = File.readlines(trace).grep(/statx\(/)
    [calls.size >= 3, "#{calls.size} statx calls traced"]
  end

  # Why: A call with an empty path and AT_EMPTY_PATH stats an open descriptor and resolves no path, so it cannot reach a mount point.
  holds "refused: a path lookup without AT_NO_AUTOMOUNT" do
    lookups = File.readlines(trace).grep(/statx\(/).reject { |call| call.include?(', "", ') }
    missing = lookups.reject { |call| call.include?("AT_NO_AUTOMOUNT") }
    [lookups.any? && missing.empty?, missing.empty? ? "all #{lookups.size} path lookups pass AT_NO_AUTOMOUNT" : missing.first.strip[0, 160]]
  end
end
