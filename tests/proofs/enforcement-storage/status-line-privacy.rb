#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the daemon reports readiness to systemd and keeps its status line, which every local user can read, current and path-free.
# Holds: The daemon under test is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-083" do
  unit = "f2z-proof-status-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  log_dir = scratch_dir "logs"
  log = "#{log_dir}/private-app-auth.log"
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
    maxretry = 3
    findtime = 600
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML

  status_text = -> { command "systemctl", "show", unit, "--property=StatusText", "--value", as: "nobody" }
  daemon = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output) : {}
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: A Type=notify start job completes only when the daemon sends READY=1 (systemd.service(5)), so active means readiness arrived.
  accepts "readiness reaches systemd through its notification socket" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=PrivateNetwork=yes", executable, "--config", config
  end

  accepts "status line names the protection state of a log-only daemon", with: "Log-only; 1 jail" do
    status_text.call
  end

  File.write log, "sshd[4242]: Failed password for root from 192.0.2.10 port 50022 ssh2\n" * 3
  wait_until(10, "the daemon to commit the records") { daemon.call.fetch("committed_records", 0) >= 3 }
  File.truncate log, 0
  wait_until(10, "the source to report paused") { daemon.call.fetch("paused_sources", 0) == 1 }
  paused = "Degraded (SourcePaused); 1 source paused: sshd"
  line = nil
  wait_until(10, "the status line to follow the pause") do
    line = status_text.call
    line.success? && line.output.include?(paused)
  end
  accepts("status line follows a source that pauses while running", with: paused) { line }
  accepts("status line any user can read carries no log path", with: paused, without: log_dir) { line }

  accepts "administrators still see the path through fail2zig status", with: log do
    fail2zig "--socket", socket, "status"
  end
end
