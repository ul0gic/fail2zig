#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a daemon that cannot read the host's addresses at start still starts, reports the failure in status, and logs it once.
# Holds: The daemon under test is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-093" do
  unit = "f2z-proof-hostread-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"

  File.write "#{logs}/auth.log", ""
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
    logpath = ["#{logs}/auth.log"]
  TOML

  journal = -> { command("journalctl", "-u", unit, "--no-pager", "-o", "cat").output }
  status = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output) : {}
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: RestrictAddressFamilies without AF_NETLINK makes the RTM_GETADDR dump fail at its socket (systemd.exec(5)).
  accepts "the daemon becomes ready although it cannot read the host's addresses" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "--property=PrivateNetwork=yes",
            executable, "--config", config
  end

  holds "refused: status never claims the host's addresses were read" do
    current = status.call
    [current["host_addresses"] == "unreadable" && !current["host_addresses_cause"].to_s.empty?,
     "host_addresses=#{current["host_addresses"].inspect} cause=#{current["host_addresses_cause"].inspect}"]
  end

  accepts "status text tells the operator the read is being retried", with: "Host addresses: unreadable" do
    fail2zig "--socket", socket, "status"
  end

  holds "accepted: the failure is logged once while retries continue" do
    sleep 8
    count = journal.call.scan("this host's addresses could not be read").size
    [count == 1, "start failure logged #{count} time(s) after 8 s of retries"]
  end
end
