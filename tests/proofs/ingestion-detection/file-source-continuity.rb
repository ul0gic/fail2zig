#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a file source follows rotation, also while stopped, and by default pauses on truncation or a replacement found at start.
# Holds: Every daemon is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-040" do
  token = SecureRandom.hex(4)
  logs = scratch_dir "logs"
  # Why: Under timestamp = "undated" the sshd filter matches the message body alone, so the lines carry no syslog prefix.
  failure = "Failed password for root from 192.0.2.10 port 50022 ssh2\n"

  daemon = lambda do |name, maxretry:, policy: nil|
    dir = scratch_dir name, owner: "fail2zig", mode: 0o750
    log = "#{logs}/#{name}.log"
    File.write log, ""
    config = "#{dir}/config.toml"
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "#{dir}/fail2zig.sock"
      metrics_enabled = false
      [defaults]
      enforce = false
      maxretry = #{maxretry}
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      #{policy ? %(on_truncation = "#{policy}") : ""}
      logpath = ["#{log}"]
    TOML
    d = { log: log, socket: "#{dir}/fail2zig.sock", config: config, unit: "f2z-proof-cont-#{token}-#{name}" }
    d[:start] = ->(n) { start_daemon "#{d[:unit]}-#{n}.service", config }
    d[:start].call(1)
    d
  end
  status = ->(d) { status_json(d[:socket]) }
  records = ->(d) { status.call(d).fetch("committed_records", 0) }
  decisions = ->(d) { status.call(d).fetch("decisions_total", 0) }
  source_row = ->(d) { status.call(d).fetch("sources", []).first.to_h }

  holds "accepted: a rename rotation is followed to the old file's end and the new file is read" do
    d = daemon.call("rotate", maxretry: 4)
    File.write d[:log], failure * 2, mode: "a"
    wait_until(10, "the first two lines") { records.call(d) >= 2 }
    File.rename d[:log], "#{d[:log]}.1"
    File.write d[:log], failure
    File.write "#{d[:log]}.1", failure, mode: "a"
    wait_until(10, "a decision from all four failures") { decisions.call(d) >= 1 }
    [decisions.call(d) == 1, "decisions #{decisions.call(d)}, records #{records.call(d)}"]
  end

  holds "accepted: a log rotated while the daemon is stopped is followed from its checkpoint at the next start" do
    d = daemon.call("downtime", maxretry: 3)
    File.write d[:log], failure * 2, mode: "a"
    wait_until(10, "the first two lines") { records.call(d) >= 2 }
    command "systemctl", "stop", "#{d[:unit]}-1.service"
    File.write d[:log], failure, mode: "a"
    File.rename d[:log], "#{d[:log]}.1"
    File.write d[:log], ""
    d[:start].call(2)
    wait_until(10, "the line written while stopped") { decisions.call(d) >= 1 }
    [decisions.call(d) == 1, "decisions #{decisions.call(d)} after restart, records #{records.call(d)}"]
  end

  holds "refused: a truncation in place being read on under the default policy" do
    d = daemon.call("truncate", maxretry: 3)
    File.write d[:log], failure * 2, mode: "a"
    wait_until(10, "the first two lines") { records.call(d) >= 2 }
    # Why: A file regrown past the committed offset with the same first bytes is indistinguishable from growth, so it is cut shorter here.
    File.truncate d[:log], 0
    File.write d[:log], "x\n"
    wait_until(10, "the source to pause") { status.call(d).fetch("paused_sources", 0) == 1 }
    File.write d[:log], failure * 3, mode: "a"
    sleep 2
    row = source_row.call(d)
    [row["state"] == "paused" && row["loss_reason"] == "truncated" && decisions.call(d).zero?,
     "state #{row["state"]}, loss_reason #{row["loss_reason"]}, decisions #{decisions.call(d)}"]
  end

  # Why: A running daemon holds the old file open and reads it to its end, so a replacement is a loss only when found at the next start.
  holds "refused: a log replaced while the daemon is stopped being read on under the default policy" do
    d = daemon.call("replace", maxretry: 3)
    File.write d[:log], failure * 2, mode: "a"
    wait_until(10, "the first two lines") { records.call(d) >= 2 }
    command "systemctl", "stop", "#{d[:unit]}-1.service"
    # Why: Renaming a new file over the log guarantees a new inode; unlink then create can reuse the old inode number.
    File.write "#{d[:log]}.new", failure * 3
    File.rename "#{d[:log]}.new", d[:log]
    d[:start].call(2)
    wait_until(10, "the source to pause") { status.call(d).fetch("paused_sources", 0) == 1 }
    row = source_row.call(d)
    [row["state"] == "paused" && row["loss_reason"] == "replaced" && decisions.call(d).zero?,
     "state #{row["state"]}, loss_reason #{row["loss_reason"]}, decisions #{decisions.call(d)}"]
  end

  holds "accepted: under on_truncation = \"restart\" a truncation is read again from the start and recorded as a loss" do
    d = daemon.call("restart", maxretry: 3, policy: "restart")
    File.write d[:log], failure * 2, mode: "a"
    wait_until(10, "the first two lines") { records.call(d) >= 2 }
    File.truncate d[:log], 0
    File.write d[:log], "x\n"
    wait_until(10, "the loss to be recorded") { fail2zig("--socket", d[:socket], "status").output.include?("Loss events") }
    File.write d[:log], failure * 3, mode: "a"
    wait_until(10, "a decision from the rewritten file") { decisions.call(d) >= 1 }
    text = fail2zig("--socket", d[:socket], "status").output
    [text.include?("Loss events") && status.call(d).fetch("paused_sources", 0).zero?, text.lines.grep(/Loss events/).first.to_s.strip]
  end
end
