#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a stored source checkpoint with the wrong SQLite storage class is refused instead of converted, so the source does not move.
# Holds: The state file belongs to a log-only transient daemon the proof creates, so no installed state is altered.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-096" do
  token = SecureRandom.hex(4)
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  log = "#{logs}/auth.log"
  socket = "#{run_dir}/fail2zig.sock"
  state = "#{run_dir}/state.sqlite"
  config = "#{run_dir}/config.toml"
  failure = "sshd[4242]: Failed password for root from 192.0.2.10 port 50022 ssh2\n"

  File.write log, ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{state}"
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
  units = %w[a b c].map { |n| "f2z-proof-ckpt-#{token}-#{n}.service" }
  sql = ->(statement) { command "sqlite3", state, statement }

  start_daemon units[0], config
  File.write log, failure * 3, mode: "a"
  wait_until(10, "the first records to commit") { status_json(socket).fetch("committed_records", 0) >= 3 }
  command "systemctl", "stop", units[0]

  accepts "a clean restart resumes from the stored checkpoint" do
    start_daemon units[1], config
  end
  committed = status_json(socket).fetch("committed_records", 0)
  command "systemctl", "stop", units[1]

  # Why: SQLite keeps 1.5 as REAL in an INTEGER-affinity column ("Datatypes In SQLite", section 3.1), which an untyped read would truncate.
  holds "refused: a checkpoint revision stored as REAL" do
    sql.call "UPDATE checkpoints SET revision = revision + 0.5 WHERE jail = 'sshd';"
    stored = sql.call("SELECT typeof(revision) FROM checkpoints WHERE jail = 'sshd';").output.strip
    start_daemon units[2], config
    sleep 2
    File.write log, failure * 3, mode: "a"
    sleep 2
    after = status_json(socket).fetch("committed_records", 0)
    refused = journal(units[2]).include?("InvalidRecord")
    [stored == "real" && refused && after == committed,
     "stored as #{stored}; InvalidRecord logged=#{refused}; committed #{committed} -> #{after}"]
  end
end
