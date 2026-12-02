#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves migration refuses a filter changed after planning and reads only regular configuration files, without blocking.
# Holds: The source configuration, database and destination state are scratch files the proof creates and removes.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-103" do
  token = SecureRandom.hex(4)
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  staging = scratch_dir "staging", owner: "fail2zig", mode: 0o700
  source = scratch_dir "source"
  logs = scratch_dir "logs"
  state = "#{run_dir}/state.sqlite"
  config = "#{run_dir}/config.toml"
  db = "#{source}/fail2ban.sqlite3"
  plan = "#{staging}/plan.json"

  File.write "#{logs}/auth.log", ""
  File.write "#{source}/jail.conf", <<~INI
    [DEFAULT]
    banaction = nftables
    [sshd]
    enabled = true
    filter = sshd
    backend = polling
    logpath = #{logs}/auth.log
    [dropbear]
    enabled = false
  INI
  overlay = "[Definition]\nignoreregex = ^.*from 192\\.0\\.2\\.2 .*$\n"
  # Why: An overlay on an enabled jail's filter is a planning blocker, so the edited-overlay case uses a disabled jail's filter.
  Dir.mkdir "#{source}/filter.d"
  File.write "#{source}/filter.d/dropbear.local", overlay
  # Why: These statements give the database the fail2ban schema version 4 layout the migration reads.
  command "sqlite3", db, <<~SQL
    CREATE TABLE fail2banDb(version INTEGER); INSERT INTO fail2banDb VALUES(4);
    CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1); INSERT INTO jails VALUES('sshd', 1);
    CREATE TABLE logs(jail TEXT NOT NULL, path TEXT, firstlinemd5 TEXT, lastfilepos INTEGER DEFAULT 0, UNIQUE(jail, path), UNIQUE(jail, path, firstlinemd5));
    CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON);
    CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail));
  SQL
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{state}"
    socket_path = "#{run_dir}/fail2zig.sock"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML

  migrate = lambda do |*args|
    command "setpriv", "--reuid=#{uid "fail2zig"}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups",
            executable, "migrate", *args, seconds: 30
  end
  unit = "f2z-proof-drift-#{token}.service"
  start_daemon unit, config
  command "systemctl", "stop", unit

  accepts "a plan is made for the stock sshd filter" do
    migrate.call "plan", "--source-dir", source, "--source-db", db, "--staging-dir", staging, "--out", plan,
                 "--continuity", "reset-replay", "--replay-window", "600"
  end

  cutover = lambda do |expected|
    result = migrate.call "cutover", "--plan", plan, "--state-file", state, "--staging-dir", staging, "--backend", "nftables"
    reason = result.output.lines.grep(/#{expected}/).first.to_s.strip
    [!result.success? && !reason.empty?, "exit #{result.status.exitstatus}: #{reason.empty? ? result.output.lines.map(&:strip).join(" | ")[0, 600] : reason}"]
  end

  holds "refused: cutover after an overlay present at planning was edited" do
    File.write "#{source}/filter.d/dropbear.local", overlay.sub("192\\.0\\.2\\.2", "192\\.0\\.2\\.3")
    outcome = cutover.call("filter-changed:dropbear")
    File.write "#{source}/filter.d/dropbear.local", overlay
    outcome
  end

  # Why: A .local overlay changes what the filter matches, so one written after planning makes the plan's classification stale.
  holds "refused: cutover after a filter overlay appeared since planning" do
    File.write "#{source}/filter.d/sshd.local", "[Definition]\nignoreregex = ^.*from 192\\.0\\.2\\.1 .*$\n"
    cutover.call("filter-changed:sshd")
  end

  holds "refused: a FIFO in place of a configuration file, without blocking" do
    File.unlink "#{source}/jail.conf"
    File.mkfifo "#{source}/jail.conf"
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = migrate.call "inspect", "--source-dir", source
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    [!result.success? && took < 10, format("exit %d after %.1f s: %s", result.status.exitstatus, took, result.first_line[0, 100])]
  end
end
