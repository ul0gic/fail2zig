#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves rollback resumes a completed swap, refuses a changed source, and treats lookup or record failures as retryable.
# Holds: Each scenario's source, staging, daemon and firewall live in files and a network namespace the proof creates and deletes.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-111" do
  # Does:  Builds one fail2ban source, plans, stages and activates a migration, then stops the daemon so the rollback can run offline.
  scenario = lambda do |name, tmpfs: false|
    token = SecureRandom.hex(4)
    netns = "f2z-proof-rb-#{token}"
    units = %w[a b].map { |n| "f2z-proof-rb-#{token}-#{n}.service" }
    run_dir = scratch_dir "#{name}-run", owner: "fail2zig", mode: 0o750
    staging = scratch_dir "#{name}-staging", owner: "fail2zig", mode: 0o700
    if tmpfs
      # Why: A small tmpfs of its own lets the proof fill staging without touching the host's filesystems.
      command "mount", "-t", "tmpfs", "-o", "size=8m,mode=0700,uid=#{uid "fail2zig"},gid=#{Etc.getgrnam("fail2zig").gid}", "tmpfs", staging
      on_exit { command "umount", "-l", staging }
    end
    source = scratch_dir "#{name}-source", owner: "fail2zig", mode: 0o750
    logs = scratch_dir "#{name}-logs"
    s = { netns: netns, staging: staging, db: "#{source}/fail2ban.sqlite3", plan: "#{staging}/plan.json",
          state: "#{run_dir}/state.sqlite", socket: "#{run_dir}/fail2zig.sock" }
    config = "#{run_dir}/config.toml"

    File.write "#{logs}/auth.log", ""
    File.write "#{source}/jail.conf", <<~INI
      [DEFAULT]
      bantime = 1h
      findtime = 10m
      maxretry = 5
      banaction = nftables
      [sshd]
      enabled = true
      backend = polling
      logpath = #{logs}/auth.log
    INI
    # Why: These statements give the database the fail2ban schema version 4 layout the migration reads, with one active ban.
    command "sqlite3", s[:db], <<~SQL
      CREATE TABLE fail2banDb(version INTEGER); INSERT INTO fail2banDb VALUES(4);
      CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1); INSERT INTO jails VALUES('sshd', 1);
      CREATE TABLE logs(jail TEXT NOT NULL, path TEXT, firstlinemd5 TEXT, lastfilepos INTEGER DEFAULT 0, UNIQUE(jail, path), UNIQUE(jail, path, firstlinemd5));
      CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON);
      CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail));
      INSERT INTO bans VALUES('sshd', '192.0.2.10', strftime('%s','now') - 60, 3600, 1, '{"failures": 5}');
      INSERT INTO bips SELECT ip, jail, timeofban, bantime, bancount, data FROM bans;
    SQL
    # Why: The rollback renames inside the source directory, so the source belongs to the migrating account; no capability is granted.
    command "chown", "fail2zig:fail2zig", s[:db]
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{s[:state]}"
      socket_path = "#{s[:socket]}"
      metrics_enabled = false
      firewall = "nftables"
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{logs}/auth.log"]
    TOML

    on_exit { command "ip", "netns", "delete", netns }
    command "ip", "netns", "add", netns
    command "ip", "-n", netns, "link", "set", "lo", "up"
    caps = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
    daemon = ->(unit) { start_daemon unit, config, capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}" }
    # Why: Migration runs as the account that owns the destination state, inside the namespace whose firewall it hands over.
    s[:migrate] = lambda do |*args, fault: nil|
      env = fault ? ["env", "F2Z_MIGRATE_FAULT=#{fault}"] : []
      command "nsenter", "--net=/run/netns/#{netns}", "setpriv", "--reuid=#{uid "fail2zig"}", "--regid=#{Etc.getgrnam("fail2zig").gid}",
              "--clear-groups", *env, executable, "migrate", *args, seconds: 60
    end
    common = ["--plan", s[:plan], "--state-file", s[:state], "--staging-dir", staging, "--backend", "nftables", "--socket", s[:socket]]
    s[:rollback] = ->(fault: nil) { s[:migrate].call("rollback", *common, "--run-id", s[:run_id].to_s, fault: fault) }

    daemon.call units[0]
    command "systemctl", "stop", units[0]
    s[:migrate].call "plan", "--source-dir", source, "--source-db", s[:db], "--staging-dir", staging, "--out", s[:plan],
                     "--continuity", "reset-replay", "--replay-window", "600"
    staged = s[:migrate].call("cutover", *common)
    s[:run_id] = staged.output[/run ([0-9a-f]{16,})/, 1]
    daemon.call units[1]
    s[:activated] = s[:migrate].call("cutover", *common, "--run-id", s[:run_id].to_s)
    command "systemctl", "stop", units[1]
    s[:tag] = s[:run_id].to_s[0, 16]
    s
  end

  resumed = scenario.call "resume"
  holds "setup: a migration run is planned, staged and activated" do
    ok = !resumed[:run_id].nil? && resumed[:activated].success?
    [ok, "run #{resumed[:run_id].inspect}, activation exit #{resumed[:activated].status.exitstatus}"]
  end

  holds "setup: a rollback killed after the swap and before the marker leaves the restored source and no marker" do
    killed = resumed[:rollback].call(fault: "rollback_marker")
    st = resumed[:staging]
    marker = File.exist?("#{st}/restored-#{resumed[:tag]}")
    record = File.exist?("#{st}/restoring-#{resumed[:tag]}")
    kept = File.exist?("#{resumed[:db]}.pre-rollback-#{resumed[:tag]}")
    [killed.status.exitstatus == 137 && !marker && record && kept,
     "exit #{killed.status.exitstatus}; marker=#{marker} record=#{record} kept=#{kept}"]
  end

  holds "accepted: the rerun recognises the completed swap, writes the marker and asks for the release" do
    rerun = resumed[:rollback].call
    marker = File.exist?("#{resumed[:staging]}/restored-#{resumed[:tag]}")
    ok = rerun.status.exitstatus == 3 && marker && rerun.output.include?("interrupted swap is recorded as complete")
    [ok, "exit #{rerun.status.exitstatus}; marker=#{marker}; #{rerun.output.lines.grep(/rollback:/).first.to_s.strip[0, 120]}"]
  end

  changed = scenario.call "changed"
  holds "refused: a source changed after an interrupted swap being taken as restored" do
    killed = changed[:rollback].call(fault: "rollback_marker")
    command "sqlite3", changed[:db], "INSERT INTO bans VALUES('sshd', '192.0.2.99', strftime('%s','now'), 3600, 1, '{}');"
    rerun = changed[:rollback].call
    marker = File.exist?("#{changed[:staging]}/restored-#{changed[:tag]}")
    ok = killed.status.exitstatus == 137 && rerun.status.exitstatus == 4 && !marker && rerun.output.include?("no restore completed")
    [ok, "fault exit #{killed.status.exitstatus}; rerun exit #{rerun.status.exitstatus}; marker=#{marker}"]
  end

  blind = scenario.call "blind"
  source_dir = File.dirname(blind[:db])
  holds "refused: a source directory the rollback cannot search being recorded as a missing source" do
    killed = blind[:rollback].call(fault: "rollback_swap")
    # Why: Without its search bit the migrating account cannot tell whether the source exists, which is not evidence that it is gone.
    File.chmod 0o640, source_dir
    rerun = blind[:rollback].call
    File.chmod 0o750, source_dir
    kept = File.exist?("#{blind[:db]}.pre-rollback-#{blind[:tag]}")
    [killed.status.exitstatus == 137 && rerun.status.exitstatus == 1 && rerun.output.include?("cannot look up") && kept,
     "fault exit #{killed.status.exitstatus}; rerun exit #{rerun.status.exitstatus}; kept copy #{kept}; #{rerun.output.lines.grep(/rollback:/).first.to_s.strip[0, 90]}"]
  end

  holds "accepted: once the directory can be searched again the interrupted rollback resumes and completes" do
    rerun = blind[:rollback].call
    marker = File.exist?("#{blind[:staging]}/restored-#{blind[:tag]}")
    [rerun.status.exitstatus == 3 && marker, "exit #{rerun.status.exitstatus}; marker=#{marker}"]
  end

  full = scenario.call "full", tmpfs: true
  moved = lambda do |inode|
    File.exist?("#{full[:db]}.pre-rollback-#{full[:tag]}") || File.stat(full[:db]).ino != inode
  end
  holds "refused: a rollback on a full staging directory moving the source" do
    free = command("df", "--output=avail", "-B1", full[:staging]).output.lines.last.to_i
    command "fallocate", "-l", free.to_s, "#{full[:staging]}/filler" if free.positive?
    before = File.stat(full[:db]).ino
    result = full[:rollback].call
    File.delete "#{full[:staging]}/filler"
    [result.status.exitstatus == 1 && !moved.call(before), "exit #{result.status.exitstatus}; source moved #{moved.call(before)}; #{result.output.lines.grep(/rollback:/).first.to_s.strip[0, 90]}"]
  end

  holds "refused: a rollback that cannot record the restored hash moving the source" do
    # Why: A directory at the record's path makes only that write fail, after the snapshot and fingerprint have succeeded.
    record = "#{full[:staging]}/restoring-#{full[:tag]}"
    File.delete record if File.file?(record)
    Dir.mkdir record
    before = File.stat(full[:db]).ino
    result = full[:rollback].call
    Dir.rmdir record
    [result.status.exitstatus == 1 && result.output.include?("cannot record the restored hash") && !moved.call(before),
     "exit #{result.status.exitstatus}; source moved #{moved.call(before)}; #{result.output.lines.grep(/rollback:/).first.to_s.strip[0, 90]}"]
  end

  holds "accepted: once staging can be written the rollback reruns and restores the source" do
    result = full[:rollback].call
    marker = File.exist?("#{full[:staging]}/restored-#{full[:tag]}")
    [result.status.exitstatus == 3 && marker, "exit #{result.status.exitstatus}; marker=#{marker}"]
  end
end
