#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks excluded imports, the recorded skips and whether an activated import contributes a recidive count.
# Holds: The source database, destination daemon and its firewall live in files and a network namespace the proof creates and deletes.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-099" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-mig-#{token}"
  units = %w[a b].map { |n| "f2z-proof-mig-#{token}-#{n}.service" }
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  staging = scratch_dir "staging", owner: "fail2zig", mode: 0o700
  source = scratch_dir "source"
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  state = "#{run_dir}/state.sqlite"
  config = "#{run_dir}/config.toml"
  db = "#{source}/fail2ban.sqlite3"
  plan = "#{staging}/plan.json"
  host_address = "10.99.0.1"
  ignored = "198.51.100.20"
  attacker = "192.0.2.10"

  File.write "#{logs}/auth.log", ""
  Dir.mkdir "#{source}/jail.d"
  File.write "#{source}/jail.conf", <<~INI
    [DEFAULT]
    ignoreip = 127.0.0.1/8 ::1
    bantime = 1h
    findtime = 10m
    maxretry = 5
    banaction = nftables
    [sshd]
    enabled = true
    backend = polling
    logpath = #{logs}/auth.log
  INI
  # Why: These statements give the database the fail2ban schema version 4 layout the migration reads, with three active bans.
  command "sqlite3", db, <<~SQL
    CREATE TABLE fail2banDb(version INTEGER); INSERT INTO fail2banDb VALUES(4);
    CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL DEFAULT 1); INSERT INTO jails VALUES('sshd', 1);
    CREATE TABLE logs(jail TEXT NOT NULL, path TEXT, firstlinemd5 TEXT, lastfilepos INTEGER DEFAULT 0, UNIQUE(jail, path), UNIQUE(jail, path, firstlinemd5));
    CREATE TABLE bans(jail TEXT NOT NULL, ip TEXT, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON);
    CREATE TABLE bips(ip TEXT NOT NULL, jail TEXT NOT NULL, timeofban INTEGER NOT NULL, bantime INTEGER NOT NULL, bancount INTEGER NOT NULL default 1, data JSON, PRIMARY KEY(ip, jail));
    INSERT INTO bans VALUES('sshd', '#{attacker}', strftime('%s','now') - 60, 3600, 1, '{"failures": 5}');
    INSERT INTO bans VALUES('sshd', '#{ignored}', strftime('%s','now') - 60, 3600, 1, '{"failures": 5}');
    INSERT INTO bans VALUES('sshd', '#{host_address}', strftime('%s','now') - 60, 3600, 1, '{"failures": 5}');
    INSERT INTO bips SELECT ip, jail, timeofban, bantime, bancount, data FROM bans;
  SQL
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{state}"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    ignoreip = ["#{ignored}"]
    logpath = ["#{logs}/auth.log"]
    [jails.recidive]
    filter = "recidive"
    source = "internal"
    maxretry = 1
    bantime = "1h"
  TOML

  caps = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  daemon = ->(unit) { start_daemon unit, config, capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}" }
  # Why: The lab's fail2ban protects a different database. Give the private source its own process view and firewall.
  migrate = lambda do |*args|
    command "nsenter", "--net=/run/netns/#{netns}", "unshare", "--pid", "--fork", "--mount-proc", "--kill-child=KILL",
            "setpriv", "--reuid=#{uid "fail2zig"}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups", executable, "migrate", *args, seconds: 60
  end
  kernel_set = -> { command("ip", "netns", "exec", netns, "nft", "list", "ruleset").output }
  cutover_report = lambda do |result|
    line = result.output.lines.find { |text| text.start_with?("{") }
    raise "migrate exit=#{result.status.exitstatus}: #{result.output.strip}" unless line
    JSON.parse(line)
  end

  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  command "ip", "-n", netns, "link", "add", "proof0", "type", "dummy"
  command "ip", "-n", netns, "addr", "add", "#{host_address}/24", "dev", "proof0"
  command "ip", "-n", netns, "link", "set", "proof0", "up"

  require_success(daemon.call(units[0]), "initialize migration destination")
  require_success(command("systemctl", "stop", units[0]), "stop private destination before staging")

  accepts "a plan is made from the fail2ban configuration and database" do
    migrate.call "plan", "--source-dir", source, "--source-db", db, "--runtime-socket", "#{source}/fail2ban.sock", "--staging-dir", staging, "--out", plan,
                 "--continuity", "reset-replay", "--replay-window", "600"
  end

  holds "accepted: cutover stages the destination while its daemon is stopped" do
    result = migrate.call "cutover", "--plan", plan, "--state-file", state, "--staging-dir", staging, "--backend", "nftables", "--socket", socket
    report = cutover_report.call(result)
    @run_id = report.fetch("run_id")
    staged = result.status.exitstatus == 3 && @run_id.match?(/\A[0-9a-f]{64}\z/) && report.fetch("state") == "staged"
    [staged, staged ? "exit=3, run=#{@run_id}, state=staged" : "exit=#{result.status.exitstatus}: #{result.output.strip}"]
  end

  holds "accepted: the resumed cutover activates the imported bans on the running daemon" do
    require_success(daemon.call(units[1]), "start private destination for activation")
    result = migrate.call "cutover", "--plan", plan, "--state-file", state, "--staging-dir", staging, "--backend", "nftables",
                          "--socket", socket, "--run-id", @run_id.to_s
    report = cutover_report.call(result)
    skipped = report.fetch("skipped_excluded").fetch("total")
    complete = result.success? && report.fetch("run_id") == @run_id && report.fetch("state") == "complete" && report.fetch("outcome") == "success" && skipped == 2
    [complete, complete ? "exit=0, state=complete, skipped=#{skipped}" : "exit=#{result.status.exitstatus}: #{result.output.strip}"]
  end

  holds "accepted: the ordinary imported ban is live in the kernel" do
    [kernel_set.call.include?(attacker), kernel_set.call.include?(attacker) ? "#{attacker} in the owned set" : "#{attacker} missing"]
  end

  holds "refused: an imported ban on an ignoreip address reaching the kernel" do
    [!kernel_set.call.include?(ignored), kernel_set.call.include?(ignored) ? "#{ignored} is live" : "#{ignored} not in the ruleset"]
  end

  holds "refused: an imported ban on the host's own address reaching the kernel" do
    [!kernel_set.call.include?(host_address), kernel_set.call.include?(host_address) ? "#{host_address} is live" : "#{host_address} not in the ruleset"]
  end

  holds "accepted: migrate status lists both skips with their reasons" do
    out = migrate.call("status", "--plan", plan, "--state-file", state, "--staging-dir", staging, "--backend", "nftables",
                       "--run-id", @run_id.to_s).output
    report = JSON.parse(out.lines.find { |l| l.start_with?("{") }.to_s)
    skipped = report.fetch("skipped_excluded", {})
    reasons = skipped.fetch("entries", []).to_h { |e| [e["address"].to_s.split("/").first, e["reason"]] }
    ok = skipped["total"] == 2 && reasons[ignored] == "ignoreip" && reasons[host_address] == "ignoreself"
    [ok, "total=#{skipped["total"].inspect} #{reasons.inspect}"]
  rescue JSON::ParserError => e
    [false, "no JSON report: #{e.message[0, 80]}"]
  end

  holds "accepted: migration activation writes an audit line" do
    line = journal(units[1]).lines.grep(/audit: command="migrate activate"/).first.to_s.strip
    [!line.empty?, line.empty? ? "no audit line" : line[0, 120]]
  end

  holds "refused: a confirmed imported ban contributes a recidive count" do
    native = "192.0.2.181"
    history = -> { proof_json(fail2zig("--socket", socket, "--output", "json", "history", "--jail", "sshd"), "read source confirmations").fetch("items") }
    imported = nil
    wait_until(20, "confirmed imported SSH ban in history and in the kernel") do
      imported = history.call.find { |event| event.fetch("scope").fetch("address") == attacker }
      imported && kernel_set.call.include?(attacker)
    end
    # Why: A later detected ban proves recidive is active and its durable checkpoint has passed the import.
    firewall_failures("#{logs}/auth.log", [native] * 5)
    later = nil
    past = nil
    wait_until(20, "the committed history checkpoint to pass a later SSH detection") do
      later = history.call.find { |event| event.fetch("scope").fetch("address") == native }
      past = fixture_history_sequence(state)
      later && later.fetch("sequence") > imported.fetch("sequence") && past >= later.fetch("sequence")
    end
    raise "unexpected migration run id" unless @run_id&.match?(/\A[0-9a-f]{64}\z/)
    activated = fixture_sql(state, "SELECT count(*) FROM migration_activations WHERE run_id=x'#{@run_id}';").strip
    counts = fixture_sql(state, "SELECT hex(subject),decisions FROM retry_states WHERE jail='recidive' ORDER BY subject;").strip
    [activated == "1" && imported.fetch("origin") == "detection" && !imported.fetch("native_retry") &&
     later.fetch("native_retry") && counts == "C00002B5|1",
     "activated=#{activated}, import origin=#{imported.fetch('origin')} native_retry=#{imported.fetch('native_retry')}, " \
     "later native_retry=#{later.fetch('native_retry')}, sequences=#{imported.fetch('sequence')}/#{later.fetch('sequence')}, checkpoint=#{past}, recidive rows=#{counts.inspect}"]
  end
end
