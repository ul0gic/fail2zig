#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks excluded imports, the recorded skips and that an activated import contributes no native strike.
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
    INSERT INTO bans VALUES('sshd', '#{attacker}', strftime('%s','now') - 1, 60, 1, '{"failures": 5}');
    INSERT INTO bans VALUES('sshd', '#{ignored}', strftime('%s','now') - 60, -1, 1, '{"failures": 5}');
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
  TOML

  caps = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  daemon = ->(unit) { start_daemon unit, config, capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}" }
  # Why: The lab's fail2ban protects a different database. Give the private source its own process view and firewall.
  migrate = lambda do |*args|
    command "nsenter", "--net=/run/netns/#{netns}", "unshare", "--pid", "--fork", "--mount-proc", "--kill-child=KILL",
            "setpriv", "--reuid=#{uid "fail2zig"}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups", executable, "migrate", *args, seconds: 60
  end
  standing_ban_sets = %w[hosts4 hosts6 ranges4_a ranges4_b ranges6_a ranges6_b].map { |slot| Proof::STANDING_SLOTS.fetch(slot).first }
  expected_ban_sets = %w[banned_ipv4 banned_ipv6] + standing_ban_sets
  owned_bans = lambda do
    ruleset = proof_json(command("ip", "netns", "exec", netns, "nft", "-j", "list", "ruleset"), "read migration firewall")
    objects = ruleset.fetch("nftables")
    table = objects.filter_map { |object| object.dig("set", "table") if object.dig("set", "name") == "standing_marker" }.first
    raise "destination standing marker set is missing" unless table

    sets = objects.filter_map { |object| object["set"] }.select { |set| set["table"] == table }
    present = sets.map { |set| set.fetch("name") }
    missing = expected_ban_sets - present
    raise "owned ban sets missing: #{missing.inspect}" unless missing.empty?

    sets.filter_map do |set|
      next unless expected_ban_sets.include?(set.fetch("name"))

      set.fetch("elem", []).map { |entry| standing_element(entry) }
    end.flatten
  end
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
    result = migrate.call "plan", "--source-dir", source, "--source-db", db, "--runtime-socket", "#{source}/fail2ban.sock", "--staging-dir", staging, "--out", plan,
                         "--continuity", "reset-replay", "--replay-window", "600"
    result
  end

  holds "accepted: offline permanent-ban preflight records a recovery point and resumable run" do
    result = migrate.call "cutover", "--plan", plan, "--state-file", state, "--staging-dir", staging, "--backend", "nftables", "--socket", socket
    report = cutover_report.call(result)
    @run_id = report.fetch("run_id")
    diagnostic = result.output.match?(/1 imported permanent bans need standing entries/) && result.output.match?(/\.sock is not reachable/)
    resumable = result.status.exitstatus == 3 && @run_id.match?(/\A[0-9a-f]{64}\z/) && report.fetch("state") == "recovery_point" && diagnostic
    [resumable, resumable ? "exit=3, recovery point, permanent preflight deferred; run=#{@run_id}" : "exit=#{result.status.exitstatus}: #{result.output.strip}"]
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
    present = owned_bans.call.any? { |entry| IPAddr.new(entry).include?(IPAddr.new(attacker)) }
    [present, present ? "#{attacker} covered by an owned ban set" : "#{attacker} missing from owned ban sets"]
  end

  holds "refused: an imported permanent ban on an ignoreip address reaching the kernel" do
    present = owned_bans.call.any? { |entry| IPAddr.new(entry).include?(IPAddr.new(ignored)) }
    lookup = proof_json(fail2zig("--socket", socket, "--output", "json", "lookup", ignored), "look up ignored imported address")
    no_standing = lookup.fetch("placements").none? { |placement| placement.fetch("state") == "standing" }
    [!present && no_standing && lookup["ignored"] == { "source" => "config" },
     "#{ignored} absent from ban sets=#{!present}; no standing placement=#{no_standing}; ignored=#{lookup['ignored'].inspect}"]
  end

  holds "refused: an imported ban on the host's own address reaching the kernel" do
    present = owned_bans.call.any? { |entry| IPAddr.new(entry).include?(IPAddr.new(host_address)) }
    [!present, present ? "#{host_address} is banned" : "#{host_address} absent from owned ban sets"]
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

  holds "refused: an activated import contributes a native strike" do
    raise "unexpected migration run id" unless @run_id&.match?(/\A[0-9a-f]{64}\z/)
    activated = fixture_sql(state, "SELECT count(*) FROM migration_activations WHERE run_id=x'#{@run_id}';").strip
    bans = -> { proof_json(fail2zig("--socket", socket, "--output", "json", "list"), "read active bans").select { |row| row.fetch("ip") == attacker } }
    imported = bans.call
    raise "expected the imported ban alone: #{imported.inspect}" unless imported.size == 1 && imported.first.fetch("origin") == "import"

    record = nil
    wait_until(75, "the imported ban to expire into a record") do
      items = proof_json(fail2zig("--socket", socket, "--output", "json", "history", "--address", attacker), "read closed records").fetch("items")
      record = items.find { |item| item.fetch("origin") == "import" }
      record && bans.call.empty? && !owned_bans.call.include?(attacker)
    end
    issued = Time.now.to_r
    firewall_failures("#{logs}/auth.log", [attacker] * 5)
    native = nil
    wait_until(20, "a native detection ban of the formerly imported address") do
      rows = bans.call
      native = rows.first if rows.size == 1 && rows.first.fetch("confirmed")
      native && owned_bans.call.include?(attacker)
    end
    due = Rational(native.fetch("expiry_us"), 1_000_000)
    [activated == "1" && record.fetch("end") == "expired" && record.fetch("strike").nil? &&
       native.values_at("origin", "jail", "strike") == ["detection", "sshd", 1] && due.between?(issued + 3_599, Time.now.to_r + 3_600),
     "activated=#{activated}; imported record end=#{record.fetch('end')} strike=#{record.fetch('strike').inspect}; " \
     "native ban strike=#{native.fetch('strike')}, ends #{(due - issued).to_f.round} s after the lines"]
  end
end
