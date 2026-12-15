#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the client refuses a guarded ban, permanent ban, promotion or list load when it could not read every host address.
# Holds: The daemon, its firewall and the host addresses live in a network namespace the proof creates and deletes.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-104" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-guard-#{token}"
  unit = "f2z-proof-guard-#{token}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  target = "203.0.113.77"

  File.write "#{logs}/auth.log", ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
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
  command "ip", "-n", netns, "link", "add", "proof0", "type", "dummy"
  command "ip", "-n", netns, "link", "set", "proof0", "up"
  command "ip", "-n", netns, "addr", "add", "10.98.0.1/24", "dev", "proof0"
  # Why: A manual ban on a log-only jail is rejected, so the daemon enforces, inside the proof's own namespace.
  started = start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH], network: "NetworkNamespacePath=/run/netns/#{netns}"
  require_success(started, "start the daemon")
  client = ->(*args) { command "ip", "netns", "exec", netns, executable, "--socket", socket, *args }
  lookup = ->(address) { proof_json(client.call("--output", "json", "lookup", address), "look up #{address}").fetch("state") }
  lists = lambda do
    rows = proof_json(client.call("--output", "json", "blocklist", "list"), "read blocklists").fetch("items")
    raise "expected a list of blocklists" unless rows.is_a?(Array)

    rows.map { |row| row.fetch("name") }
  end

  accepts "a guarded ban goes through when every host address was read" do
    client.call "ban", target, "--jail", "sshd"
  end
  require_success(client.call("unban", target, "--jail", "sshd"), "release the initial ban")

  # Why: The guard reads at most 256 host addresses, so 300 leaves discovery incomplete.
  (2..301).each { |n| command "ip", "-n", netns, "addr", "add", "10.98.#{n / 250}.#{n % 250 + 1}/32", "dev", "proof0" }

  refuses "a guarded ban when host address discovery was incomplete", with: "host address discovery was incomplete" do
    result = client.call "ban", target, "--jail", "sshd"
    raise "guarded ban applied" unless lookup.call(target) == "not_banned"

    result
  end

  holds "accepted: --force lets the operator ban anyway" do
    result = client.call "ban", target, "--jail", "sshd", "--force"
    listed = require_success(client.call("list"), "list active bans").include?(target)
    [result.success? && listed, "exit #{result.status.exitstatus}; #{target} listed=#{listed}"]
  end

  permanent = "203.0.113.78"
  refuses "a guarded permanent ban when host address discovery was incomplete", with: "host address discovery was incomplete" do
    result = client.call "ban", permanent, "--permanent"
    raise "guarded permanent ban applied" unless lookup.call(permanent) == "not_banned"

    result
  end

  refuses "a guarded promotion when host address discovery was incomplete", with: "host address discovery was incomplete" do
    result = client.call "promote", target
    raise "active placement changed" unless lookup.call(target) == "active"

    result
  end

  holds "accepted: --force lets the operator ban permanently and promote anyway" do
    results = [client.call("ban", permanent, "--permanent", "--force"), client.call("promote", target, "--force")]
    states = [permanent, target].map(&lookup)
    [results.all? { |result| [0, 4].include?(result.status.exitstatus) } && states == %w[standing standing],
     "exits #{results.map { |result| result.status.exitstatus }.inspect}; lookups #{states.inspect}"]
  end

  listed = "#{logs}/guard-list.txt"
  File.write listed, "203.0.113.90\n203.0.113.96/28\n"
  holds "refused: a list load when host address discovery was incomplete, and --force loads it" do
    refused = client.call "blocklist", "load", listed, "--name", "guarded"
    absent = !lists.call.include?("guarded")
    forced = client.call "blocklist", "load", listed, "--name", "guarded", "--force"
    found = lookup.call("203.0.113.90")
    [refused.status.exitstatus == 1 && refused.output.include?("host address discovery was incomplete") && refused.output.include?("--force") && absent &&
       forced.status.exitstatus.zero? && found == "standing",
     "exit #{refused.status.exitstatus}: #{refused.first_line}; no list begun=#{absent}; --force exit #{forced.status.exitstatus}; lookup #{found}"]
  end

  holds "refused: --allow-wide alone overrides the incomplete-discovery refusal of a list load" do
    wide = "#{logs}/guard-wide.txt"
    File.write wide, "203.0.113.90\n203.0.0.0/11\n"
    result = client.call "blocklist", "load", wide, "--name", "guardedwide", "--allow-wide"
    absent = !lists.call.include?("guardedwide")
    [result.status.exitstatus == 1 && result.output.include?("host address discovery was incomplete") && absent, "exit #{result.status.exitstatus}: #{result.first_line}; no list begun=#{absent}"]
  end
end
