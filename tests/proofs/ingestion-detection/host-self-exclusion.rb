#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a custom-rule jail never acts on the host's own addresses, including one assigned after start and picked up by reload.
# Holds: The daemon and its addresses live in a network namespace the proof creates and deletes, so the host's network is untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-090" do
  token = SecureRandom.hex(4)
  unit = "f2z-proof-self-#{token}.service"
  netns = "f2z-proof-self-#{token}"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  rules = scratch_dir "rules"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  log = "#{logs}/app.log"
  first_host = "10.99.0.1"
  later_host = "10.99.0.2"
  attacker = "192.0.2.10"

  File.write "#{rules}/app.json", JSON.generate(
    "id" => "app-denied", "source" => "application", "format" => "template",
    "template" => "Denied login for {user:word} from {peer:ip} port {port:uint}", "subject" => "peer",
    "conditions" => [{ "field" => "port", "number" => 2201 }], "exclude" => [{ "field" => "user", "text" => "probe" }]
  )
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
    bantime = 60
    [jails.app]
    filter = "app"
    source = "file"
    timestamp = "undated"
    rule_files = ["#{rules}/app.json"]
    logpath = ["#{log}"]
  TOML

  ip = ->(*args) { command "ip", "-n", netns, *args }
  failures = ->(address) { File.write log, "Denied login for alice from #{address} port 2201\n" * 3, mode: "a" }
  status = lambda do
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output) : {}
  end
  decisions = lambda do
    result = fail2zig "--socket", socket, "jails", "--output", "json"
    rows = result.success? ? JSON.parse(result.output) : []
    (rows.find { |row| row["name"] == "app" } || {}).fetch("decisions", -1)
  end
  read_three_more = lambda do |address|
    before = status.call.fetch("committed_records", 0)
    failures.call address
    wait_until(10, "three records from #{address}") { status.call.fetch("committed_records", 0) >= before + 3 }
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
    command "ip", "netns", "delete", netns
  end

  command "ip", "netns", "add", netns
  ip.call "link", "set", "lo", "up"
  ip.call "link", "add", "proof0", "type", "dummy"
  ip.call "addr", "add", "#{first_host}/24", "dev", "proof0"
  ip.call "link", "set", "proof0", "up"

  accepts "the daemon reads the namespace's host address at start", with: first_host do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=AmbientCapabilities=CAP_DAC_READ_SEARCH", "--property=CapabilityBoundingSet=CAP_DAC_READ_SEARCH",
            "--property=NetworkNamespacePath=/run/netns/#{netns}", executable, "--config", config
    command "journalctl", "-u", unit, "--no-pager", "-o", "cat", "--grep", "host addresses read"
  end

  holds "refused: failures from the host's own address make no decision" do
    read_three_more.call first_host
    count = decisions.call
    [count.zero?, "decisions=#{count} after three failures from #{first_host}"]
  end

  accepts "ignore list shows the host address as a self entry for the custom-rule jail", with: first_host do
    fail2zig "--socket", socket, "ignore", "list"
  end

  holds "accepted: the same failures from another address make a decision" do
    read_three_more.call attacker
    count = decisions.call
    [count == 1, "decisions=#{count} after three failures from #{attacker}"]
  end

  ip.call "addr", "add", "#{later_host}/24", "dev", "proof0"

  holds "accepted: a reload with unchanged configuration picks up the new address and reports it applied" do
    output = fail2zig("--socket", socket, "reload").output
    [output.include?("host addresses changed") && output.include?("applied"), output.lines.first.to_s.strip]
  end

  holds "refused: failures from the address assigned after start make no decision" do
    read_three_more.call later_host
    count = decisions.call
    [count == 1, "decisions=#{count} after three failures from #{later_host}"]
  end
end
