#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves on nftables, ipset and iptables that a ban survives stop and restart with its original deadline and leaves the kernel then.
# Holds: Each backend's daemon and firewall live in a network namespace the proof creates and deletes; the host firewall is untouched.

require "json"
require "securerandom"
require_relative "../proof"
require_relative "../supply-config-migration/upgrade-fixtures"

Proof.run "CTL-112" do
  address = "198.18.0.1"
  duration = 20
  # Why: Each backend's own listing tool is the kernel readback; nftables and ipset carry a kernel timeout, iptables does not.
  listing = { "nftables" => %w[nft list ruleset], "ipset" => %w[ipset list], "iptables" => %w[iptables-save] }
  remaining = lambda do |backend, text|
    line = text.lines.find { |l| l.include?(address) }.to_s
    case backend
    when "nftables" then (m = line.match(/expires (?:(\d+)m)?(\d+)s/)) ? m[1].to_i * 60 + m[2].to_i : nil
    when "ipset" then line[/timeout (\d+)/, 1]&.to_i
    end
  end

  daemons = listing.keys.to_h do |backend|
    token = SecureRandom.hex(3)
    netns = "f2z-proof-deadline-#{token}"
    dir = scratch_dir "run-#{backend}", owner: "fail2zig", mode: 0o750
    logs = scratch_dir "logs-#{backend}"
    File.write "#{logs}/auth.log", ""
    config = "#{dir}/config.toml"
    socket = "#{dir}/fail2zig.sock"
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "#{socket}"
      metrics_enabled = false
      firewall = "#{backend}"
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
    d = { netns: netns, unit: "f2z-proof-deadline-#{token}" }
    d[:start] = ->(n) { start_daemon "#{d[:unit]}-#{n}.service", config, capabilities: caps, network: "NetworkNamespacePath=/run/netns/#{netns}" }
    d[:client] = ->(*args) { command "ip", "netns", "exec", netns, executable, "--socket", socket, *args }
    d[:kernel] = -> { command("ip", "netns", "exec", netns, *listing[backend]).output }
    d[:listed] = -> { JSON.parse(d[:client].call("--output", "json", "list").output).find { |b| b["ip"] == address } }
    d[:start].call(1)
    [backend, d]
  end

  daemons.each do |backend, d|
    holds "accepted: #{backend}: a ban is installed in the kernel and listed with its deadline" do
      d[:client].call "ban", address, "--jail", "sshd", "--duration", "#{duration}s"
      wait_until(10, "#{backend} kernel element") { d[:kernel].call.include?(address) }
      d[:deadline] = d[:listed].call&.fetch("expiry_us")
      d[:before] = remaining.call(backend, d[:kernel].call)
      [!d[:deadline].nil?, "expiry_us #{d[:deadline]}, kernel timeout left #{d[:before].inspect}"]
    end
  end

  daemons.each do |backend, d|
    holds "accepted: #{backend}: a stop leaves the ban in the kernel" do
      command "systemctl", "stop", "#{d[:unit]}-1.service", seconds: 20
      [d[:kernel].call.include?(address), d[:kernel].call.lines.grep(/#{Regexp.escape(address)}/).first.to_s.strip[0, 120]]
    end
  end

  daemons.each do |backend, d|
    holds "refused: #{backend}: a restart resetting the ban's deadline or kernel timeout" do
      d[:start].call(2)
      listed = d[:listed].call
      after = remaining.call(backend, d[:kernel].call)
      kernel_ok = d[:before].nil? || (!after.nil? && after <= d[:before])
      [listed && listed["expiry_us"] == d[:deadline] && kernel_ok,
       "expiry_us #{listed&.fetch("expiry_us")} (was #{d[:deadline]}); kernel timeout left #{after.inspect} (was #{d[:before].inspect})"]
    end
  end

  # Why: The daemon settles expiry on its own schedule, so removal is judged from one second before to five after the deadline.
  daemons.each do |backend, d|
    holds "accepted: #{backend}: the ban leaves the kernel at its original deadline" do
      due = d[:deadline].to_i / 1_000_000.0
      wait_until([due - Time.now.to_f + 5, 1].max, "#{backend} removal") { !d[:kernel].call.include?(address) }
      late = Time.now.to_f - due
      listed = d[:listed].call
      [late >= -1 && late <= 5 && (listed.nil? || listed["expired"]), format("removed %.1f s after the deadline; listed %s", late, listed ? "expired" : "absent")]
    end
  end

  holds "accepted: the upgrade cuts five deadlines once and preserves all fifteen per-owner deadlines across restart" do
    fixture = upgrade_fixture("small-0414")
    units = %w[first second].map { |label| "f2z-proof-upgrade-cut-#{Process.pid}-#{label}.service" }
    units.each do |unit|
      on_exit do
        command "systemctl", "stop", unit
        command "systemctl", "reset-failed", unit
      end
    end
    old = JSON.parse(require_success(command("sqlite3", "-readonly", "-json", fixture.fetch(:state),
      "SELECT hex(substr(n.canonical_scope,17,4)) AS ip,o.jail,o.deadline_us FROM effect_owners o JOIN native_effects n USING(scope_key) WHERE o.deadline_us IS NOT NULL ORDER BY ip,o.jail;"),
      "read per-owner deadlines from the schema-29 fixture"))
    original = old.to_h do |row|
      ip = IPAddr.new(row.fetch("ip").to_i(16), Socket::AF_INET).to_s
      [[ip, row.fetch("jail")], row.fetch("deadline_us")]
    end

    snapshot = lambda do
      instant = Integer(fixture_sql(fixture.fetch(:state), "SELECT instant_us FROM upgrade_state WHERE id=1;").strip)
      current = JSON.parse(require_success(command("sqlite3", "-readonly", "-json", fixture.fetch(:state),
        "SELECT hex(substr(p.scope,2,4)) AS ip,coalesce(c.name,'') AS jail,p.deadline_us,p.cut_from_us FROM placement p LEFT JOIN placer c ON c.id=p.placer WHERE p.deadline_us IS NOT NULL ORDER BY ip,jail;"),
        "read carried per-owner deadlines"))
      rows = current.to_h do |row|
        ip = IPAddr.new(row.fetch("ip").to_i(16), Socket::AF_INET).to_s
        [[ip, row.fetch("jail")], [row.fetch("deadline_us"), row.fetch("cut_from_us")]]
      end
      raise "duplicate migrated owner" unless rows.size == current.size
      [instant, rows]
    end

    require_success(start_daemon(units.first, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"]), "start the schema-29 cut-deadline fixture")
    instant, first = snapshot.call
    require_success(command("systemctl", "stop", units.first), "stop first upgraded fixture start")
    require_success(start_daemon(units.last, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"]), "restart the upgraded cut-deadline fixture")
    second_instant, second = snapshot.call
    cut_window = instant + 604_800_000_000
    expected = original.to_h do |owner, deadline|
      [owner, deadline > cut_window ? [cut_window, deadline] : [deadline, nil]]
    end
    cut_count = first.values.count { |deadline, cut_from| !cut_from.nil? && deadline == cut_window }
    unchanged_count = first.values.count { |deadline, cut_from| cut_from.nil? && deadline <= cut_window }
    [old.size == 15 && original.size == old.size && first == expected && second == expected && second_instant == instant &&
       cut_count == 5 && unchanged_count == 10,
     "owners=#{original.size}; cut=#{cut_count}; unchanged=#{unchanged_count}; first and second rows match original deadlines=#{first == expected && second == expected}; instant #{instant} -> #{second_instant}"]
  end
end
