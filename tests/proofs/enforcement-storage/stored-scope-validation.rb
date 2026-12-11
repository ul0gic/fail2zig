# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a stored ban row which does not decode or validate is refused where it is read, never rebuilt or used for a ban.
# Holds: Each case alters one field of a stopped state restored from the same unaltered copy; the proof writes nothing else to it.

require "fileutils"
require_relative "../proof"

Proof.run "CTL-061" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  config = daemon.fetch(:config)
  client = daemon.fetch(:client)
  held = "192.0.2.161"
  closed = "192.0.2.162"
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  placed = ->(address) { fixture_sql(state, "SELECT count(*) FROM placement WHERE scope=#{fixture_host_scope(address)};").strip != "0" }
  record_row = -> { fixture_sql(state, "SELECT strike,end_reason,flags FROM record WHERE scope=#{fixture_host_scope(closed)};").strip }

  require_success(client.call("ban", held, "--jail", "live"), "place the operator's active ban")
  firewall_failures daemon.fetch(:short), [closed]
  wait_until(12, "both fixture bans in the kernel") { firewall_peers(daemon) == [held, closed].sort }
  # Why: Retiring the jail closes its ban without clearing the strike, so the record keeps a strike the next detection must read.
  File.write config, File.read(config).split("[jails.short]").first
  require_success(client.call("reload"), "retire the jail that placed the closed ban")
  wait_until(18, "the closed ban's record") { record_row.call.start_with?("1|") && firewall_peers(daemon) == [held] }
  set = firewall_nft_peer_set(daemon, held)
  held_id = fixture_sql(state, "SELECT id FROM placement WHERE scope=#{fixture_host_scope(held)};").strip
  raise "expected one stored placement for #{held}" unless held_id.match?(/\A\d+\z/)

  stopped_fixture daemon
  fixture_write(state, "PRAGMA wal_checkpoint(TRUNCATE);")
  unaltered = "#{state}.unaltered"
  require_success(command("cp", "-a", state, unaltered), "keep the unaltered state")

  serial = 0
  unit = nil
  drop_peer = lambda do |peer|
    firewall_kernel(daemon, "nft", "delete", "element", *set, "{ #{peer} }") if firewall_peers(daemon).include?(peer)
  end
  restore = lambda do |change|
    command "systemctl", "stop", unit if unit
    # Why: Restoring the database alone leaves a previous case's kernel ban outside the restored ownership ledger.
    drop_peer.call(closed)
    %w[-wal -shm].each { |suffix| FileUtils.rm_f("#{state}#{suffix}") }
    require_success(command("cp", "-a", unaltered, state), "restore the unaltered state")
    File.write daemon.fetch(:live), ""
    next unless change

    changed = fixture_write(state, "#{change} SELECT changes();").strip
    raise "expected one altered row for #{change.inspect}" unless changed == "1"
  end
  launch = lambda do
    serial += 1
    unit = "#{daemon.fetch(:unit_prefix)}-case-#{serial}.service"
    daemon.fetch(:launch).call(unit)
  end
  start_clean = lambda do |context|
    started = launch.call
    return started if started.success?

    raise "#{context}: exit #{started.status.exitstatus}: #{started.output.lines.first.to_s.strip}; journal: #{journal(unit).lines.last(8).join.strip}"
  end
  # Why: A refused row places nothing, so the case watches a fixed window for a placement instead of waiting for one.
  unplaced = lambda do |address|
    deadline = clock.call + 10
    while clock.call < deadline
      return false if placed.call(address) || firewall_peers(daemon).include?(address)

      sleep 0.5
    end
    true
  end

  holds "accepted: a valid stored placement reconstructs its absent kernel element" do
    restore.call(nil)
    drop_peer.call(held)
    start_clean.call("start on the unaltered state")
    wait_until(15, "kernel protection rebuilt from the stored placement") do
      firewall_peers(daemon) == [held] && firewall_owners_match?(daemon, [held])
    end
    [true, "#{held} reconstructed after an independent deletion"]
  end

  row = -> { fixture_sql(state, "SELECT state,origin,strike,flags,hex(scope) FROM placement WHERE id=#{held_id};").strip }
  {
    "a scope that does not encode back to itself" => "scope=x'03C00002A118'",
    "a state outside its value list" => "state=6",
    "an origin outside its value list" => "origin=6",
    "a strike outside 0 to 4" => "strike=5",
    "an unknown flags bit" => "flags=flags|128"
  }.each do |name, change|
    holds "refused: a placement with #{name} reconstructs kernel protection" do
      restore.call("UPDATE placement SET #{change} WHERE id=#{held_id};")
      drop_peer.call(held)
      altered = row.call
      started = launch.call
      refused, code = fixture_refused_exit(unit, started)
      unchanged = row.call == altered
      [refused && unchanged && !firewall_peers(daemon).include?(held),
       "daemon exit=#{code}; altered row #{altered} preserved=#{unchanged}; #{held} absent from the kernel"]
    end
  end

  altered_start = nil
  holds "accepted: a state holding a record with an invalid strike starts, since rows are validated where they are read" do
    restore.call("UPDATE record SET strike=9 WHERE scope=#{fixture_host_scope(closed)};")
    altered_start = launch.call
    [altered_start.success?, altered_start.success? ? "started" : "exit #{altered_start.status.exitstatus}: #{altered_start.first_line}"]
  end

  storage_refusal = lambda do
    result = client.call("status")
    reply = result.success? ? JSON.parse(result.output) : {}
    expected = result.success? && reply.values_at("protection", "storage", "cause") == %w[degraded intervention InvalidEffect]
    [expected, "status exit #{result.status.exitstatus}, protection #{reply['protection'].inspect}, storage #{reply['storage'].inspect}, cause #{reply['cause'].inspect}"]
  end

  holds "refused: a record whose strike was altered sets the length of the next ban" do
    altered = record_row.call
    firewall_failures daemon.fetch(:live), [closed]
    observed_unplaced = altered_start&.success? && unplaced.call(closed)
    record_preserved = record_row.call == altered
    reported, observed = storage_refusal.call
    [observed_unplaced && record_preserved && reported,
     "#{closed} unplaced=#{observed_unplaced}; record preserved=#{record_preserved}; #{observed}"]
  end

  holds "refused: a record whose end reason is outside its value list is read for the next ban" do
    restore.call("UPDATE record SET end_reason=13 WHERE scope=#{fixture_host_scope(closed)};")
    altered = record_row.call
    started = launch.call
    firewall_failures daemon.fetch(:live), [closed]
    observed_unplaced = started.success? && unplaced.call(closed)
    record_preserved = record_row.call == altered
    reported, observed = storage_refusal.call
    [observed_unplaced && record_preserved && reported,
     "#{closed} unplaced=#{observed_unplaced}; record preserved=#{record_preserved}; #{observed}"]
  end

  holds "refused: activity offenders reads a repeat record marked log-only" do
    restore.call("UPDATE record SET strike=2,end_reason=11,flags=flags|64 WHERE scope=#{fixture_host_scope(closed)};")
    altered = record_row.call
    started = launch.call
    require_success(started, "start before reading malformed repeat record")
    result = client.call("activity", "offenders")
    error = result.success? ? {} : JSON.parse(result.output).fetch("error", {})
    unchanged = record_row.call == altered
    [result.status.exitstatus == 1 && !error.empty? && unchanged,
     "exit=#{result.status.exitstatus}; query error=#{!error.empty?}; malformed record preserved=#{unchanged}"]
  end

  holds "accepted: the unaltered record sets the next ban to the second strike" do
    restore.call(nil)
    issued = Time.now.to_r
    start_clean.call("start on the unaltered state")
    firewall_failures daemon.fetch(:live), [closed]
    item = nil
    wait_until(15, "the second-strike ban") do
      item = proof_json(client.call("list"), "read active bans").find { |entry| entry.fetch("ip") == closed }
      item && firewall_peers(daemon).include?(closed)
    end
    due = Rational(item.fetch("expiry_us"), 1_000_000)
    [item.fetch("strike") == 2 && due.between?(issued + 86_400 - 1, Time.now.to_r + 86_400),
     "strike=#{item.fetch('strike')}; deadline #{(due - issued).to_f.round} s after the start"]
  end
end
