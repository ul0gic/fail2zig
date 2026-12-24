# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks a log-only decision is one closed log_only record in history, never a list row, a strike or a kernel element.
# Holds: Every address is a fixture value and the daemon runs in a private network namespace with nothing enforced for the log-only jail.

require_relative "../proofs/proof"

Proof.run "log-only publication" do
  daemon = firewall_fixture("nftables", name: "publication")
  config = daemon.fetch(:config)
  File.write config, File.read(config).sub("maxretry = 1", "maxretry = 2").sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
  unit = daemon.fetch(:unit)
  require_success(daemon.fetch(:launch).call(unit), "start isolated qualification daemon")
  client = daemon.fetch(:client)
  log = daemon.fetch(:short)
  seed = "192.0.2.20"
  peer = "192.0.2.10"
  committed = -> { firewall_status(daemon).fetch("committed_records", 0) }
  ingest = lambda do |peers|
    before = committed.call
    firewall_failures(log, peers)
    wait_until(12, "#{peers.size} committed records") { committed.call >= before + peers.size }
  end
  history = -> { proof_json(client.call("history", "--jail", "short", "--limit", "256"), "read the log-only records").fetch("items") }
  log_only = ->(address) { history.call.select { |row| row.fetch("entry") == address && row.fetch("end") == "log_only" } }
  listed = -> { proof_json(client.call("list", "--jail", "short"), "read the log-only jail's bans") }
  untouched = lambda do |address|
    looked = standing_lookup(daemon, address)
    [looked.fetch("state") == "not_banned" && looked.dig("strike", "count").zero? && listed.call.empty? && firewall_peers(daemon).empty?,
     "lookup #{looked.fetch('state')} at strike #{looked.dig('strike', 'count')}; list #{listed.call.size} rows; kernel #{firewall_peers(daemon).inspect}"]
  end

  ingest.call([seed, seed])
  wait_until(12, "the seed's log-only record") { log_only.call(seed).size == 1 }
  ingest.call([peer])
  holds "a committed failure below threshold appends no record and no list row" do
    found = log_only.call(peer)
    clean, observed = untouched.call(peer)
    [found.empty? && clean, "log_only records for #{peer}: #{found.size}; #{observed}"]
  end

  ingest.call([peer])
  wait_until(12, "the peer's log-only record") { log_only.call(peer).size == 1 }
  holds "a decision at threshold is one closed log_only record of the jail, never a list row, a strike or a kernel element" do
    row = log_only.call(peer).first
    shape = row.values_at("state", "origin", "jail", "pending") == ["closed", "detection", "short", false]
    clean, observed = untouched.call(peer)
    [shape && clean, "record #{row.values_at('id', 'state', 'origin', 'jail', 'end').inspect}; #{observed}"]
  end

  holds "history lists the later decision first and status.records names the oldest record held" do
    rows = history.call
    order = rows.map { |row| row.fetch("entry") }
    records = nil
    # Why: Status takes the ban history from the daemon's once-a-second sample, so a new record appears there a moment later.
    wait_until(5, "the record history in status") { (records = firewall_status(daemon).fetch("records")).fetch("records_since_us") }
    oldest = rows.map { |row| row.fetch("ended_us") }.min
    since = records.fetch("records_since_us")
    [order == [peer, seed] && rows.map { |row| row.fetch("seq") }.each_cons(2).all? { |a, b| a > b } &&
       (since - oldest).abs <= 1_000_000 && records.fetch("retention_held_s") == records.fetch("retention_asked_s"),
     "history #{order.inspect}; records #{records.inspect}; oldest end #{oldest}"]
  end

  original = history.call
  stopped_fixture(daemon)
  reopened = "#{daemon.fetch(:unit_prefix)}-reopen.service"
  require_success(daemon.fetch(:launch).call(reopened), "restart on the same state")
  holds "a restart keeps the log-only records as they were and decides nothing again" do
    after = history.call
    clean, observed = untouched.call(peer)
    [after == original && clean, "#{after.size} records after the restart, unchanged=#{after == original}; #{observed}"]
  end

  ingest.call([peer, peer])
  holds "further failures add log_only records and still never a list row, a strike or a kernel element" do
    wait_until(12, "a further log-only record") { log_only.call(peer).size >= 2 }
    clean, observed = untouched.call(peer)
    [clean, "log_only records for #{peer}: #{log_only.call(peer).size}; #{observed}"]
  end
end
