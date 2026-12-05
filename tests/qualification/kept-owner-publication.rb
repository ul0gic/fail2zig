# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks owner reads when a native decision keeps a manual owner, then releases and replaces that owner.
# Holds: Two enforcing jails share one private nftables rule. Each native decision must commit with its own source offset.

# Why: The owner-read counters need a -Ddiag binary with metrics, curl, SQLite and the isolated f2z-target namespace.
require_relative "../proofs/proof"

Proof.run "kept owner publication" do
  daemon = operator_fixture(metrics: true)
  client = daemon.fetch(:client)
  peer = "192.0.2.31"
  sql = ->(statement) { fixture_sql(daemon.fetch(:state), statement).strip }
  list = -> { proof_json(client.call("list"), "read the shared owner list").sort_by { |row| row.fetch("jail") } }
  owners = -> { sql.call("SELECT jail,hex(decision_id),revision,lease_kind,deadline_us,origin FROM effect_owners ORDER BY jail;") }
  ingest = lambda do |ordinal|
    log = daemon.fetch(:live)
    firewall_failures(log, [peer])
    offset = File.size(log)
    wait_until(15, "native decision #{ordinal} committed at file offset #{offset}") do
      sql.call(<<~SQL) == ordinal.to_s
        SELECT d.ordinal FROM retry_decisions d JOIN source_cursors c USING(jail,source,occurrence)
        WHERE d.jail='live' AND hex(d.subject)='C000021F' AND d.enforce=1
          AND json_extract(CAST(c.cursor AS TEXT),'$.offset')=#{offset};
      SQL
    end
    offset
  end
  metrics = lambda do
    text = require_success(daemon.fetch(:kernel).call("curl", "-fsS", "http://127.0.0.1:9100/metrics"), "read isolated metrics")
    text.scan(/^f2z_diag_(owner_full_pages|owner_scope_reads|file_records|wakes)_total (\d+)$/).to_h.transform_values(&:to_i)
  end
  sample = lambda do |records|
    prior = nil
    wait_until(8, "diagnostic counters for #{records} committed records (-Ddiag required)") do
      prior = metrics.call
      prior.size == 4 && prior.fetch("file_records") == records
    end
    value = nil
    wait_until(6, "the next diagnostic publication after those commits") do
      value = metrics.call
      value.fetch("wakes") > prior.fetch("wakes")
    end
    value.values_at("owner_full_pages", "owner_scope_reads")
  end

  { "live" => "6m", "short" => "5m" }.each do |jail, duration|
    require_success(client.call("ban", peer, "--jail", jail, "--duration", duration, "--force"), "add #{jail} manual owner")
  end
  wait_until(15, "two confirmed manual owners of one installed address") do
    list.call.map { |row| row.values_at("ip", "jail", "origin", "confirmed") } ==
      [[peer, "live", "manual", true], [peer, "short", "manual", true]] && firewall_peers(daemon) == [peer]
  end
  original = list.call
  identity = owners.call
  raise "unverified: expected two durable owners" unless identity.lines.size == 2
  before = sample.call(0)
  offset = ingest.call(1)
  after = sample.call(1)
  holds "a committed native decision that keeps its existing owner causes no owner reads" do
    delta = after.zip(before).map { |a, b| a - b }
    same_identity = owners.call == identity
    same_list = list.call == original
    installed = firewall_peers(daemon)
    [delta == [0, 0] && same_identity && same_list && installed == [peer],
     "native ordinal=1 offset=#{offset} owner full-page and keyed reads=#{before.inspect}->#{after.inspect} delta=#{delta.inspect} " \
     "same_owner_rows=#{same_identity} same_list=#{same_list} installed=#{installed.inspect}"]
  end

  holds "releasing one owner preserves its sibling and the next detection publishes a replacement" do
    require_success(client.call("unban", peer, "--jail", "live"), "release the first owner")
    sibling = original.select { |row| row.fetch("jail") == "short" }
    wait_until(12, "only the original sibling owner, still installed") { list.call == sibling && firewall_peers(daemon) == [peer] }
    replacement_offset = ingest.call(2)
    wait_until(15, "the confirmed replacement and the preserved sibling") do
      rows = list.call
      rows.size == 2 && rows.last == sibling.first &&
        rows.first.values_at("ip", "jail", "origin", "ban_count", "confirmed") == [peer, "live", "detection", 2, true] &&
        firewall_peers(daemon) == [peer]
    end
    changed = sample.call(2)
    require_success(client.call("unban", peer, "--jail", "short"), "release the sibling")
    require_success(client.call("unban", peer, "--jail", "live"), "release the final owner")
    wait_until(12, "no listed owner or installed address") { list.call.empty? && firewall_peers(daemon).empty? }
    [changed.sum > after.sum, "replacement ordinal=2 offset=#{replacement_offset} owner reads=#{changed.inspect}; final rule absent"]
  end
end
