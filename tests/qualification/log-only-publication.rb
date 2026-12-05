# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Measures log-only enumeration across a committed failure and checks decision visibility through expiry and restart.
# Holds: Each sample follows the durable source cursor and a fresh diagnostic publication.

# Why: Needs a -Ddiag binary with metrics, Ruby, SQLite, curl and an isolated f2z-target proof namespace.

require_relative "../proofs/proof"

Proof.run "log-only publication" do
  daemon = firewall_fixture("nftables", name: "publication")
  config = daemon.fetch(:config)
  File.write config, File.read(config)
    .sub("metrics_enabled = false", "metrics_enabled = true")
    .sub("maxretry = 1", "maxretry = 2")
    .sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
    .sub(%(bantime = "#{daemon.fetch(:short_seconds)}s"), 'bantime = "30s"')
  unit = daemon.fetch(:unit)
  require_success(daemon.fetch(:launch).call(unit), "start isolated qualification daemon")
  client = daemon.fetch(:client)
  state = File.join(File.dirname(config), "state.sqlite")
  log = daemon.fetch(:short)
  seed = "192.0.2.20"
  peer = "192.0.2.10"
  list = -> { proof_json(client.call("list", "--jail", "short"), "read log-only decisions") }
  decisions = -> { list.call.map { |row| row.values_at("ip", "ban_count", "confirmed") } }
  ingest = lambda do |peers|
    firewall_failures(log, peers)
    size = File.size(log)
    wait_until(12, "committed short-file offset #{size}") do
      fixture_sql(state, "SELECT json_extract(CAST(cursor AS TEXT),'$.offset') FROM source_cursors WHERE jail='short';").strip == size.to_s
    end
    size
  end
  metrics = lambda do
    body = require_success(daemon.fetch(:kernel).call("curl", "-fsS", "http://127.0.0.1:9100/metrics"), "read isolated metrics")
    body.scan(/^f2z_diag_(retry_live_reads|file_records|wakes)_total (\d+)$/).to_h.transform_values(&:to_i)
  end
  sample = lambda do |files|
    prior = metrics.call
    wait_until(6, "diagnostic counters; a -Ddiag candidate with metrics is required") do
      prior = metrics.call unless prior.size == 3
      prior.size == 3
    end
    value = nil
    wait_until(8, "a new diagnostic publication covering #{files} committed records") do
      value = metrics.call
      value.fetch("wakes") > prior.fetch("wakes") && value.fetch("file_records") == files
    end
    value.fetch("retry_live_reads")
  end

  ingest.call([seed, seed])
  wait_until(12, "seed decision at ordinal one") { decisions.call == [[seed, 1, false]] }
  before_list = list.call
  before = sample.call(2)
  offset = ingest.call([peer])
  tracked = fixture_sql(state, "SELECT decisions FROM retry_states WHERE jail='short' AND hex(subject)='C000020A';").strip
  raise "unverified: below-threshold input at offset #{offset} has retry count #{tracked.inspect}" unless tracked == "0"
  after = sample.call(3)
  after_list = list.call
  holds "a committed failure below threshold leaves the published decision set alone" do
    same_list = before_list == after_list
    [after == before && same_list,
     "committed offset=#{offset} decisions for new subject=#{tracked} retry_live_reads=#{before}->#{after} delta=#{after - before} " \
     "same_list=#{same_list} before=#{before_list.inspect} after=#{after_list.inspect}"]
  end

  ingest.call([peer])
  expected = [[peer, 1, false], [seed, 1, false]]
  marker = "would-ban: jail='short' ip=#{peer}"
  wait_until(12, "both ordered decisions and the new decision notice") { decisions.call == expected && journal(unit).include?(marker) }
  original = list.call
  holds "adding an ignore entry reports the existing log-only decision and retains it" do
    reply = proof_json(client.call("ignore", "add", peer, "--jail", "short"), "add runtime ignore")
    ban = reply.fetch("bans").first
    ok = reply.fetch("bans_total") == 1 && ban&.values_at("scope", "relation", "lift", "confirmed") == [peer, "inside_entry", "kept", false]
    require_success(client.call("ignore", "remove", peer, "--jail", "short"), "remove runtime ignore")
    [ok && list.call == original, "related bans=#{reply.fetch('bans').inspect}"]
  end

  stopped_fixture(daemon)
  reopened = "#{daemon.fetch(:unit_prefix)}-reopen.service"
  require_success(daemon.fetch(:launch).call(reopened), "restart on the same state")
  holds "restart publishes the same live deadlines without repeating a would-ban notice" do
    wait_until(12, "restored log-only decisions") { list.call == original }
    [original.all? { |row| row.fetch("expiry_us").is_a?(Integer) } && !journal(reopened).include?(marker),
     "restored deadlines=#{original.map { |row| row.fetch('expiry_us') }}"]
  end
  wait_until(40, "both finite decisions to expire without input") { list.call.empty? }
  ingest.call([peer, peer])
  holds "a quiet expiry permits the same subject to publish ordinal two" do
    wait_until(12, "re-ban and its new notice") { decisions.call == [[peer, 2, false]] && journal(reopened).include?(marker) }
    notices = journal(reopened).lines.count { |line| line.include?(marker) }
    [notices == 1 && firewall_peers(daemon).empty?, "listed=#{decisions.call.inspect} would-ban notices since restart=#{notices}"]
  end
end
