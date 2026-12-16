# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks every log-only record of a mixed-family run, or beside 16,384 prepared records, is listed once across history's pages.
# Holds: Prepared records are written by the fixture generator into a proof-owned state before the daemon first opens it.

require "ipaddr"
require_relative "../proofs/proof"

abort "usage: log-only-page-boundary.rb [--ceiling]" unless [[], ["--ceiling"]].include?(ARGV)
ceiling = ARGV == ["--ceiling"]
count = ceiling ? 1 : 257
prepared = ceiling ? 16_384 : 0
v4 = (1..(count + 1) / 2).map { |i| "198.18.#{i / 256}.#{i % 256}" }
v6 = (1..count / 2).map { |i| "2001:db8::#{i.to_s(16)}" }
peers = v4.zip(v6).flatten.compact
expected = peers.map { |ip| IPAddr.new(ip).to_s }.sort

Proof.run "log-only records across history pages at #{prepared + count} records" do
  daemon = firewall_fixture("nftables", name: "boundary")
  config = daemon.fetch(:config)
  run = File.dirname(config)
  text = File.read(config).sub(/\[jails\.live\].*?(?=\[jails\.short\])/m, "").sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
  if ceiling
    dir = "#{run}/records"
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    require_success(command(helper, "records", dir, "count=#{prepared}", "age=1h", "step_ms=100", "jail=short", as: "fail2zig", seconds: 120),
                    "prepare #{prepared} closed records")
    text = text.sub("#{run}/state.sqlite", "#{dir}/fail2zig.sqlite")
  end
  File.write config, text
  unit = daemon.fetch(:unit)
  require_success(daemon.fetch(:launch).call(unit), "start the private daemon")
  client = daemon.fetch(:client)
  walk = lambda do
    items = []
    cursor = nil
    loop do
      page = proof_json(client.call("history", "--jail", "short", "--limit", "256", *(cursor ? ["--cursor", cursor] : [])), "read a history page")
      items.concat(page.fetch("items"))
      cursor = page["next_cursor"]
      break if cursor.nil?
    end
    items
  end
  log_only = ->(items) { items.select { |row| row.fetch("end") == "log_only" } }
  firewall_failures(daemon.fetch(:short), peers)
  items = nil
  wait_until(60, "#{peers.size} log-only records") { log_only.call(items = walk.call).size >= peers.size }
  verdict = lambda do |rows|
    found = log_only.call(rows)
    entries = found.map { |row| IPAddr.new(row.fetch("entry")).to_s }.sort
    ids = rows.map { |row| row.fetch("id") }
    descending = rows.map { |row| row.fetch("seq") }.each_cons(2).all? { |a, b| a > b }
    checks = [entries == expected, rows.size == prepared + peers.size, ids.uniq.size == ids.size, descending,
              found.all? { |row| row.fetch("state") == "closed" && row.fetch("jail") == "short" }]
    [checks.all?, "records #{rows.size} of #{prepared + peers.size}; log_only #{found.size} of #{peers.size}; ids unique=#{ids.uniq.size == ids.size}; " \
                  "seq descending=#{descending}; entries match=#{entries == expected}"]
  end

  holds "history pages hold every log-only record once, latest closed first, and list holds none" do
    passed, observed = verdict.call(items)
    listed = proof_json(client.call("list", "--jail", "short"), "read the log-only jail's bans")
    [passed && listed.empty?, "#{observed}; list rows #{listed.size}"]
  end

  stopped_fixture(daemon)
  reopened = "#{daemon.fetch(:unit_prefix)}-restore.service"
  require_success(daemon.fetch(:launch).call(reopened), "restart on the same state")
  holds "after a restart the same pages hold the same records" do
    after = walk.call
    passed, observed = verdict.call(after)
    [passed && after == items, "#{observed}; unchanged=#{after == items}"]
  end
end
