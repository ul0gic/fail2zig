# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves what status and lookup say a ban covers, with and without published ports, when log-only and after table damage.
# Holds: Every withdrawn claim follows a confirmed one read from the same daemon, and damage touches only that fixture's namespace.

require_relative "../proof"

Proof.run "CTL-003" do
  banned = "192.0.2.200"
  number = 0
  # Does:  Starts a daemon on its own namespace and state with one ban, with the published-port setting and enforcement as given.
  start = lambda do |setting:, enforce: true|
    number += 1
    fixture = firewall_fixture("nftables", name: "cover-#{number}")
    config = fixture.fetch(:config)
    text = File.read(config)
    text = text.sub("[global]\n", "[global]\nprotect_published_ports = true\n") if setting
    text = text.sub("[defaults]\n", "[defaults]\nenforce = false\n") unless enforce
    File.write config, text
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start coverage fixture #{number}")
    if enforce
      require_success(fixture.fetch(:client).call("ban", banned, "--jail", "live", "--force"), "ban #{banned}")
      wait_until(15, "fresh readback of the ban") { firewall_status(fixture).fetch("knowledge") == "fresh" }
    end
    fixture
  end
  host_only = coverage_expected("Covers: this host only", "host")
  both = coverage_expected("Covers: this host and its published ports", "host_and_published")
  unconfirmed = coverage_expected("Coverage: unconfirmed", "unconfirmed")

  { "off" => [false, host_only, "this host only"], "on" => [true, both, "this host and its published ports"] }
    .each do |word, (setting, wanted, claim)|
    holds "accepted: with the setting #{word}, status and lookup say bans cover #{claim}" do
      fixture = start.call(setting: setting)
      seen = observe(wanted, 15) { coverage_view(fixture, banned) }
      stopped_fixture fixture
      [seen == wanted, seen.inspect]
    end
  end

  holds "accepted: a daemon that only logs shows no coverage line in status or lookup, with the setting off or on" do
    wanted = coverage_expected(nil, nil)
    seen = [false, true].map do |setting|
      fixture = start.call(setting: setting, enforce: false)
      view = coverage_view(fixture, banned)
      protection = firewall_status(fixture).fetch("protection")
      stopped_fixture fixture
      [protection, view]
    end
    [seen.all? { |protection, view| protection == "log-only" && view == wanted }, seen.inspect]
  end

  # Does:  Damages a confirmed table and passes when every view withdraws its claim within one full readback and its time limit.
  withdraws = lambda do |setting, &damage|
    fixture = start.call(setting: setting)
    confirmed = setting ? both : host_only
    before = observe(confirmed, 15) { coverage_view(fixture, banned) }
    next [false, "no confirmed claim before the damage: #{before.inspect}"] unless before == confirmed

    nft = ->(*args) { netns_nft(fixture, *args) }
    table = daemon_table(nft)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    damage.call(nft, table.fetch(:name), fixture)
    changed = daemon_table(nft) != table
    seen = observe(unconfirmed, 65) { coverage_view(fixture, banned) }
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    stopped_fixture fixture
    [changed && seen == unconfirmed && took <= 65, format("table changed=%s; after %.1f s: %s", changed, took, seen.inspect)]
  end
  handle = lambda do |nft, table, chain|
    rules = JSON.parse(nft.call("-j", "list", "chain", "inet", table, chain)).fetch("nftables").filter_map { |object| object["rule"] }
    raise "chain #{chain} holds no rule to damage" if rules.empty?

    rules.first.fetch("handle").to_s
  end

  holds "refused: with the setting on, coverage is still claimed after the rule for published ports is deleted" do
    withdraws.call(true) { |nft, table| nft.call("delete", "rule", "inet", table, "published", "handle", handle.call(nft, table, "published")) }
  end

  holds "refused: with the setting on, coverage is still claimed after the rule for published ports is changed" do
    withdraws.call(true) do |nft, table|
      nft.call("replace", "rule", "inet", table, "published", "handle", handle.call(nft, table, "published"), "ct", "status", "dnat",
               "jump", "banned")
    end
  end

  holds "refused: with the setting on, coverage is still claimed after a rule is added to the chain for published ports" do
    withdraws.call(true) { |nft, table| nft.call("insert", "rule", "inet", table, "published", "accept") }
  end

  holds "refused: with the setting on, coverage is still claimed after the chain that holds the ban rules is emptied" do
    withdraws.call(true) { |nft, table| nft.call("flush", "chain", "inet", table, "banned") }
  end

  holds "refused: with the setting off, coverage is still claimed after the input rules are deleted" do
    withdraws.call(false) { |nft, table| nft.call("flush", "chain", "inet", table, "input") }
  end

  holds "refused: coverage is still claimed after firewall withdraw" do
    withdraws.call(true) do |_, _, fixture|
      require_success(fixture.fetch(:client).call("firewall", "withdraw"), "withdraw the daemon's rules")
    end
  end
end
