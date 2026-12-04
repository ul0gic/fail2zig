# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that an eligible confirmed event ages out and cursorless history still serves the retained event.
# Holds: The age comparison uses the fixture clock and configured retention.

require_relative "../proof"

Proof.run "CTL-110" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  retention = 10
  File.write config, File.read(config).sub("[global]\n", "[global]\nhistory_retention = #{retention}\n")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start retention fixture")
  client = daemon.fetch(:client)
  expired = "192.0.2.110"
  live = "192.0.2.111"
  history = lambda do |limit|
    page = proof_json(client.call("history", "--limit", limit.to_s), "read retained history")
    page.fetch("items").map { |item| item.fetch("scope").fetch("address") }
  end
  started = nil
  holds "accepted: both new confirmations are visible within retention" do
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    require_success(client.call("ban", expired, "--jail", "short"), "install expiring fixture peer")
    wait_until(retention, "the older confirmation to approach the retention cutoff") do
      Process.clock_gettime(Process::CLOCK_MONOTONIC) - started >= retention - 2
    end
    require_success(client.call("ban", live, "--jail", "live"), "install newer live fixture peer")
    page = history.call(16)
    peers = firewall_peers(daemon)
    checks = [page.include?(expired), page.include?(live), peers == [expired, live]]
    [checks.all?, "history items=#{page.size} #{page.inspect}; kernel peers=#{peers.inspect}"]
  end
  holds "accepted: an eligible old confirmation ages out while the live effect remains" do
    wait_until(40, "the expired unpinned history item to retire") do
      peers = firewall_peers(daemon)
      page = history.call(16)
      peers == [live] && !page.include?(expired)
    end
    age = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    owners = firewall_owners(daemon)
    [age >= retention && owners == [live],
     format("old item removed after %.2f s; active owners=%s", age, owners.inspect)]
  end

  holds "accepted: cursorless history still returns the retained item after pruning its prefix" do
    available = history.call(16)
    first = history.call(1)
    peers = firewall_peers(daemon)
    checks = [available == [live], first == [live], peers == [live]]
    [checks.all?, "retained items=#{available.size} #{available.inspect}; first page items=#{first.size} #{first.inspect}; kernel peers=#{peers.inspect}"]
  end
end
