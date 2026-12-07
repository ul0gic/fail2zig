# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a confirmed ban and a standing entry on each backend drop the address's new TCP connections and their end lets them through.
# Holds: Reachability is judged only by a real connect from the banned source address, never by reading daemon or kernel state.

require_relative "../proof"

FAMILIES = {
  "IPv4" => { host: "192.0.2.1", banned: "192.0.2.142", other: "192.0.2.143", ranged: "192.0.2.150", range: "192.0.2.144/29", prefix: 24 },
  "IPv6" => { host: "2001:db8::1", banned: "2001:db8::142", other: "2001:db8::143", ranged: "2001:db8::150", range: "2001:db8::150/124",
              prefix: 64 }
}.freeze

Proof.run "CTL-120" do
  %w[nftables ipset iptables].each do |backend|
    fixture = firewall_fixture(backend, name: "traffic-#{backend}")
    hosts = FAMILIES.each_value.map { |family| "#{family.fetch(:host)}/#{family.fetch(:prefix)}" }
    peers = FAMILIES.each_value.flat_map do |family|
      family.values_at(:banned, :other, :ranged).map { |address| "#{address}/#{family.fetch(:prefix)}" }
    end
    # Why: The peer is a second namespace behind a veth pair, so probes cross a real interface from addresses that are not the host's.
    network = traffic_peer(fixture, hosts: hosts, peers: peers)
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start #{backend} fixture")
    reach = network.fetch(:reach)
    wait_until(10, "the peer path on #{backend}") do
      FAMILIES.each_value.all? { |family| reach.call(family.fetch(:other), family.fetch(:host)) == "open" }
    end

    FAMILIES.each do |label, family|
      banned = family.fetch(:banned)
      other = family.fetch(:other)
      target = family.fetch(:host)

      holds "accepted: before any ban both #{label} sources connect on #{backend}" do
        seen = [reach.call(banned, target), reach.call(other, target)]
        [seen == %w[open open], "banned source #{seen[0]}, other source #{seen[1]}"]
      end

      holds "refused: a confirmed #{backend} ban lets the banned #{label} source connect" do
        require_success(fixture.fetch(:client).call("ban", banned, "--jail", "live", "--force"), "ban #{banned}")
        wait_until(8, "the #{label} ban on #{backend}") { firewall_owners_match?(fixture, [banned]) }
        seen = reach.call(banned, target)
        [seen == "blocked", "banned source #{seen}"]
      end

      holds "accepted: while #{banned} is banned on #{backend}, #{other} still connects" do
        seen = reach.call(other, target)
        [seen == "open", "other source #{seen}"]
      end

      holds "accepted: unban on #{backend} lets the #{label} source connect again" do
        require_success(fixture.fetch(:client).call("unban", banned, "--jail", "live"), "unban #{banned}")
        wait_until(8, "the #{label} unban on #{backend}") { firewall_owners_match?(fixture, []) }
        seen = reach.call(banned, target)
        [seen == "open", "banned source after unban #{seen}"]
      end

      holds "refused: a standing #{backend} entry lets the banned #{label} source connect" do
        place_standing(fixture, banned)
        seen = [reach.call(banned, target), reach.call(other, target)]
        [seen == %w[blocked open] && firewall_peers(fixture).empty?, "standing source #{seen[0]}, other source #{seen[1]}; no active entry"]
      end

      holds "accepted: release on #{backend} lets the #{label} source of a standing entry connect again" do
        release_standing(fixture, banned)
        seen = reach.call(banned, target)
        [seen == "open", "released source #{seen}"]
      end

      ranged = family.fetch(:ranged)
      range = family.fetch(:range)
      holds "refused: a standing #{backend} range #{range} lets the #{label} source #{ranged} inside it connect" do
        place_standing(fixture, range)
        seen = [reach.call(ranged, target), reach.call(other, target)]
        [seen == %w[blocked open], "source inside the range #{seen[0]}, source outside it #{seen[1]}"]
      end

      holds "accepted: release of the #{backend} range lets the #{label} source inside it connect again" do
        release_standing(fixture, range)
        # Why: A released range leaves the kernel when the next build of its family switches slots, after its placement has closed.
        wait_until(15, "the released #{label} range to stop dropping") { reach.call(ranged, target) == "open" }
        [true, "source inside the released range connects"]
      end
    end
  end

  holds "refused: with 210 offenders arriving at 4 per second, a ban takes over 10 seconds to reach the kernel or health drops" do
    fixture = firewall_fixture("nftables", name: "steady")
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start steady fixture")
    offenders = Array.new(210) { |n| "198.18.0.#{n + 1}" }
    appended = {}
    seen = {}
    unhealthy = []
    clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
    observe = lambda do
      now = clock.call
      (firewall_peers(fixture) & offenders).each { |peer| seen[peer] ||= now }
      state = firewall_status(fixture)
      unhealthy << state.values_at("storage", "knowledge") unless state.values_at("storage", "knowledge") == %w[healthy fresh]
    end
    offenders.each do |peer|
      firewall_failures fixture.fetch(:live), [peer]
      appended[peer] = clock.call
      observe.call if appended.size % 4 == 0
      sleep 0.25
    end
    wait_until(15, "every steady-arrival ban in the kernel") do
      observe.call
      seen.size == offenders.size
    end
    worst = offenders.map { |peer| seen.fetch(peer) - appended.fetch(peer) }.max
    [worst <= 10 && unhealthy.empty?, format("%d of 210 installed; slowest observed %.2f s after its log line; unhealthy samples %s",
                                             seen.size, worst, unhealthy.first(3).inspect)]
  end
end
