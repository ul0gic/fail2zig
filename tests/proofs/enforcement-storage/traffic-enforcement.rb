# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a ban drops an address's connections to this host on each backend and, when asked, to the ports this host publishes.
# Holds: Reachability is judged only by real traffic from the banned source address, never by reading daemon or kernel state.

require_relative "../proof"

FAMILIES = {
  "IPv4" => { host: "192.0.2.1", banned: "192.0.2.142", other: "192.0.2.143", ranged: "192.0.2.150", range: "192.0.2.144/29", prefix: 24 },
  "IPv6" => { host: "2001:db8::1", banned: "2001:db8::142", other: "2001:db8::143", ranged: "2001:db8::150", range: "2001:db8::150/124",
              prefix: 64 }
}.freeze

PUBLISHED_PORT = 8080
FORWARDED_PORT = 2222
# Why: A published port rewrites to the inner server; the second rewrite is a forward written by hand to another machine.
SITES = {
  "IPv4" => { host: Proof::ROUTED_HOST.fetch("IPv4"), inner: "203.0.113.2", machine: "203.0.113.3", other: "198.51.100.100",
              bans: { "a timed ban of an address" => %w[198.51.100.10 198.51.100.10],
                      "a timed ban of a range" => %w[198.51.100.32/28 198.51.100.33],
                      "a permanent ban of an address" => %w[198.51.100.20 198.51.100.20],
                      "a permanent ban of a range" => %w[198.51.100.48/28 198.51.100.49] } },
  "IPv6" => { host: Proof::ROUTED_HOST.fetch("IPv6"), inner: "2001:db8:5::2", machine: "2001:db8:5::3", other: "2001:db8:c::100",
              bans: { "a timed ban of an address" => %w[2001:db8:c::10 2001:db8:c::10],
                      "a timed ban of a range" => %w[2001:db8:c::30/124 2001:db8:c::31],
                      "a permanent ban of an address" => %w[2001:db8:c::20 2001:db8:c::20],
                      "a permanent ban of a range" => %w[2001:db8:c::40/124 2001:db8:c::41] } }
}.freeze
TRANSPORTS = %w[tcp udp].freeze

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

  published = firewall_fixture("nftables", name: "published")
  config = published.fetch(:config)
  setting_off = File.read(config)
  setting_on = setting_off.sub("[global]\n", "[global]\nprotect_published_ports = true\n")
  client = published.fetch(:client)
  sources = SITES.to_h { |family, site| [family, site.fetch(:bans).values.map(&:last) + [site.fetch(:other)]] }
  network = routed_network(published, clients: sources.values.flatten, servers: SITES.values.flat_map { |site| site.values_at(:inner, :machine) })
  publish_ports(published, SITES.values.flat_map do |site|
    [[site.fetch(:host), PUBLISHED_PORT, site.fetch(:inner), 80], [site.fetch(:host), FORWARDED_PORT, site.fetch(:machine), 22]]
  end)
  outside = agent(network.fetch(:client))
  inside = agent(network.fetch(:server))
  here = agent(published.fetch(:unit_prefix))
  each_transport = ->(listeners) { listeners.flat_map { |address, port| TRANSPORTS.map { |proto| [proto, address, port] } } }
  here.call("serve", each_transport.call(SITES.values.map { |site| [site.fetch(:host), Proof::PROBE_PORT] }))
  inside.call("serve", each_transport.call(SITES.values.flat_map { |site| [[site.fetch(:inner), 80], [site.fetch(:machine), 22]] }))
  outside.call("serve", each_transport.call(sources.values.flatten.map { |source| [source, 9000] }))

  # Does:  Names one target for each family, transport and listed source, from the client's side to the port given by the block.
  toward = lambda do |pick, &target|
    SITES.each_with_object({}) do |(family, site), specs|
      pick.call(family, site).each do |source|
        TRANSPORTS.each { |proto| specs["#{proto} #{source}"] = [proto, source, *target.call(site)] }
      end
    end
  end
  through_published = ->(pick) { toward.call(pick) { |site| [site.fetch(:host), PUBLISHED_PORT] } }
  through_forward = ->(pick) { toward.call(pick) { |site| [site.fetch(:host), FORWARDED_PORT] } }
  to_host = ->(pick) { toward.call(pick) { |site| [site.fetch(:host), Proof::PROBE_PORT] } }
  routed = ->(pick) { toward.call(pick) { |site| [site.fetch(:inner), 80] } }
  others = ->(_, site) { [site.fetch(:other)] }
  everyone = ->(family, _) { sources.fetch(family) }
  all = ->(specs, outcome) { specs.to_h { |name, _| [name, outcome] } }
  probes = ->(specs, outcome, seconds = 8) { observe(all.call(specs, outcome), seconds) { outside.call("probe", specs) } }

  permanent = ->(kind) { kind.include?("permanent") }
  place = lambda do |kind, target|
    next place_standing(published, target) if permanent.call(kind)

    require_success(client.call("ban", target, "--jail", "live", "--duration", "1h", "--force"), "ban #{target}")
  end
  lift = lambda do |kind, target|
    next release_standing(published, target) if permanent.call(kind)

    require_success(client.call("unban", target, "--jail", "live"), "unban #{target}")
  end
  banned = ->(kind) { ->(_, site) { [site.fetch(:bans).fetch(kind).last] } }
  with_bans = lambda do |kinds, &body|
    placed = []
    kinds.each do |kind|
      SITES.each_value do |site|
        target = site.fetch(:bans).fetch(kind).first
        place.call(kind, target)
        placed << [kind, target]
      end
    end
    body.call
  ensure
    placed.each { |kind, target| lift.call(kind, target) }
  end

  start = lambda do |text, suffix|
    File.write config, text
    require_success(published.fetch(:launch).call("#{published.fetch(:unit_prefix)}-#{suffix}.service"), "start with the setting #{suffix}")
    wait_until(15, "active protection with the setting #{suffix}") { firewall_status(published).values_at("protection", "knowledge") == %w[active fresh] }
  end

  holds "accepted: with the setting on and before any ban, every source uses the published port and reaches this host" do
    start.call(setting_on, "on")
    specs = through_published.call(everyone).merge(to_host.call(everyone).transform_keys { |name| "host #{name}" })
    passed, detail = tally(probes.call(specs, "open", 15), all.call(specs, "open"))
    coverage = firewall_status(published).fetch("coverage", "absent")
    [passed && coverage == "host_and_published", "#{detail}; status coverage #{coverage}"]
  end

  SITES.fetch("IPv4").fetch(:bans).each_key do |kind|
    holds "refused: with the setting on, #{kind} lets its source use the published port on a new or an open connection" do
      held = through_published.call(banned.call(kind))
      bystanders = through_published.call(others)
      opened = outside.call("open", held.merge(bystanders))
      before = opened.values.all?("open")
      begin
        SITES.each_value { |site| place.call(kind, site.fetch(:bans).fetch(kind).first) }
        fresh = probes.call(held, "blocked", 15)
        open_already = outside.call("ping", held.keys)
        unbanned = outside.call("ping", bystanders.keys)
        beside = outside.call("probe", bystanders)
      ensure
        outside.call("close", opened.keys)
      end
      new_passed, new_detail = tally(fresh, all.call(held, "blocked"))
      held_passed, held_detail = tally(open_already, all.call(held, "blocked"))
      other_passed = tally(unbanned, all.call(bystanders, "open")).first && tally(beside, all.call(bystanders, "open")).first
      [before && new_passed && held_passed && other_passed,
       "open before=#{before}; new connections refused: #{new_detail}; open connections refused: #{held_detail}; " \
       "other sources still served=#{other_passed}"]
    end

    holds "accepted: with the setting on, ending #{kind} opens the published port again" do
      SITES.each_value { |site| lift.call(kind, site.fetch(:bans).fetch(kind).first) }
      specs = through_published.call(banned.call(kind))
      # Why: A released permanent range leaves the kernel when the next build of its family switches slots.
      tally(probes.call(specs, "open", 15), all.call(specs, "open"))
    end
  end

  holds "refused: with the setting on, a port forward written by hand to another machine lets a banned source through" do
    kind = "a timed ban of an address"
    specs = through_forward.call(banned.call(kind))
    bystanders = through_forward.call(others)
    before = tally(probes.call(specs, "open"), all.call(specs, "open")).first
    passed = detail = beside = nil
    with_bans.call([kind]) do
      passed, detail = tally(probes.call(specs, "blocked"), all.call(specs, "blocked"))
      beside = tally(outside.call("probe", bystanders), all.call(bystanders, "open")).first
    end
    [before && passed && beside, "open before=#{before}; banned: #{detail}; other sources still served=#{beside}"]
  end

  compared = ["a timed ban of an address", "a timed ban of a range", "a permanent ban of an address"]
  banned_sources = ->(family, site) { compared.map { |kind| site.fetch(:bans).fetch(kind).last } }
  outbound = SITES.each_with_object({}) do |(family, site), specs|
    (banned_sources.call(family, site) + [site.fetch(:other)]).each do |source|
      TRANSPORTS.each { |proto| specs["#{proto} #{source}"] = [proto, site.fetch(:inner), source, 9000] }
    end
  end
  # Does:  Records plain routed and server-opened traffic, new and opened before the bans, with bans on the compared sources.
  measure = lambda do
    plain = routed.call(->(family, site) { banned_sources.call(family, site) + [site.fetch(:other)] })
    held_out = outside.call("open", plain)
    held_in = inside.call("open", outbound)
    seen = { "held routed before the ban" => held_out, "held server-opened before the ban" => held_in }
    with_bans.call(compared) do
      refused = to_host.call(banned_sources)
      seen["host"] = tally(probes.call(refused, "blocked", 15), all.call(refused, "blocked"))
      seen["published"] = outside.call("probe", through_published.call(banned_sources))
      seen["routed"] = outside.call("probe", plain).transform_keys { |name| "new #{name}" }
                              .merge(outside.call("ping", plain.keys).transform_keys { |name| "open #{name}" })
      seen["server"] = inside.call("probe", outbound).transform_keys { |name| "new #{name}" }
                             .merge(inside.call("ping", outbound.keys).transform_keys { |name| "open #{name}" })
    end
    outside.call("close", plain.keys)
    inside.call("close", outbound.keys)
    seen
  end

  measured = {}
  holds "accepted: with the setting on, the bans for the comparison refuse this host and the published port" do
    measured[:on] = measure.call
    passed, detail = measured[:on].fetch("host")
    reached = measured[:on].fetch("published").reject { |_, outcome| outcome == "blocked" }
    [passed && reached.empty?, "host: #{detail}; published port reached by #{reached.keys.inspect}"]
  end

  holds "refused: with the setting off, a banned source reaches a service on this host" do
    stopped_fixture published, "#{published.fetch(:unit_prefix)}-on.service"
    start.call(setting_off, "off")
    measured[:off] = measure.call
    measured[:off].fetch("host")
  end

  holds "accepted: with the setting off, a banned source still uses the published port, on a new or an open connection" do
    kind = "a timed ban of an address"
    held = through_published.call(banned.call(kind))
    opened = outside.call("open", held)
    refused = to_host.call(banned.call(kind))
    host_passed = new_seen = open_seen = nil
    begin
      with_bans.call([kind]) do
        host_passed = tally(probes.call(refused, "blocked"), all.call(refused, "blocked")).first
        new_seen = outside.call("probe", held)
        open_seen = outside.call("ping", held.keys)
      end
    ensure
      outside.call("close", opened.keys)
    end
    new_passed, new_detail = tally(new_seen, all.call(held, "open"))
    held_passed, held_detail = tally(open_seen, all.call(held, "open"))
    [opened.values.all?("open") && host_passed && new_passed && held_passed,
     "same ban refuses this host=#{host_passed}; new: #{new_detail}; open before the ban: #{held_detail}"]
  end

  { "plain routed traffic from a banned client is the same with the setting on and off" => ["routed", "held routed before the ban"],
    "connections the inner server opens itself are the same with the setting on and off" => ["server", "held server-opened before the ban"] }
    .each do |name, (part, opened)|
    holds "accepted: #{name}" do
      on, off = %i[on off].map { |word| measured.fetch(word) { raise "no measurement with the setting #{word}" } }
      bystanders = SITES.values.map { |site| site.fetch(:other) }
      alive = [on, off].all? do |run|
        run.fetch(opened).values.all?("open") &&
          run.fetch(part).select { |key, _| bystanders.any? { |source| key.end_with?(" #{source}") } }.values.all?("open")
      end
      passed, detail = tally(off.fetch(part), on.fetch(part))
      [alive && passed, "off compared with on: #{detail}; open before the bans and other sources served=#{alive}; " \
                        "with the setting on #{on.fetch(part).values.tally}"]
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
