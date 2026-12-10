# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that range and ignore sets hold only maximal ranges, switched in from a spare slot, while every nested claim stays recorded.
# Holds: Ranges, ignore entries and hand-added kernel content are fixture values inside the proof's private namespaces.

require_relative "../proof"

Proof.run "CTL-127" do
  host = "198.51.100.1"
  inner = "198.51.100.7"
  outer = "198.51.100.200"
  wide = "198.51.100.0/24"
  narrow = "198.51.100.0/26"
  stale = "198.51.100.128/25"
  wide6 = "2001:db8:5::/48"
  narrow6 = "2001:db8:5::/56"
  slots = ->(kernel, family) { [kernel.fetch("#{family}_a", nil), kernel.fetch("#{family}_b", nil)] }

  %w[nftables ipset].each do |backend|
    daemon = firewall_fixture(backend, name: "ranges-#{backend}")
    config = daemon.fetch(:config)
    File.write config, File.read(config).sub("[defaults]\n", "[defaults]\nignoreip = [\"203.0.113.0/28\", \"203.0.113.0/24\"]\n")
    network = traffic_peer(daemon, hosts: ["#{host}/24"], peers: ["#{inner}/24", "#{outer}/24"])
    reach = ->(source) { network.fetch(:reach).call(source, host) }
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the #{backend} range fixture")
    client = daemon.fetch(:client)

    holds "accepted: on #{backend} nested ranges stay recorded and each family's live slot holds only the widest" do
      [narrow, wide].each { |range| place_standing(daemon, range) }
      [narrow6, wide6].each { |range| place_standing(daemon, range) }
      kernel = standing_kernel(daemon)
      recorded = proof_json(client.call("standing", "--origin", "manual"), "read standing entries").fetch("items").map { |row| row.fetch("entry") }
      covering = standing_lookup(daemon, inner).fetch("placements").map { |row| row.fetch("entry") }.sort
      checks = [slots.call(kernel, "ranges4").sort_by(&:size) == [[], [wide]], slots.call(kernel, "ranges6").sort_by(&:size) == [[], [wide6]],
                ([narrow, wide, narrow6, wide6] - recorded).empty?, covering == [narrow, wide].sort]
      [checks.all?, "ranges4 #{slots.call(kernel, 'ranges4').inspect}; ranges6 #{slots.call(kernel, 'ranges6').inspect}; " \
                    "recorded #{recorded.inspect}; covering #{inner}: #{covering.inspect}"]
    end

    holds "refused: on #{backend} a source inside either nested range connects" do
      seen = [reach.call(inner), reach.call(outer)]
      [seen == %w[blocked blocked], "#{inner} #{seen[0]}, #{outer} #{seen[1]}"]
    end

    holds "refused: on #{backend} releasing the wider range lets a source inside the narrower one connect at any moment" do
      series = probe_series(network, inner, host)
      release_standing(daemon, wide, outer)
      # Why: The released range stays matched until the build that drops it switches slots and flushes the old one.
      wait_until(15, "the build without #{wide}") { reach.call(outer) == "open" }
      outcomes = series.call
      kernel = standing_kernel(daemon)
      [outcomes.any? && outcomes.count("open").zero? && slots.call(kernel, "ranges4").sort_by(&:size) == [[], [narrow]],
       "#{outcomes.count('open')} of #{outcomes.size} probes of #{inner} at 100 ms accepted; ranges4 #{slots.call(kernel, 'ranges4').inspect}"]
    end

    holds "refused: on #{backend} content left in the idle slot before a start still drops after it" do
      stopped_fixture daemon
      names = standing_names(daemon)
      idle = %w[ranges4_a ranges4_b].find { |slot| standing_kernel(daemon).fetch(slot).empty? }
      if backend == "nftables"
        firewall_kernel daemon, "nft", "add", "element", "inet", nft_table(daemon), names.fetch(idle), "{ #{stale} }"
      else
        firewall_kernel daemon, "ipset", "add", names.fetch(idle), stale
      end
      before = reach.call(outer)
      require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-again.service"), "start again over the idle slot")
      wait_until(15, "the idle slot to be flushed") { standing_kernel(daemon).fetch(idle).empty? }
      kernel = standing_kernel(daemon)
      after = [reach.call(outer), reach.call(inner)]
      [before == "blocked" && after == %w[open blocked] && slots.call(kernel, "ranges4").sort_by(&:size) == [[], [narrow]],
       "#{outer} #{before} before the start and #{after[0]} after it; #{inner} #{after[1]}; ranges4 #{slots.call(kernel, 'ranges4').inspect}"]
    end

    holds "accepted: on #{backend} nested ignore entries leave only the wider one in the live ignore slot" do
      kernel = standing_kernel(daemon)
      live, idle = slots.call(kernel, "ignore4").sort_by { |slot| slot.include?("203.0.113.0/24") ? 0 : 1 }
      [live.include?("203.0.113.0/24") && !live.include?("203.0.113.0/28") && idle.empty?, "ignore4 #{slots.call(kernel, 'ignore4').inspect}"]
    end
  end
end
