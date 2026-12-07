# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks admission under shared tracking pressure without evicting existing kernel bans.
# Holds: Generated records and kernel inventory stay inside an isolated fixture.

require "timeout"
require_relative "../proof"

Proof.run "CTL-013" do
  holds "accepted: tracking capacity admits a new peer without evicting existing bans" do
    Timeout.timeout(570) do
      fixture = firewall_fixture("nftables")
      config = fixture.fetch(:config)
      text = File.read(config).sub("maxretry = 1", "maxretry = 2")
      File.write config, text
      require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start tracking capacity fixture")
      baseline = %w[192.0.2.13 192.0.2.14]
      firewall_failures fixture.fetch(:live), baseline.flat_map { |peer| [peer, peer] }
      initial = nil
      wait_until(15, "the retained fixture bans and live retry subjects") do
        initial = firewall_peers(fixture)
        pool_banned = firewall_status(fixture)["pool_banned"]
        initial == baseline && pool_banned == baseline.length
      end
      count = 16_384
      addresses = Array.new(count) { |index| "198.18.#{index / 256}.#{index % 256}" }
      firewall_failures fixture.fetch(:short), addresses
      at_limit = nil
      begin
        wait_until(480, "the documented tracking pool limit") do
          at_limit = firewall_status(fixture)
          at_limit["pool_tracked"] == count
        end
      ensure
        puts "pool at fill: #{at_limit&.slice('pool_tracked', 'pool_tracking_limit', 'pool_banned', 'committed_records').inspect}"
      end
      full_peers = firewall_peers(fixture)
      attacker = "192.0.2.15"
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      firewall_failures fixture.fetch(:live), [attacker, attacker]
      peers = jail = nil
      existing_preserved = full_peers == baseline
      wait_until(30, "admission or documented tracking backpressure") do
        peers = firewall_peers(fixture)
        existing_preserved &= (baseline - peers).empty?
        jail = proof_json(fixture.fetch(:client).call("jails"), "read admission jail").find { |row| row.fetch("name") == "live" }
        peers.include?(attacker) || jail.fetch("cause") == "RetryCapacity"
      end
      waiting = !peers.include?(attacker)
      puts "first admission: waiting=#{waiting}; source=#{jail.slice('source_healthy', 'cause').inspect}; kernel=#{peers.inspect}"
      if waiting
        File.write config, text.split("[jails.short]", 2).first
        require_success(fixture.fetch(:client).call("reload"), "retire the filler jail to free tracking slots")
      end
      expected = (baseline + [attacker]).sort
      wait_until(45, "the admitted attacker and preserved fixture bans") do
        peers = firewall_peers(fixture)
        existing_preserved &= (baseline - peers).empty?
        peers == expected
      end
      latency = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      list = firewall_owners(fixture)
      final = firewall_status(fixture)
      checks = [initial == baseline, existing_preserved, at_limit.fetch("pool_tracking_limit") == count,
                at_limit.fetch("pool_banned") == baseline.length, list == expected]
      [checks.all?, format("kernel=%s; owners=%s; existing bans preserved=%s; tracked=%s; latency=%.3f s, budget unset",
                           peers.inspect, list.inspect, existing_preserved, final["pool_tracked"].inspect, latency)]
    end
  end
end
