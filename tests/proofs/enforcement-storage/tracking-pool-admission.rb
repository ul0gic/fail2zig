# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks a burst of admissions at capacity and identifies the evicted prefix by repeating failures.
# Holds: Generated records and kernel inventory stay inside an isolated fixture.

require "timeout"
require_relative "../proof"

Proof.run "CTL-013" do
  holds "accepted: a full pool replaces the oldest entries across jails and preserves live bans" do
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
      existing_preserved = firewall_peers(fixture) == baseline
      newcomers = Array.new(64) { |i| "192.0.2.#{64 + i}" }
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      firewall_failures fixture.fetch(:live), newcomers
      wait_until(30, "all new partial counts to commit at capacity") do
        status = firewall_status(fixture)
        status.fetch("committed_records") >= at_limit.fetch("committed_records") + newcomers.length &&
          status.fetch("pool_tracked") == count
      end
      existing_preserved &&= firewall_peers(fixture) == baseline
      firewall_failures fixture.fetch(:live), newcomers
      wait_until(45, "the second failures to consume the new rows and free their slots") do
        firewall_status(fixture).fetch("pool_tracked") == count - newcomers.length &&
          firewall_peers(fixture) == (baseline + newcomers).sort
      end
      # Why: Only the first survivor still has a strike. The evicted prefix fills the freed slots without another eviction.
      firewall_failures fixture.fetch(:short), addresses.first(newcomers.length + 1)
      expected = (baseline + newcomers + [addresses.fetch(newcomers.length)]).sort
      wait_until(45, "only the first survivor to reach the threshold") do
        firewall_status(fixture).fetch("pool_tracked") == count - 1 && firewall_peers(fixture) == expected
      end
      latency = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      list = firewall_owners(fixture)
      final = firewall_status(fixture)
      checks = [initial == baseline, existing_preserved, at_limit.fetch("pool_tracking_limit") == count,
                at_limit.fetch("pool_banned") == baseline.length, list == expected, final.fetch("storage") == "healthy"]
      [checks.all?, format("replaced=%d, owners=%d, retained=%s, tracked=%d, elapsed=%.3f s, budget unset",
                           newcomers.length, list.length, existing_preserved, final.fetch("pool_tracked"), latency)]
    end
  end
end
