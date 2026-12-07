# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a second jail reaches enforcement while a busy file jail is still draining.
# Holds: The flood is file input generated inside the proof and uses only fixture addresses.

require_relative "../proof"

Proof.run "CTL-036" do
  holds "accepted: a second jail bans a peer during a sustained file flood" do
    fixture = firewall_fixture("nftables")
    config = fixture.fetch(:config)
    text = File.read(config).sub("maxretry = 1", "maxretry = 3").sub("[jails.live]\n", "[jails.live]\nmaxretry = 100\n")
    File.write config, text
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start two-jail proof")
    base = firewall_status(fixture).fetch("committed_records")
    flood_seconds = 60
    batch_size = 1000
    peer = "192.0.2.136"
    clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
    start = clock.call
    sent = 0
    batches = 0
    commits = 0
    first_progress = last_progress = arrived = decision = decision_commits = nil
    wait_until(flood_seconds + 20, "the 60-second flood observation window") do
      now = clock.call
      elapsed = now - start
      if elapsed >= batches
        batch_end = sent + batch_size
        # Why: Cycling 15,500 addresses keeps the flood under the 16,384 tracked addresses, as about 62,000 kept it under 65,536 before.
        addresses = (sent...batch_end).map { |index| index % 15_500 }.map { |slot| "198.18.#{slot / 256}.#{slot % 256}" }
        firewall_failures fixture.fetch(:live), addresses
        sent = batch_end
        batches += 1
      end
      committed = firewall_status(fixture).fetch("committed_records") - base
      if committed > commits
        last_progress = clock.call
        first_progress ||= last_progress
        commits = committed
      end
      if arrived.nil? && commits.positive? && commits < sent
        arrived = clock.call
        firewall_failures fixture.fetch(:short), [peer, peer, peer]
      end
      if arrived && decision.nil? && firewall_peers(fixture).include?(peer)
        decision = clock.call
        decision_commits = commits if commits < sent
      end
      first_progress && last_progress - first_progress >= flood_seconds
    end
    active_after = decision_commits && commits > decision_commits + 3
    sustained = first_progress && last_progress && last_progress - first_progress >= flood_seconds
    checks = [!arrived.nil?, !decision.nil?, !decision_commits.nil?, !!active_after, !!sustained]
    latency = decision && format("%.3f s", decision - arrived)
    progress = first_progress && format("%.3f s", last_progress - first_progress)
    [checks.all?, "flood rows=#{sent}; committed=#{commits}; observed progress span=#{progress.inspect}; " \
                  "committed at B's ban=#{decision_commits.inspect}; B latency=#{latency.inspect}; budget unset"]
  end
end
