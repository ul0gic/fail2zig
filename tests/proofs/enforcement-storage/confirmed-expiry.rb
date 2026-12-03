# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that confirmed host-ban expiry is reflected in both the kernel and the daemon on every backend.
# Holds: The independent clock brackets each fixture's short ban request.

require_relative "../proof"

Proof.run "CTL-006" do
  %w[nftables ipset iptables].each do |backend|
    daemon = firewall_fixture(backend)
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
    short = "192.0.2.106"
    live = "192.0.2.107"
    started = nil
    holds "accepted: #{backend} confirms both the short and live fixture bans" do
      require_success(daemon.fetch(:client).call("ban", live, "--jail", "live"), "install live ban")
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      require_success(daemon.fetch(:client).call("ban", short, "--jail", "short"), "install short ban")
      installed = [short, live].sort
      wait_until(8, "the two fixture bans") { firewall_peers(daemon) == installed && firewall_owners_match?(daemon, installed) }
      [true, "both fixture peers present"]
    end

    holds "refused: #{backend} retains the expired peer in the confirmed view" do
      duration = daemon.fetch(:short_seconds)
      wait_until(duration + 16, "expiry and settlement on #{backend}") do
        firewall_peers(daemon) == [live] && firewall_owners_match?(daemon, [live]) &&
          firewall_status(daemon).fetch("active_bans") == 1
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      [elapsed >= duration - 1, format("expired peer absent and live peer retained at %.2f s for a %d s lease", elapsed, duration)]
    end
  end
end
