# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks confirmed ownership against the kernel after ingesting more than one store group of effects on each backend.
# Holds: Every fixture ban belongs to a private network namespace.

require_relative "../proof"

Proof.run "CTL-005" do
  %w[nftables ipset iptables].each do |backend|
    holds "accepted: #{backend} confirms every effect in a 65-peer burst" do
      daemon = firewall_fixture(backend)
      require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
      peers = (1..65).map { |number| "198.51.100.#{number}" }.sort
      firewall_failures daemon.fetch(:live), peers
      wait_until(75, "#{backend} confirmed burst") do
        firewall_status(daemon).fetch("active_bans") == peers.length && firewall_owners_match?(daemon, peers)
      end
      actual = firewall_peers(daemon)
      [actual == peers, "expected=#{peers.length}; kernel=#{actual.length}; missing=#{(peers - actual).inspect}; extra=#{(actual - peers).inspect}"]
    end
  end
end
