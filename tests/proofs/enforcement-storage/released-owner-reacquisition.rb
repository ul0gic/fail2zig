# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks release and reacquisition of a host scope on each enforcement backend.
# Holds: Each backend has its own state directory and network namespace.

require_relative "../proof"

Proof.run "CTL-028" do
  %w[nftables ipset iptables].each do |backend|
    holds "accepted: #{backend} releases and then reacquires the same owner" do
      daemon = firewall_fixture(backend)
      require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
      client = daemon.fetch(:client)
      peer = "192.0.2.128"
      first = proof_json(client.call("ban", peer, "--jail", "live"), "install first lease")
      raise "first lease not installed" unless firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer]
      released = proof_json(client.call("unban", peer, "--jail", "live"), "release fixture lease")
      raise "release left an effect or owner" unless firewall_peers(daemon).empty? && firewall_owners(daemon).empty?
      reacquired = proof_json(client.call("ban", peer, "--jail", "live"), "reacquire fixture lease")
      revisions = [first, released, reacquired].map { |row| row.fetch("mutation_revision") }
      wait_until(15, "reacquired kernel and owners") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }
      [revisions.each_cons(2).all? { |left, right| left < right },
       "confirmed release and reacquisition; mutation revisions=#{revisions.inspect}"]
    end
  end
end
