# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a removed live nftables element is restored and same-named tables in other families are independent.
# Holds: Only fixture-owned objects in the proof namespace are modified.

require_relative "../proof"

Proof.run "CTL-002" do
  daemon = firewall_fixture("nftables")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start nftables fixture")
  peer = "192.0.2.102"
  placement = nil
  holds "accepted: the acknowledged fixture peer is an owned kernel element" do
    result = daemon.fetch(:client).call("ban", peer, "--jail", "live")
    reply = proof_json(result, "ban fixture peer")
    placement = firewall_nft_peer_set(daemon, peer)
    [reply.fetch("outcome") == "applied" && firewall_owners(daemon) == [peer], "applied owner=#{peer}"]
  end

  holds "refused: an external removal leaves the live owner unprotected until the periodic audit" do
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    firewall_kernel daemon, "nft", "delete", "element", *placement, "{ #{peer} }"
    wait_until(20, "the externally removed element to reappear") { firewall_peers(daemon) == [peer] }
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    wait_until(12, "the owner view after reconciliation") { firewall_owners_match?(daemon, [peer]) }
    [took < 20, format("kernel accepted deletion; same owner restored in %.2f s", took)]
  end

  holds "refused: a same-named IPv4 table is treated as the owned inet installation" do
    table = placement.fetch(1)
    firewall_kernel daemon, "nft", "add", "table", "ip", table
    firewall_kernel daemon, "nft", "add", "set", "ip", table, "fixture", "{ type ipv4_addr; }"
    firewall_kernel daemon, "nft", "add", "element", "ip", table, "fixture", "{ 192.0.2.103 }"
    own = firewall_kernel(daemon, "nft", "-j", "get", "element", *placement, "{ #{peer} }")
    other = firewall_kernel(daemon, "nft", "-j", "get", "element", "ip", table, "fixture", "{ 192.0.2.103 }")
    [firewall_owners(daemon) == [peer] && firewall_status(daemon).fetch("knowledge") == "fresh",
     "owned element readable=#{!own.empty?}; other-family element readable=#{!other.empty?}"]
  end
end
