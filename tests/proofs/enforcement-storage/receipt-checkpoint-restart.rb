# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks one effective occurrence across a checkpointed restart.
# Holds: The transient daemon and all its file records stay in the fixture namespace.

require_relative "../proof"

Proof.run "CTL-060" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  File.write config, File.read(config).sub("maxretry = 1", "maxretry = 2")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start receipt fixture")
  log = daemon.fetch(:live)
  peer = "192.0.2.60"
  marker = "192.0.2.61"
  holds "accepted: one committed failure stays below threshold" do
    firewall_failures log, [peer]
    wait_until(12, "the one retry slot") { firewall_status(daemon).fetch("pool_tracked") == 1 }
    [firewall_peers(daemon).empty?, "one pending failure and no kernel ban"]
  end
  holds "refused: restart replays the committed failure as a new occurrence" do
    stopped_fixture daemon
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-reopen.service"), "reopen committed state")
    firewall_failures log, [marker, marker]
    wait_until(15, "the post-restart marker confirmation") do
      firewall_peers(daemon).include?(marker) && firewall_status(daemon).fetch("total_bans").positive?
    end
    peers = firewall_peers(daemon)
    [peers == [marker] && firewall_status(daemon).fetch("total_bans") == 1, "only the post-restart marker was confirmed"]
  end
  holds "accepted: one fresh occurrence completes the original peer threshold" do
    firewall_failures log, [peer]
    wait_until(15, "the original peer confirmation") do
      firewall_peers(daemon).include?(peer) && firewall_status(daemon).fetch("total_bans") >= 2
    end
    [firewall_peers(daemon) == [peer, marker] && firewall_status(daemon).fetch("total_bans") == 2,
     "exactly one confirmation per peer"]
  end
end
