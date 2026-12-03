# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that an eligible confirmed event ages out while a live peer remains protected.
# Holds: The age comparison uses the fixture clock and configured retention.

require_relative "../proof"

Proof.run "CTL-110" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  retention = 10
  File.write config, File.read(config).sub("[global]\n", "[global]\nhistory_retention = #{retention}\n")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start retention fixture")
  client = daemon.fetch(:client)
  expired = "192.0.2.110"
  live = "192.0.2.111"
  history = lambda do
    JSON.generate(proof_json(client.call("history", "--limit", "16"), "read retained history"))
  end
  started = nil
  holds "accepted: both new confirmations are visible within retention" do
    require_success(client.call("ban", live, "--jail", "live"), "install live fixture peer")
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    require_success(client.call("ban", expired, "--jail", "short"), "install expiring fixture peer")
    page = history.call
    [page.include?(%Q("#{expired}")) && page.include?(%Q("#{live}")) && firewall_peers(daemon) == [expired, live],
     "both confirmations and kernel effects present"]
  end
  holds "accepted: an eligible old confirmation ages out while the live effect remains" do
    wait_until(40, "the expired unpinned history item to retire") do
      firewall_peers(daemon) == [live] && !history.call.include?(%Q("#{expired}"))
    end
    age = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    [age >= retention && firewall_owners(daemon) == [live],
     format("old item removed after %.2f s; live owner and kernel entry retained", age)]
  end
end
