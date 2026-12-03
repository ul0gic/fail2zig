# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that the support bundle exports aggregate firewall evidence without entries or pagination tokens.
# Holds: All captured firewall entries come from the isolated fixture.

require_relative "../proof"

Proof.run "CTL-058" do
  daemon = operator_fixture(log: true)
  peers = (1..65).map { |n| "198.51.100.#{n}" }.sort
  firewall_failures daemon.fetch(:live), peers
  wait_until(25, "confirmed fixture population") { firewall_peers(daemon) == peers }
  source = nil
  holds "accepted: privileged inventory contains entries and a cursor" do
    wait_until(78, "a complete periodic firewall observation") do
      page = proof_json(daemon.fetch(:client).call("firewall", "show", "--limit", "1"), "privileged firewall sample")
      source = page if page.fetch("observation").fetch("observed_total") == peers.size &&
                       page.fetch("items").length == 1 && page.fetch("next_cursor").is_a?(String)
    end
    [source.fetch("observation").fetch("observed_total") == peers.size, "65 installed peers and a paging cursor"]
  end
  holds "refused: support output contains entries or cursors instead of just aggregate evidence" do
    out = scratch_dir "reports", owner: "fail2zig", mode: 0o700
    path = "#{out}/bundle.json"
    result = operator_bundle daemon, path
    raise "collector exit #{result.status.exitstatus}" unless [0, 4].include?(result.status.exitstatus)
    observation = JSON.parse(File.read(path)).fetch("kernel_readback").fetch("observation")
    encoded = JSON.generate(observation)
    aggregate = observation.fetch("observation").fetch("observed_total")
    [aggregate == peers.size && !observation.key?("items") && !observation.key?("next_cursor") &&
       !encoded.include?(source.fetch("next_cursor")) && peers.none? { |peer| encoded.include?(peer) },
     "aggregate=#{aggregate}; individual items and cursors absent"]
  end
end
