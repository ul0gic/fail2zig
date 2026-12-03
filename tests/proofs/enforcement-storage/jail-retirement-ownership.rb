# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks retirement and later admission while a sibling jail retains shared ownership.
# Holds: Every owner and kernel entry belongs to the proof namespace.

require_relative "../proof"

Proof.run "CTL-014" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  original = File.read(config).sub('bantime = "12s"', 'bantime = "10m"')
  File.write config, original
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start retirement fixture")
  client = daemon.fetch(:client)
  shared = "192.0.2.14"
  exclusive = "192.0.2.15"
  fresh = "192.0.2.16"
  holds "accepted: two jails own one shared and one exclusive effect" do
    [["live", shared], ["short", shared], ["short", exclusive]].each do |jail, peer|
      require_success(client.call("ban", peer, "--jail", jail), "prepare retirement owners")
    end
    [firewall_peers(daemon) == [shared, exclusive], "two independent kernel effects"]
  end
  holds "refused: jail retirement removes a sibling owner or retains an exclusive effect" do
    File.write config, original.split("[jails.short]").first
    require_success(client.call("reload"), "publish configuration without the retired jail")
    wait_until(18, "exclusive effect removal with shared owner retained") do
      firewall_peers(daemon) == [shared] && firewall_owners_match?(daemon, [shared])
    end
    history = proof_json(client.call("history", "--limit", "16"), "read retained history")
    retained = JSON.generate(history).include?(%Q("#{exclusive}"))
    [retained, "sibling owner preserved; exclusive effect removed; history retained=#{retained}"]
  end
  holds "accepted: the retired name can later admit a fresh owner" do
    File.write config, original
    require_success(client.call("reload"), "readmit retired jail")
    wait_until(15, "new generation and recovered storage before admission") do
      firewall_status(daemon).fetch("storage") == "healthy" &&
        proof_json(client.call("jails"), "check admitted jail").any? { |entry| entry.fetch("name") == "short" && entry.fetch("enabled") }
    end
    require_success(client.call("ban", fresh, "--jail", "short"), "install fresh owner")
    [firewall_peers(daemon) == [shared, fresh] && firewall_owners(daemon) == [shared, fresh], "fresh owner and sibling confirmed"]
  end
end
