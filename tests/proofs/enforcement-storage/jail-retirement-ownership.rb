# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks retirement, later admission and release of the last enforcing jail's entries.
# Holds: Every owner and kernel entry belongs to the proof namespace.

require_relative "../proof"

Proof.run "CTL-014" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  original = File.read(config)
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

  holds "accepted: the last enforcing jail's entry is closed before two log-only starts report ready" do
    retired = firewall_fixture("nftables", name: "retired-last-enforcer")
    retired_config = retired.fetch(:config)
    peer = "192.0.2.17"
    state = File.join(File.dirname(retired_config), "state.sqlite")
    setup_unit = "#{retired.fetch(:unit_prefix)}-setup.service"
    client = retired.fetch(:client)
    original = File.read(retired_config)
    log_only = "[jails.live]\nenforce = false\n"
    original = original.sub("[jails.live]\n", log_only).sub("[jails.short]\n", "[jails.short]\nenforce = true\n")
    File.write(retired_config, original)
    raise "sibling must remain log-only" unless File.read(retired_config).include?(log_only)
    require_success(retired.fetch(:launch).call(setup_unit), "start last-enforcer fixture")
    wait_until(15, "last-enforcer readiness") { journal(setup_unit).include?("native: ready; all readiness components verified") }
    require_success(client.call("ban", peer, "--jail", "short", "--duration", "1h", "--force"), "install last-enforcer entry")
    wait_until(15, "last-enforcer entry confirmation") do
      firewall_peers(retired) == [peer] && firewall_owners_match?(retired, [peer])
    end
    stopped_fixture(retired, setup_unit)
    File.write(retired_config, original.split("[jails.short]").first)
    raise "sibling must remain log-only" unless File.read(retired_config).include?(log_only)

    closed = lambda do
      history = proof_json(client.call("history", "--details", "--address", peer, "--limit", "16"), "read retired entry history").fetch("items")
      rows = fixture_sql(state, "SELECT (SELECT count(*) FROM placement), (SELECT count(*) FROM active_evidence), (SELECT count(*) FROM membership), (SELECT count(*) FROM jail_retirements), (SELECT count(*) FROM record);").strip
      firewall_peers(retired).empty? && history.map { |item| item.values_at("entry", "end") } == [[peer, "jail_removed"]] && rows == "0|0|0|0|1"
    end

    ["first", "repeat"].each do |attempt|
      unit = "#{retired.fetch(:unit_prefix)}-#{attempt}-log-only.service"
      require_success(retired.fetch(:launch).call(unit), "start #{attempt} log-only retirement recovery")
      wait_until(15, "#{attempt} log-only readiness") { journal(unit).include?("native: ready; all readiness components verified") }
      raise "#{attempt} log-only start reported ready before retirement settled" unless closed.call
      stopped_fixture(retired, unit)
    end
    [true, "both starts released the kernel entry and left one jail_removed record with no outstanding claim or intent"]
  end
end
