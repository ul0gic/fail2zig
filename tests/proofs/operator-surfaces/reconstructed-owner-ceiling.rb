# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks active ownership at the ceiling across restart and distinct placements sharing one address across pages.
# Holds: The generated database, daemon and private firewall belong to this proof run; ceiling startup has a three-minute bound.

require "ipaddr"
require_relative "../proof"

Proof.run "CTL-015" do
  generator = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
  daemon = firewall_fixture("nftables", name: "owner-ceiling")
  generated = scratch_dir("active-owner-ceiling")
  require_success(command(generator, "active", generated, "count=16384", "jail=live", "sync=off", seconds: 300), "generate active-owner fixture")
  fixture_state = File.join(generated, "fail2zig.sqlite")
  state = File.join(File.dirname(daemon.fetch(:config)), "state.sqlite")
  FileUtils.cp(fixture_state, state, preserve: true)
  FileUtils.chown("fail2zig", "fail2zig", state)
  expected = Array.new(16_384) { |index| (IPAddr.new("198.19.0.0").to_i + index).then { |ip| IPAddr.new(ip, Socket::AF_INET).to_s } }.sort
  capabilities = %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH]
  start = lambda do |unit|
    require_success(start_daemon(unit, daemon.fetch(:config), capabilities: capabilities,
                                 network: "NetworkNamespacePath=/run/netns/#{daemon.fetch(:unit_prefix)}", startup_timeout: 180),
                    "start #{unit} from reconstructed owner state")
  end

  holds "accepted: reconstruction lists every active owner and excludes a distinct standing entry" do
    restarted = nil
    start.call(daemon.fetch(:unit))
    standing = "203.0.113.250"
    ban = daemon.fetch(:client).call("ban", standing, "--permanent", "--force")
    raise "install distinct standing entry: #{ban.status.exitstatus}: #{ban.first_line}" unless [0, 4].include?(ban.status.exitstatus)
    wait_standing(daemon, standing, 30)
    require_success(command("systemctl", "stop", daemon.fetch(:unit)), "stop reconstructed daemon")
    restarted = daemon.fetch(:unit_prefix) + "-restart.service"
    start.call(restarted)
    owners_result = daemon.fetch(:client).call("list")
    owners = proof_json(owners_result, "list reconstructed active owners")
    identities = owners.map { |row| row.values_at("ip", "jail", "origin", "strike", "confirmed") }.sort_by(&:first)
    expected_identities = expected.map { |address| [address, "live", "detection", 1, true] }
    status = firewall_status(daemon)
    standing_state = standing_lookup(daemon, standing)
    published = standing_state.fetch("state") == "standing" && standing_state.fetch("placements").any? do |row|
      row.values_at("state", "origin", "entry", "pending") == ["standing", "manual", standing, false] && row.dig("set", "confirmed")
    end
    kernel = firewall_peers(daemon)
    [identities == expected_identities && !expected.include?(standing) && kernel == expected && published && status.fetch("protection") == "active",
     "listed=#{owners.size}; every active identity=#{identities == expected_identities}; kernel set exact=#{kernel == expected}; " \
       "distinct standing owner published after restart=#{published}; protection=#{status.fetch('protection')}" ]
  end

  holds "accepted: the sorted list holds every active owner in numeric address order" do
    rows = proof_json(daemon.fetch(:client).call("list", "--sort"), "sort active owners")
    listed = rows.map { |row| row.fetch("ip") }
    numeric = expected.sort_by { |address| IPAddr.new(address).to_i }
    [listed == numeric, "sorted=#{listed.size}; every active owner in numeric order=#{listed == numeric}"]
  end

  holds "accepted: one-item pages include both placements of the same address in one jail exactly once" do
    fixture = firewall_fixture("nftables", name: "owner-pages")
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start owner pagination fixture")
    peer = "192.0.2.115"
    %w[1h 2h].each do |term|
      require_success(fixture.fetch(:client).call("ban", peer, "--jail", "live", "--duration", term), "place #{term} ban")
    end
    expected = standing_lookup(fixture, peer).fetch("placements").map { |row| row.fetch("id") }.sort
    raise "expected two distinct placements, found #{expected.inspect}" unless expected.size == 2 && expected.first != expected.last

    page = lambda do |**fields|
      reply = query_request(fixture, "scopes", jail: "live", limit: 1, **fields)
      raise "scopes request failed: #{reply.code} #{reply.text}" unless reply.code.zero?
      items = reply.body.fetch("items")
      raise "expected one placement, got #{items.size}" unless items.size == 1
      item = items.first
      raise "wrong placement on page" unless item.fetch("jail") == "live" && item.dig("scope", "address") == peer && item.fetch("lease") == "finite"

      [item.fetch("id"), reply.body.fetch("next_cursor")]
    end
    first, cursor = page.call
    raise "missing second page" unless cursor.is_a?(String) && !cursor.empty?
    second, tail = page.call(cursor: cursor)
    kernel = firewall_peers(fixture)
    [[first, second].sort == expected && tail.nil? && kernel == [peer],
     "lookup IDs=#{expected.inspect}, page IDs=#{[first, second].inspect}, end=#{tail.nil?}, kernel=#{kernel.inspect}"]
  end
end
