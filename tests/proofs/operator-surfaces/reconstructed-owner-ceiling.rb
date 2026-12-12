# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks all configured-jail active identities and a distinct standing owner at the active-owner ceiling across restart.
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
end
