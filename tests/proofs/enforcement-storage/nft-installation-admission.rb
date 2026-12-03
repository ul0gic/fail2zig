# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the distinction between an owned nftables installation and an unmarked or damaged namesake.
# Holds: The independently built namesake and all mutations exist only in the fixture namespace.

require_relative "../proof"

Proof.run "CTL-062" do
  daemon = firewall_fixture("nftables")
  unit = daemon.fetch(:unit)
  peer = "192.0.2.162"
  table = nil
  require_success(daemon.fetch(:launch).call(unit), "start clean nftables fixture")

  holds "accepted: a complete owned installation enforces" do
    require_success(daemon.fetch(:client).call("ban", peer, "--jail", "live"), "install fixture peer")
    _, table, = firewall_nft_peer_set(daemon, peer)
    [firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "confirmed fixture owner=#{peer}"]
  end

  holds "refused: a second state directory claims the complete installation" do
    require_success(command("systemctl", "stop", unit), "stop the first installation")
    other = scratch_dir "other-installation", owner: "fail2zig", mode: 0o750
    other_config = "#{other}/config.toml"
    config = File.read(daemon.fetch(:config))
    File.write other_config, config.sub(/^state_file = .+$/, %Q(state_file = "#{other}/state.sqlite"))
                                  .sub(/^socket_path = .+$/, %Q(socket_path = "#{other}/fail2zig.sock"))
    before = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    second = "#{daemon.fetch(:unit_prefix)}-second.service"
    started = daemon.fetch(:launch).call(second, other_config)
    status = Integer(require_success(command("systemctl", "show", second, "--property=ExecMainStatus", "--value"), "read daemon exit class"))
    after = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    unit = "#{daemon.fetch(:unit_prefix)}-resume.service"
    require_success(daemon.fetch(:launch).call(unit), "resume the original installation")
    [!started.success? && status == 1 && before == after, "second daemon exit=#{status}; complete table unchanged=#{before == after}"]
  end

  holds "refused: the running daemon repairs incomplete structure as its own" do
    firewall_kernel daemon, "nft", "flush", "table", "inet", table
    damaged = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    wait_until(15, "loss of current owned evidence") { firewall_status(daemon).fetch("knowledge") == "none" }
    actual = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    [damaged == actual, "damaged ruleset left as provided=#{damaged == actual}"]
  end

  holds "refused: a foreign namesake is accepted at fail-closed startup" do
    require_success(command("systemctl", "stop", unit), "stop the fixture daemon")
    firewall_kernel daemon, "nft", "delete", "table", "inet", table
    firewall_kernel daemon, "nft", "add", "table", "inet", table, '{ comment "foreign fixture"; }'
    firewall_kernel daemon, "nft", "add", "set", "inet", table, "sentinel", "{ type ipv4_addr; }"
    firewall_kernel daemon, "nft", "add", "element", "inet", table, "sentinel", "{ 192.0.2.163 }"
    before = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    retry_unit = "#{daemon.fetch(:unit_prefix)}-foreign.service"
    started = daemon.fetch(:launch).call(retry_unit)
    status = Integer(require_success(command("systemctl", "show", retry_unit, "--property=ExecMainStatus", "--value"), "read daemon exit class"))
    after = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    [!started.success? && status == 1 && before == after, "daemon exit=#{status}; namesake unchanged=#{before == after}"]
  end
end
