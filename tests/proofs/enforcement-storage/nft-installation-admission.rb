# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks owned firewall admission and preservation of independently created namesakes.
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

  %w[ipset iptables].each do |backend|
    holds "refused: #{backend} adopts or modifies a foreign namesake" do
      fixture = firewall_fixture(backend)
      original = fixture.fetch(:unit)
      require_success(fixture.fetch(:launch).call(original), "learn the reserved #{backend} name")
      names = firewall_kernel(fixture, "iptables", "-S").lines.filter_map { |line| line[/\A-N (f2z_\h+)\s*\z/, 1] }
      raise "expected one reserved helper chain, saw #{names.inspect}" unless names.size == 1

      chain = names.first
      stopped_fixture fixture, original
      %w[iptables ip6tables].each do |tool|
        firewall_kernel fixture, tool, "-F"
        firewall_kernel fixture, tool, "-X"
      end
      if backend == "ipset"
        firewall_kernel fixture, "ipset", "destroy"
        firewall_kernel fixture, "ipset", "create", "#{chain}_4", "hash:ip", "family", "inet"
        firewall_kernel fixture, "ipset", "add", "#{chain}_4", "192.0.2.164"
      else
        firewall_kernel fixture, "iptables", "-N", chain
        firewall_kernel fixture, "iptables", "-A", chain, "-s", "192.0.2.165", "-j", "RETURN"
      end
      snapshot = lambda do
        ["iptables-save", "ip6tables-save", "ipset"].to_h do |tool|
          args = tool == "ipset" ? [tool, "save"] : [tool]
          [tool, firewall_kernel(fixture, *args).lines.reject { |line| line.start_with?("#") }]
        end
      end
      before = snapshot.call
      retry_unit = "#{fixture.fetch(:unit_prefix)}-foreign.service"
      started = fixture.fetch(:launch).call(retry_unit)
      after = snapshot.call
      refused, code = fixture_refused_exit(retry_unit, started)
      log = require_success(command("journalctl", "-u", retry_unit, "--no-pager", "-o", "cat"), "read foreign object refusal")
      diagnosed = log.match?(/firewall: no usable backend[^\n]*\([^)\n]+\); refusing to run unprotected/)
      inventory = before.keys.to_h { |tool| [tool, before.fetch(tool) == after.fetch(tool)] }
      checks = [refused, diagnosed, inventory.values.all?]
      [checks.all?, "exit=#{code}; generic backend refusal=#{diagnosed}; full kernel comparisons=#{inventory.inspect}"]
    end
  end
end
