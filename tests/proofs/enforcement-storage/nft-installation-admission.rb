# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks owned firewall admission, the standing chain and sets included, and preservation of independently created namesakes.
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

  # Why: The standing chain's rules are fixed at creation: four ignore returns, then the host drops, then the range drops by slot.
  ordered = [%w[ignore4_a return], %w[ignore4_b return], %w[ignore6_a return], %w[ignore6_b return], %w[standing_ipv4 drop],
             %w[standing_ipv6 drop], %w[standing_net4_a drop], %w[standing_net4_b drop], %w[standing_net6_a drop], %w[standing_net6_b drop]]
  chain_rules = lambda do |chain, handles: false|
    listing = firewall_kernel(daemon, "nft", *(handles ? ["-a"] : []), "list", "chain", "inet", table, chain)
    listing.lines.map(&:strip).reject { |line| line.empty? || line == "}" || line.end_with?("{") || line.start_with?("type ") }
  end
  jump_placed = lambda do
    rules = chain_rules.call("input")
    drops = %w[@banned_ipv4 @banned_ipv6].map { |set| rules.index { |line| line.include?(set) && line.match?(/\bdrop\b/) } }
    drops.all? && drops.first < drops.last && rules[drops.last + 1].to_s.start_with?("jump standing")
  end
  standing_structure = lambda do
    [chain_rules.call("standing").map { |line| line.scan(/@(\w+)\b.*?\b(return|drop)\b/).first }, jump_placed.call, standing_kernel(daemon)]
  end
  restart = lambda do |suffix, &prepare|
    require_success(command("systemctl", "stop", unit), "stop #{unit}")
    prepare&.call
    unit = "#{daemon.fetch(:unit_prefix)}-#{suffix}.service"
    daemon.fetch(:launch).call(unit)
  end

  holds "accepted: the owned installation holds the standing chain's ten rules in order, its jump after the active drops and eleven sets" do
    rules, jumped, sets = standing_structure.call
    [rules == ordered && jumped && sets.keys.sort == STANDING_SLOTS.keys.sort && sets.fetch("marker").size == 1,
     "standing rules #{rules.size} in order=#{rules == ordered}; jump after the active drops=#{jumped}; sets #{sets.keys.size}"]
  end

  holds "refused: a restart rebuilds or alters the complete standing structure" do
    before = standing_structure.call
    require_success(restart.call("restart"), "restart over the complete installation")
    after = standing_structure.call
    [before == after, "standing chain, jump and set contents unchanged=#{before == after}"]
  end

  holds "accepted: a start over the standing objects without their jump completes them" do
    jump = chain_rules.call("input", handles: true).find { |line| line.start_with?("jump standing ") }
    started = restart.call("jump") do
      firewall_kernel daemon, "nft", "delete", "rule", "inet", table, "input", "handle", jump[/# handle (\d+)\z/, 1]
      raise "the jump was not removed" if jump_placed.call
    end
    rules, jumped, = standing_structure.call
    [started.success? && jumped && rules == ordered, "start exit=#{started.status.exitstatus}; jump after the active drops=#{jumped}"]
  end

  holds "refused: a start over a damaged standing chain runs or repairs it" do
    first = chain_rules.call("standing", handles: true).first
    before = nil
    started = restart.call("damaged") do
      firewall_kernel daemon, "nft", "delete", "rule", "inet", table, "standing", "handle", first[/# handle (\d+)\z/, 1]
      before = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    end
    status = Integer(require_success(command("systemctl", "show", unit, "--property=ExecMainStatus", "--value"), "read daemon exit class"))
    after = firewall_kernel(daemon, "nft", "-s", "list", "table", "inet", table)
    firewall_kernel daemon, "nft", "delete", "table", "inet", table
    unit = "#{daemon.fetch(:unit_prefix)}-reinstalled.service"
    require_success(daemon.fetch(:launch).call(unit), "reinstall after the damaged chain")
    wait_until(15, "the fixture peer back in a reinstalled table") { firewall_peers(daemon) == [peer] }
    table = nft_table(daemon)
    [!started.success? && status == 1 && before == after, "daemon exit=#{status}; damaged table unchanged=#{before == after}"]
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
    holds "refused: an #{backend} start over a damaged standing chain runs or repairs it" do
      fixture = firewall_fixture(backend, name: "#{backend}-standing")
      original = fixture.fetch(:unit)
      require_success(fixture.fetch(:launch).call(original), "start the #{backend} standing fixture")
      names = standing_names(fixture)
      # Why: Each family's standing chain keeps the fixed order of the nftables chain: ignore returns, the host drop, then the range drops.
      order = ->(family) { %w[ignore%s_a ignore%s_b hosts%s ranges%s_a ranges%s_b].map { |slot| names.fetch(format(slot, family)) } }
      expected = { "iptables" => "4", "ip6tables" => "6" }.transform_values do |family|
        order.call(family).zip(%w[RETURN RETURN DROP DROP DROP])
      end
      rules = lambda do |tool|
        listing = firewall_kernel(fixture, tool, "-S")
        chain = listing[/^-N (f2s_\h{24})\s*$/, 1]
        jumped = chain && listing.match?(/^-A f2z_\h+ .*-j #{chain}\s*$/)
        [chain, jumped, listing.scan(/^-A #{chain} .*--match-set (\S+) src -j (RETURN|DROP)\s*$/)]
      end
      built = expected.to_h { |tool, order| [tool, rules.call(tool).then { |chain, jumped, found| chain && jumped && found == order }] }
      chain = rules.call("iptables").first
      stopped_fixture fixture, original
      firewall_kernel fixture, "iptables", "-D", chain, "1"
      snapshot = lambda do
        ["iptables-save", "ip6tables-save", "ipset"].to_h do |tool|
          [tool, firewall_kernel(fixture, *(tool == "ipset" ? [tool, "save"] : [tool])).lines.reject { |line| line.start_with?("#") }]
        end
      end
      before = snapshot.call
      retry_unit = "#{fixture.fetch(:unit_prefix)}-damaged.service"
      started = fixture.fetch(:launch).call(retry_unit)
      refused, code = fixture_refused_exit(retry_unit, started)
      unchanged = before == snapshot.call
      [built.values.all? && refused && unchanged, "standing chains built in order=#{built.inspect}; damaged start exit=#{code}; kernel unchanged=#{unchanged}"]
    end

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
