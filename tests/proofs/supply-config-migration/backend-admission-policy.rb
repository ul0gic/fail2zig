# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks required backend refusal, explicit observe-only fallback and forced selection.
# Holds: Backend tools are masked only inside transient unit mount namespaces.

require_relative "../proof"

Proof.run "CTL-116" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  base = File.read(config)
  holds "accepted: a usable explicitly selected backend starts" do
    unit = daemon.fetch(:unit)
    require_success(daemon.fetch(:launch).call(unit), "start usable nftables fixture")
    [firewall_status(daemon).fetch("backend") == "nftables", "explicit nftables available"]
  end
  stopped_fixture daemon
  owned = JSON.parse(firewall_kernel(daemon, "nft", "-j", "list", "tables")).fetch("nftables").filter_map { |row| row["table"] }
  raise "expected one scratch nftables table" unless owned.size == 1

  firewall_kernel daemon, "nft", "delete", "table", *owned.first.values_at("family", "name")
  fresh = scratch_dir "fresh", owner: "fail2zig", mode: 0o750
  state = "#{fresh}/new.sqlite"
  socket = "#{fresh}/control.sock"
  base = base.sub(/^state_file = .+$/, %Q(state_file = "#{state}")).sub(/^socket_path = .+$/, %Q(socket_path = "#{socket}"))
  masks = %w[/usr/sbin/ipset /usr/sbin/iptables].map do |path|
    "BindReadOnlyPaths=/usr/bin/false:#{File.realpath(path)}"
  end
  launch = lambda do |suffix, caps|
    unit = "#{daemon.fetch(:unit_prefix)}-#{suffix}.service"
    result = start_daemon unit, config, capabilities: caps,
                         network: "NetworkNamespacePath=/run/netns/#{daemon.fetch(:unit_prefix)}", extra: masks
    [unit, result]
  end
  table_count = lambda do
    JSON.parse(firewall_kernel(daemon, "nft", "-j", "list", "tables")).fetch("nftables").count { |row| row.key?("table") }
  end
  {
    "forced unusable ipset never falls back to usable nftables" => ["ipset", %w[CAP_NET_ADMIN CAP_NET_RAW]],
    "unusable enforcing backends refuse without creating state or socket" => ["auto", []]
  }.each_with_index do |(name, (backend, caps)), index|
    holds "refused: #{name}" do
      before = table_count.call
      File.write config, base.sub('firewall = "nftables"', %Q(firewall = "#{backend}"))
      unit, result = launch.call("denied-#{index}", caps)
      refused, code = fixture_refused_exit(unit, result)
      log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read backend refusal journal")
      diagnosed = log.match?(/firewall: no usable backend .+; refusing to run unprotected/)
      [refused && !File.exist?(state) && !File.exist?(socket) && table_count.call == before && diagnosed,
       "daemon exit=#{code}; cause diagnosed; no new state, socket or nftables table"]
    end
  end
  holds "accepted: explicit log-only fallback reports degraded operation" do
    File.write config, base.sub('firewall = "nftables"', 'firewall = "auto"').sub('on_no_backend = "fail-closed"', 'on_no_backend = "log-only"')
    _, result = launch.call("fallback", [])
    require_success(result, "start explicit observe-only fallback")
    status = proof_json(fail2zig("--socket", socket, "--output", "json", "status"), "read fallback status")
    [status.fetch("protection") == "degraded" && status.fetch("cause") != "none", "degraded with a reported cause"]
  end
end
