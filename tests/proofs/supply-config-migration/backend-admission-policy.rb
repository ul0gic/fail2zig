# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks required backend refusal, observe-only fallback and binding to explicit or recorded backends.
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

  holds "refused: auto replaces an unavailable recorded iptables backend" do
    saved = firewall_fixture("iptables", name: "recorded-iptables")
    require_success(saved.fetch(:launch).call(saved.fetch(:unit)), "create the iptables installation")
    raise "fixture did not record iptables" unless firewall_status(saved).fetch("backend") == "iptables"

    marker = "192.0.2.116"
    require_success(saved.fetch(:client).call("ban", marker, "--jail", "live", "--force"), "confirm a recorded iptables owner")
    raise "fixture did not install the iptables owner" unless firewall_peers(saved) == [marker]

    stopped_fixture saved
    tool = scratch_dir "recorded-tools"
    witness = "#{tool}/probes"
    File.write witness, ""
    chown "fail2zig", witness
    ipset_path = File.realpath("/usr/sbin/ipset")
    FileUtils.cp ipset_path, "#{tool}/real-ipset", preserve: true
    wrapper = "#{tool}/probe-ipset"
    File.write wrapper, <<~RUBY
      #!/usr/bin/ruby
      File.write(#{witness.inspect}, "ipset\n", mode: "a")
      exec(#{("#{tool}/real-ipset").inspect}, *ARGV)
    RUBY
    File.chmod 0o755, wrapper
    hidden = %W[/usr/sbin/iptables /usr/sbin/ip6tables].map { |path| File.realpath(path) }.uniq
    masks = hidden.map { |path| "BindReadOnlyPaths=/usr/bin/false:#{path}" }
    masks << "BindReadOnlyPaths=#{wrapper}:#{ipset_path}"
    tables = lambda do
      data = JSON.parse(firewall_kernel(saved, "nft", "-j", "list", "tables"))
      data.fetch("nftables").filter_map { |row| row["table"]&.values_at("family", "name") }.sort
    end
    before = tables.call
    sets = firewall_kernel(saved, "ipset", "save")
    readback = lambda do |stage|
      nftables_unchanged = tables.call == before
      ipset_unchanged = firewall_kernel(saved, "ipset", "save") == sets
      iptables_peers = firewall_peers(saved)
      puts "#{stage}: nftables tables unchanged=#{nftables_unchanged}; ipset sets unchanged=#{ipset_unchanged}; iptables peers=#{iptables_peers.inspect}"
      [nftables_unchanged, ipset_unchanged, iptables_peers == [marker]].all?
    end

    auto = File.read(saved.fetch(:config)).sub('firewall = "iptables"', 'firewall = "auto"')
    File.write saved.fetch(:config), auto
    restart = lambda do |suffix|
      unit = "#{saved.fetch(:unit_prefix)}-#{suffix}.service"
      result = start_daemon(unit, saved.fetch(:config), capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH],
                            network: "NetworkNamespacePath=/run/netns/#{saved.fetch(:unit_prefix)}", extra: masks)
      [unit, result]
    end
    failed_unit, result = restart.call("closed")
    closed_readback = readback.call("fail-closed")
    refused, code = fixture_refused_exit(failed_unit, result)
    log = require_success(command("journalctl", "-u", failed_unit, "--no-pager", "-o", "cat"), "read recorded backend refusal")
    reason = log[/firewall: no usable backend \(([^)\n]+)\); refusing to run unprotected/, 1]

    File.write saved.fetch(:config), auto.sub('on_no_backend = "fail-closed"', 'on_no_backend = "log-only"')
    _, fallback = restart.call("observe")
    degraded_readback = readback.call("log-only")
    probe_bytes = File.size(witness)
    require_success(fallback, "start observe-only with recorded backend unavailable")
    status = firewall_status(saved)
    protection = status.fetch("protection")
    cause = status.fetch("cause")
    reported = ->(value) { value.is_a?(String) && !value.strip.empty? && value != "none" }
    checks = [refused, reported.call(reason), protection == "degraded", reported.call(cause),
              probe_bytes.zero?, closed_readback, degraded_readback]
    [checks.all?, "fail-closed exit=#{code}; refusal cause=#{reason.inspect}; log-only protection=#{protection}; " \
                  "status cause=#{cause.inspect}; ipset probe bytes=#{probe_bytes}"]
  end
end
