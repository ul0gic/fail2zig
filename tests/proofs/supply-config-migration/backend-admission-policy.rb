# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks backend refusal, observe-only fallback, binding to recorded backends, and the refusal of standing on iptables without ipset.
# Holds: Backend tools are masked only inside transient unit mount namespaces.

require "digest"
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

  # Why: Standing on iptables needs ipset at start, so a unit sees a PATH holding every tool but ipset and finds ipset itself masked.
  bare = scratch_dir "no-ipset"
  %w[/usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin].select { |dir| File.directory?(dir) }.each do |dir|
    Dir.children(dir).each do |name|
      link = "#{bare}/#{name}"
      File.symlink("#{dir}/#{name}", link) unless name.start_with?("ipset") || File.symlink?(link)
    end
  end
  hidden_ipset = ["Environment=PATH=#{bare}", "BindReadOnlyPaths=/usr/bin/false:#{File.realpath('/usr/sbin/ipset')}"]
  without_ipset = lambda do |fixture, suffix|
    unit = "#{fixture.fetch(:unit_prefix)}-#{suffix}.service"
    result = start_daemon unit, fixture.fetch(:config), capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH],
                          network: "NetworkNamespacePath=/run/netns/#{fixture.fetch(:unit_prefix)}", extra: hidden_ipset
    [unit, result]
  end
  held = lambda do |fixture|
    state = File.read(fixture.fetch(:config))[/^state_file = "(.+)"$/, 1]
    files = [state, "#{state}-wal"].select { |path| File.exist?(path) }.to_h { |path| [File.basename(path), Digest::SHA256.file(path).hexdigest] }
    kernel = ["iptables-save", "ip6tables-save", "ipset"].to_h do |tool|
      [tool, firewall_kernel(fixture, *(tool == "ipset" ? %w[ipset save] : [tool])).lines.reject { |line| line.start_with?("#") }]
    end
    [files, kernel]
  end

  bare_daemon = firewall_fixture("iptables", name: "no-ipset")
  holds "accepted: iptables without ipset and with no standing entry starts and reports standing unavailable" do
    unit, result = without_ipset.call(bare_daemon, "bare")
    require_success(result, "start iptables without ipset")
    standing = firewall_status(bare_daemon).fetch("standing")
    warned = journal(unit).include?("standing unavailable: ipset is not installed; fourth strikes are held as 7-day bans and permanent bans are refused")
    chain = firewall_kernel(bare_daemon, "iptables", "-S").match?(/^-N f2s_/)
    sets = firewall_kernel(bare_daemon, "ipset", "list", "-n").lines.size
    [standing.fetch("available") == false && standing.fetch("unavailable_cause") == "ipset_missing" && warned && !chain && sets.zero?,
     "available=#{standing.fetch('available')}; cause=#{standing.fetch('unavailable_cause').inspect}; journal line=#{warned}; " \
     "standing chain=#{chain}; ipset sets #{sets}"]
  end

  holds "refused: a permanent ban while standing is unavailable" do
    target = "192.0.2.117"
    result = bare_daemon.fetch(:client).call("ban", target, "--permanent", "--force")
    looked = standing_lookup(bare_daemon, target).fetch("state")
    [result.status.exitstatus == 1 && result.output.include?("standing_unavailable") && looked == "not_banned",
     "exit #{result.status.exitstatus}: #{result.first_line}; lookup #{looked}"]
  end

  holds "refused: a permanent banip entry on iptables without ipset starts" do
    stopped_fixture bare_daemon, "#{bare_daemon.fetch(:unit_prefix)}-bare.service"
    text = File.read(bare_daemon.fetch(:config))
    File.write bare_daemon.fetch(:config), text.sub("[jails.live]\n", "[jails.live]\nbanip = [\"192.0.2.118\"]\n")
    before = held.call(bare_daemon)
    unit, result = without_ipset.call(bare_daemon, "banip")
    refused, code = fixture_refused_exit(unit, result)
    stated = journal(unit).match?(/refusing to start: \d+ permanent bans need ipset on the iptables backend; install ipset and start again/)
    unchanged = held.call(bare_daemon) == before
    File.write bare_daemon.fetch(:config), text
    [refused && stated && unchanged, "exit=#{code}; refusal line=#{stated}; state and kernel unchanged=#{unchanged}"]
  end

  holds "refused: a stored standing entry on iptables starts once ipset is gone" do
    kept = firewall_fixture("iptables", name: "kept-standing")
    require_success(kept.fetch(:launch).call(kept.fetch(:unit)), "start iptables with ipset")
    place_standing(kept, "192.0.2.119")
    stopped_fixture kept
    before = held.call(kept)
    unit, result = without_ipset.call(kept, "gone")
    refused, code = fixture_refused_exit(unit, result)
    stated = journal(unit).include?("refusing to start: 1 permanent bans need ipset on the iptables backend; install ipset and start again")
    unchanged = held.call(kept) == before
    [refused && stated && unchanged, "exit=#{code}; refusal line=#{stated}; state and kernel unchanged=#{unchanged}"]
  end

  holds "refused: a schema-29 state with permanent bans cannot upgrade on iptables without ipset" do
    blocked = firewall_fixture("iptables", name: "schema29-standing-unavailable")
    config = blocked.fetch(:config)
    run_dir = File.dirname(config)
    state = File.join(run_dir, "state.sqlite")
    old = ENV.fetch("FAIL2ZIG_OLD_BIN")
    unit = "#{blocked.fetch(:unit_prefix)}-old.service"
    File.write(config, File.read(config).sub("[jails.live]\n", "[jails.live]\nbantime = \"permanent\"\n"))
    require_success(blocked.fetch(:launch).call(unit, config, binary: old), "start 0.4.14 on iptables")
    require_success(command(old, "--socket", File.join(run_dir, "fail2zig.sock"), "ban", "192.0.2.151", "--jail", "live", as: "fail2zig"),
                    "place 0.4.14 permanent iptables ban")
    wait_until(15, "0.4.14 to install the permanent ban") { firewall_peers(blocked).include?("192.0.2.151") }
    stopped_fixture blocked, unit
    before = held.call(blocked)
    unit, result = without_ipset.call(blocked, "schema29")
    refused, code = fixture_refused_exit(unit, result)
    log = journal(unit)
    unchanged = held.call(blocked) == before
    backup_absent = !File.exist?("#{state}.pre30-backup")
    stated = log.match?(/refusing to start: [1-9]\d* permanent bans need ipset on the iptables backend; install ipset and start again/)
    [refused && code == 1 && stated && unchanged && backup_absent,
     "exit=#{code}; permanent-ban ipset refusal=#{stated}; source and kernel unchanged=#{unchanged}; backup absent=#{backup_absent}"]
  end
end
