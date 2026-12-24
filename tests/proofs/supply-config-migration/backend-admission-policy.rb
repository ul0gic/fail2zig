# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks backend refusal, fallback and recorded binding, standing without ipset, and published ports without nftables.
# Holds: Backend tools are masked, and netlink calls failed, only inside transient units.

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

  # Why: ipset is optional for host writes, while a fixed-path view proves its absence without hiding the required helpers.
  tools = scratch_dir "no-ipset-tools"
  %w[iptables ip6tables iptables-restore ip6tables-restore iptables-legacy-save ip6tables-legacy-save].each do |name|
    FileUtils.cp(File.realpath("/usr/sbin/#{name}"), "#{tools}/#{name}", preserve: true)
  end
  hidden_ipset = ["BindReadOnlyPaths=#{tools}:/usr/sbin"]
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

  # Does:  Turns the published-port setting on or off in a fixture, with on_no_backend left at its default.
  setting = lambda do |fixture, on, firewall|
    text = File.read(fixture.fetch(:config)).sub(/^protect_published_ports = .+\n/, "").sub(/^on_no_backend = .+\n/, "")
                                            .sub(/^firewall = .+$/, %Q(firewall = "#{firewall}"))
    text = text.sub("[global]\n", "[global]\nprotect_published_ports = true\n") if on
    File.write fixture.fetch(:config), text
  end
  # Does:  Lists every rule and set the namespace holds through all three tools, without counters or time left.
  listing = lambda do |fixture|
    [%w[nft -s list ruleset], %w[ipset save], %w[iptables-save], %w[ip6tables-save]].map do |tool|
      firewall_kernel(fixture, *tool).lines.reject { |line| line.start_with?("#") }
                                     .map { |line| line.gsub(/ (?:timeout|expires) \w+| ?\[\d+:\d+\]/, "") }
    end
  end
  refused_start = lambda do |fixture, suffix, backend, **options|
    before = listing.call(fixture)
    unit = "#{fixture.fetch(:unit_prefix)}-#{suffix}.service"
    refused, code = fixture_refused_exit(unit, fixture.fetch(:launch).call(unit, **options))
    message = journal(unit).lines.grep(/\Aerror/).join(" ").gsub(%r{/var/tmp/\S+}, "")
    named = ["protect_published_ports", backend, "nftables"].all? { |word| message.match?(/\b#{word}\b/) }
    unchanged = listing.call(fixture) == before
    [refused && named && unchanged,
     "exit=#{code}; names the setting, #{backend} and nftables=#{named}; rules unchanged=#{unchanged}; #{message[0, 200]}"]
  end
  # Why: The refusal means something only when the same configuration without the setting starts on that backend.
  starts_without = lambda do |fixture, suffix, firewall, backend, **options|
    setting.call(fixture, false, firewall)
    unit = "#{fixture.fetch(:unit_prefix)}-#{suffix}.service"
    require_success(fixture.fetch(:launch).call(unit, **options), "start the same configuration without the setting")
    seen = firewall_status(fixture).fetch("backend")
    stopped_fixture fixture, unit
    seen == backend
  end

  holds "accepted: with the setting on, nftables starts and reports coverage of published ports" do
    fixture = firewall_fixture("nftables", name: "published-ok")
    setting.call(fixture, true, "nftables")
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start nftables with the setting on")
    seen = firewall_status(fixture).values_at("backend", "coverage")
    stopped_fixture fixture
    [seen == %w[nftables host_and_published], "backend and coverage #{seen.inspect}"]
  end

  %w[ipset iptables].each_with_index do |backend, index|
    holds "refused: with the setting on, firewall = \"#{backend}\" starts or changes a rule" do
      fixture = firewall_fixture(backend, name: "published-forced-#{index}")
      setting.call(fixture, true, backend)
      passed, detail = refused_start.call(fixture, "refused", backend)
      control = starts_without.call(fixture, "without", backend, backend)
      [passed && control, "#{detail}; starts without the setting=#{control}"]
    end

    holds "refused: with the setting on, an installation recorded on #{backend} starts or changes a rule" do
      fixture = firewall_fixture(backend, name: "published-recorded-#{index}")
      marker = "192.0.2.118"
      require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "create the #{backend} installation")
      require_success(fixture.fetch(:client).call("ban", marker, "--jail", "live", "--force"), "ban on the recorded backend")
      stopped_fixture fixture
      setting.call(fixture, true, "auto")
      passed, detail = refused_start.call(fixture, "refused", backend)
      kept = firewall_peers(fixture) == [marker]
      control = starts_without.call(fixture, "without", "auto", backend)
      [passed && kept && control, "#{detail}; ban kept=#{kept}; starts without the setting=#{control}"]
    end
  end

  holds "refused: with the setting on, a host where nftables cannot be used starts or changes a rule" do
    traces = scratch_dir "published-traces", owner: "fail2zig", mode: 0o750
    # Why: The daemon asks the kernel whether nftables answers with a generation request (type 16 of subsystem 10).
    probe = ->(path) { sendto_calls(path).find { |call| netlink_type(call) == 0x0a10 } }
    calibration = firewall_fixture("nftables", name: "published-probe")
    setting.call(calibration, false, "auto")
    unit = "#{calibration.fetch(:unit_prefix)}-traced.service"
    require_success(calibration.fetch(:launch).call(unit, wrapper: sendto_trace("#{traces}/clean", follow: false)), "trace a clean start")
    stopped_fixture calibration, unit
    number = (probe.call("#{traces}/clean") || raise("no nftables generation request in the traced start")).fetch(:number)
    fail_probe = ->(name) { { wrapper: sendto_trace("#{traces}/#{name}", follow: false, inject: "error=EPERM:when=#{number}") } }

    fixture = firewall_fixture("ipset", name: "published-unusable")
    setting.call(fixture, true, "auto")
    passed, detail = refused_start.call(fixture, "refused", "ipset", **fail_probe.call("refused"))
    hit = sendto_calls("#{traces}/refused").select { |call| call.fetch(:injected) }.map { |call| netlink_type(call) } == [0x0a10]
    control = starts_without.call(fixture, "without", "auto", "ipset", **fail_probe.call("without"))
    [passed && hit && control, "#{detail}; the failed call was the nftables probe=#{hit}; falls back without the setting=#{control}"]
  end
end
