# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a change of layout drops no ban under traffic, survives SIGKILL, and leaves the installed protection when it fails.
# Holds: Every restart, kill and injected send error acts on a transient unit, and every packet counted stays in the proof's namespaces.

require_relative "../proof"

# Why: The sender never pauses, so packets are arriving whatever moment of a restart the kernel changes the table.
SENDER = <<~'RUBY'
  require "socket"
  stop, target4, target6, *sources = ARGV
  senders = sources.map do |source|
    socket = UDPSocket.new(source.include?(":") ? Socket::AF_INET6 : Socket::AF_INET)
    socket.bind(source, 0)
    [socket, source.include?(":") ? target6 : target4]
  end
  until File.exist?(stop)
    100.times do
      senders.each do |socket, target|
        socket.send("x", 0, target, 9999)
      rescue SystemCallError
        next
      end
    end
  end
RUBY
ACTIVE_CAP = 16_384
START_LIMIT = 120

Proof.run "CTL-062" do
  ranges = Integer(ENV.fetch("FAIL2ZIG_PROOF_TIMED_RANGES", "32"))
  helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  traces = scratch_dir "traces", owner: "fail2zig", mode: 0o750
  with_setting = ->(text) { text.sub("[global]\n", "[global]\nprotect_published_ports = true\n") }
  word = ->(published) { published ? "on" : "off" }
  layout = ->(published) { published ? "published" : "host" }

  # Does:  Gives the launch, stop and table reads of one fixture, whose units are numbered in the order they start.
  harness = lambda do |fixture, plain|
    serial = 0
    nft = ->(*args) { netns_nft(fixture, *args) }
    table = -> { daemon_table(nft) }
    launch = lambda do |published, **options|
      serial += 1
      unit = "#{fixture.fetch(:unit_prefix)}-#{serial}.service"
      File.write fixture.fetch(:config), published ? with_setting.call(plain) : plain
      [unit, fixture.fetch(:launch).call(unit, startup_timeout: START_LIMIT, **options)]
    end
    # Why: A daemon left running after a failed start holds the namespace lock, so every later start would fail for that reason instead.
    start = lambda do |published, **options|
      unit, result = launch.call(published, **options)
      begin
        require_success(result, "start with the setting #{word.call(published)}")
        wait_until(START_LIMIT, "a fresh readback with the setting #{word.call(published)}") do
          firewall_status(fixture).fetch("knowledge") == "fresh"
        end
      rescue StandardError
        command("systemctl", "stop", unit, seconds: 60)
        raise
      end
      unit
    end
    stop = ->(unit) { require_success(command("systemctl", "stop", unit, seconds: 60), "stop #{unit}") }
    { nft: nft, table: table, launch: launch, start: start, stop: stop,
      chained: -> { nft.call("list", "chains").include?("chain published {") } }
  end
  # Does:  Gives the strace prefix that records sends and socket options and can fail or delay one numbered socket option.
  traced = ->(path, inject = nil) { sendto_trace(path, inject: inject, calls: "sendto,setsockopt", on: "setsockopt") }
  # Does:  Numbers the socket options set just before and just after the layout batch in a traced start that changes the layout.
  # Holds: No other thread reaches the earlier number, because strace counts per thread and the fault would hit that call too.
  calibrate = lambda do |run, published, name|
    path = "#{traces}/#{name}"
    unit = run.fetch(:start).call(published, wrapper: traced.call(path))
    run.fetch(:stop).call(unit)
    calls = traced_calls(path)
    batches = calls.each_index.select { |index| layout_batch?(calls[index]) }
    raise "a start that changes the layout sent #{batches.size} batches naming the chain for published ports" unless batches.size == 1

    thread = calls[batches.first].fetch(:thread)
    option = ->(call) { call.fetch(:call) == "setsockopt" && call.fetch(:thread) == thread }
    before = calls.first(batches.first).reverse.find(&option)
    after = calls.drop(batches.first + 1).find(&option)
    raise "no socket option before and after the layout batch in its thread" unless before && after

    numbers = { before: before.fetch(:number), after: after.fetch(:number) }
    shared = calls.any? { |call| call.fetch(:call) == "setsockopt" && call.fetch(:thread) != thread && call.fetch(:number) >= numbers[:before] }
    raise "another thread also sets #{numbers[:before]} socket options, so the fault cannot be placed on the batch alone" if shared

    [numbers, unit]
  end

  fixture = firewall_fixture("nftables", name: "change")
  config = fixture.fetch(:config)
  records = "#{File.dirname(config)}/records"
  require_success(command(helper, "active", records, "count=#{ranges}", "kind=range", "jail=live", as: "fail2zig", seconds: 600),
                  "prepare #{ranges} timed ranges")
  # Why: The daemon installs stored ranges one at a time, which takes hours at the ceiling, so their rules go in as one batch first.
  require_success(netns_command(fixture, "setpriv", "--reuid", "fail2zig", "--regid", "fail2zig", "--init-groups",
                                "--inh-caps", "+net_admin", "--ambient-caps", "+net_admin",
                                helper, "rules", "#{records}/fail2zig.sqlite", seconds: 600),
                  "install the rules of #{ranges} timed ranges")
  plain = File.read(config).sub(/^state_file = .+$/, %Q(state_file = "#{records}/fail2zig.sqlite"))
  run = harness.call(fixture, plain)
  room = ranges + 2 <= ACTIVE_CAP
  prefix_of = lambda do |rule|
    match = JSON.parse(rule).filter_map { |part| part["match"] }.last
    left, right = match.values_at("left", "right")
    next IPAddr.new("#{right.fetch('prefix').fetch('addr')}/#{right.fetch('prefix').fetch('len')}") if right.is_a?(Hash)

    left.key?("&") ? IPAddr.new(right).mask(left.fetch("&").last) : IPAddr.new(right)
  end
  banned = []
  others = %w[198.51.100.100 2001:db8:c::100]
  reference = nil
  counts = nil
  sender = nil

  holds "accepted: before any restart every banned source is refused and the other sources arrive" do
    unit = run.fetch(:start).call(false)
    found = []
    wait_until(START_LIMIT, "the #{ranges} prepared timed ranges in the table") do
      found = run.fetch(:table).call.fetch(:rules).fetch("input", []).select { |rule| range_rule?(rule) }
      found.size == ranges
    end
    found = found.map { |rule| prefix_of.call(rule) }

    first, last = found.minmax_by(&:to_i)
    banned = [first, last].map { |range| IPAddr.new(range.to_i + 1, Socket::AF_INET).to_s }.uniq
    permanent = %w[198.51.100.20 2001:db8:c::20]
    permanent.each { |address| place_standing(fixture, address) }
    banned += permanent
    if room
      %w[198.51.100.10 2001:db8:c::30/124].each do |target|
        require_success(fixture.fetch(:client).call("ban", target, "--jail", "live", "--duration", "1h", "--force"), "ban #{target}")
      end
      banned += %w[198.51.100.10 2001:db8:c::31]
    end
    routed_network(fixture, clients: banned + others, client_prefixes: %w[198.18.0.0/15])
    wait_until(30, "every ban in the table") { ban_content(run.fetch(:table).call).fetch("ranges").size == ranges + (room ? 1 : 0) }
    held = ban_content(run.fetch(:table).call)
    # Why: A daemon adds its host's addresses to the ignore sets at start, so the reference comes from one started after they exist.
    run.fetch(:stop).call(unit)
    unit = run.fetch(:start).call(false)
    again = nil
    wait_until(30, "every ban and ignore entry back after the restart") do
      again = ban_content(run.fetch(:table).call)
      again.values_at("addresses", "ranges") == held.values_at("addresses", "ranges") &&
        held.fetch("standing").all? { |set, entries| (entries - again.fetch("standing").fetch(set, [])).empty? }
    end
    reference = again

    sources = banned + others
    chain = lambda do |tag, priority|
      rules = sources.each_with_index.map do |source, index|
        "#{source.include?(':') ? 'ip6' : 'ip'} saddr #{source} udp dport 9999 counter name #{tag}#{index}"
      end
      "chain #{tag} {\n type filter hook input priority #{priority}; policy accept;\n #{rules.join("\n ")}\n }"
    end
    declared = %w[early late].flat_map { |tag| sources.each_index.map { |index| "counter #{tag}#{index} { }" } }
    file = "#{scratch_dir('count')}/counters.nft"
    File.write file, "table inet proof_count {\n #{declared.join("\n ")}\n #{chain.call('early', -300)}\n #{chain.call('late', 100)}\n}\n"
    run.fetch(:nft).call("-f", file)
    counts = lambda do
      listed = JSON.parse(run.fetch(:nft).call("-j", "list", "counters", "table", "inet", "proof_count")).fetch("nftables")
      by_name = listed.filter_map { |object| object["counter"] }.to_h { |row| [row.fetch("name"), row.fetch("packets")] }
      %w[early late].to_h { |tag| [tag, sources.each_with_index.to_h { |source, index| [source, by_name.fetch("#{tag}#{index}")] }] }
    end
    stop_file = "#{File.dirname(file)}/stop"
    pid = background("ip", "netns", "exec", "#{fixture.fetch(:unit_prefix)}-c", "ruby", "-e", SENDER, stop_file,
                     Proof::ROUTED_HOST.fetch("IPv4"), Proof::ROUTED_HOST.fetch("IPv6"), *sources)
    sender = { stop: stop_file, pid: pid, unit: unit }
    seen = nil
    wait_until(20, "every source's packets to arrive at this host") do
      seen = counts.call
      seen.fetch("early").values.all? { |packets| packets > 100 } && others.all? { |source| seen.fetch("late").fetch(source) > 100 }
    end
    passed = banned.sum { |source| seen.fetch("late").fetch(source) }
    [passed.zero?, "#{banned.size} banned sources, #{ranges} timed ranges; #{passed} of their packets passed the drop"]
  end

  changes = []
  [true, false, true, false, true, false].each do |published|
    begin
      raise "no traffic is running" unless sender

      before = counts.call
      was = layout_of(run.fetch(:table).call)
      run.fetch(:stop).call(sender.fetch(:unit)) if sender[:unit]
      sender[:unit] = nil
      sender[:unit] = run.fetch(:start).call(published)
      reached = layout_of(run.fetch(:table).call)
      after = counts.call
      wait_until(10, "packets after the restart") { (after = counts.call).fetch("late").fetch(others.first) > before.fetch("late").fetch(others.first) }
      sent = banned.map { |source| after.fetch("early").fetch(source) - before.fetch("early").fetch(source) }
      passed = banned.sum { |source| after.fetch("late").fetch(source) - before.fetch("late").fetch(source) }
      arrived = others.map { |source| after.fetch("late").fetch(source) - before.fetch("late").fetch(source) }
      # Why: A restart that finds the wanted layout already installed changes nothing, so it cannot count as a change.
      changed = was == layout.call(!published) && reached == layout.call(published)
      changes << [published, changed && sent.all?(&:positive?) && passed.zero? && arrived.all?(&:positive?),
                  "layout #{was} to #{reached}: least sent by a banned source #{sent.min}, passed #{passed}, " \
                  "other sources arrived #{arrived.sum}"]
    rescue StandardError => e
      changes << [published, false, "#{e.class}: #{e.message}"]
    end
  end
  [true, false].each do |published|
    holds "refused: a restart that turns the setting #{word.call(published)} lets a packet from a banned source through" do
      mine = changes.select { |wanted, _, _| wanted == published }
      [mine.size == 3 && mine.all? { |_, passed, _| passed }, mine.map(&:last).join(" | ")]
    end
  end
  if sender
    File.write sender.fetch(:stop), ""
    Process.wait(sender.fetch(:pid))
    run.fetch(:stop).call(sender.fetch(:unit)) if sender[:unit]
  end

  kills = []
  holds "accepted: each of 20 SIGKILLs during a change of layout leaves one complete layout with every ban" do
    raise "no reference table to compare with" unless reference

    run.fetch(:stop).call(run.fetch(:start).call(false))
    numbers = [true, false].to_h { |published| [published, calibrate.call(run, published, "clean-#{word.call(published)}").first] }
    # Why: The unhindered time from launch to the new chains spaces the timed kills around the change.
    took = [true, false].to_h do |published|
      started = clock.call
      unit, result = run.fetch(:launch).call(published, block: false)
      require_success(result, "launch to time the change")
      until run.fetch(:chained).call == published
        raise "the layout did not change in #{START_LIMIT} s" if clock.call - started > START_LIMIT

        sleep 0.002
      end
      seconds = clock.call - started
      wait_until(START_LIMIT, "the timed start to be ready") { command("systemctl", "is-active", unit).output.strip == "active" }
      run.fetch(:stop).call(unit)
      [published, seconds]
    end
    plan = [[true, :before], [false, :after], [true, :after], [false, :before]]
    plan += [0.2, 0.4, 0.6, 0.8, 0.9, 1.0, 1.1, 1.3].flat_map { |part| [[true, part], [false, part]] }
    plan.each_with_index do |(published, moment), index|
      path = "#{traces}/kill-#{index}"
      number = numbers.fetch(published)[moment]
      options = number ? { wrapper: traced.call(path, "delay_enter=20s:when=#{number}") } : {}
      started = clock.call
      unit, result = run.fetch(:launch).call(published, block: false, **options)
      require_success(result, "launch the start to be killed")
      if number
        wait_until(START_LIMIT, "the daemon to reach the delayed socket option") do
          File.exist?(path) && traced_calls(path).any? { |call| call.fetch(:call) == "setsockopt" && call.fetch(:number) == number } &&
            (moment == :before || run.fetch(:chained).call == published)
        end
      else
        sleep [took.fetch(published) * moment - (clock.call - started), 0].max
      end
      ended = nil
      # Why: A kill sent before the unit has a process does nothing, so it is sent until systemd records that a signal ended the unit.
      wait_until(30, "SIGKILL to end #{unit}") do
        command("systemctl", "kill", "--signal=KILL", unit)
        ended = command("systemctl", "show", unit, "--property=Result", "--value").output.strip
        ended == "signal" && command("systemctl", "is-active", unit).output.strip == "failed"
      end
      table = run.fetch(:table).call
      left = layout_of(table)
      kept = ban_content(table) == reference
      recovery = run.fetch(:start).call(published)
      active = observe("active", 30) { firewall_status(fixture).fetch("protection") }
      wanted_table = [layout.call(published), true]
      reached = observe(wanted_table, 30) do
        table = run.fetch(:table).call
        [layout_of(table), ban_content(table) == reference]
      end
      run.fetch(:stop).call(recovery)
      kills << { published: published, moment: moment, ended: ended, left: left, kept: kept,
                 recovered: reached == wanted_table && active == "active", after: "#{reached.first}/#{active}" }
    end
    broken = kills.reject { |kill| kill[:ended] == "signal" && %w[host published].include?(kill[:left]) && kill[:kept] }
    [kills.size == 20 && broken.empty?,
     "#{kills.size} kills, #{ranges} timed ranges; change seen after #{took.values.map { |seconds| format('%.2f', seconds) }.join(' and ')} s; " \
     "broken #{broken.map { |kill| kill.values_at(:published, :moment, :ended, :left, :kept) }.inspect}"]
  end

  holds "accepted: the start after each of the 20 SIGKILLs reaches active protection in the wanted layout with every ban" do
    raise "no SIGKILL ran, for the reason the case above gives" if kills.empty?

    failed = kills.reject { |kill| kill[:recovered] }
    [kills.size == 20 && failed.empty?,
     "#{kills.size - failed.size} of 20 recovered; #{failed.map { |kill| kill.values_at(:published, :moment, :after) }.inspect}"]
  end

  holds "accepted: the SIGKILLs landed on both sides of the change in both directions" do
    raise "no SIGKILL ran, for the reason the first SIGKILL case gives" if kills.empty?

    sides = [true, false].map do |published|
      mine = kills.select { |kill| kill[:published] == published }
      old = mine.count { |kill| kill[:left] == layout.call(!published) }
      new = mine.count { |kill| kill[:left] == layout.call(published) }
      [word.call(published), old, new]
    end
    pinned = kills.select { |kill| kill[:moment].is_a?(Symbol) }
    exact = pinned.all? { |kill| kill[:left] == layout.call(kill[:moment] == :after ? kill[:published] : !kill[:published]) }
    [pinned.size == 4 && exact && sides.all? { |_, old, new| old.positive? && new.positive? },
     sides.map { |name, old, new| "turning #{name}: #{old} left the old layout, #{new} the new" }.join("; ")]
  end

  # Does:  Fails the layout batch of one start in the given direction and judges the table, the reports, the log and real traffic.
  { true => "cover this host only, published ports unconfirmed", false => "cover this host and its published ports" }.each do |published, claim|
    turn = "the change that turns the setting #{word.call(published)}"
    broken = firewall_fixture("nftables", name: "fail-#{word.call(published)}")
    older = %w[198.51.100.10 198.51.100.33 2001:db8:c::10 2001:db8:c::31]
    fresh = %w[198.51.100.11 2001:db8:c::11]
    other = %w[198.51.100.100 2001:db8:c::100]
    hosts = Proof::ROUTED_HOST.values_at("IPv4", "IPv6")
    servers = %w[203.0.113.2 2001:db8:5::2]
    faulted = harness.call(broken, File.read(broken.fetch(:config)))
    state = {}
    warnings = lambda do |unit|
      journal(unit).lines.grep(/\Awarning/).map { |line| line.strip.gsub(/\d+/, "N") }
    end
    prepare = lambda do
      routed_network(broken, clients: older + fresh + other, servers: servers)
      publish_ports(broken, hosts.zip(servers).map { |host, server| [host, 8080, server, 80] })
      agent(broken.fetch(:unit_prefix)).call("serve", hosts.map { |host| ["tcp", host, Proof::PROBE_PORT] })
      agent("#{broken.fetch(:unit_prefix)}-s").call("serve", servers.map { |server| ["tcp", server, 80] })
      state[:client] = agent("#{broken.fetch(:unit_prefix)}-c")
      unit = faulted.fetch(:start).call(!published)
      %w[198.51.100.10 198.51.100.32/28 2001:db8:c::10 2001:db8:c::30/124].each do |target|
        require_success(broken.fetch(:client).call("ban", target, "--jail", "live", "--duration", "1h", "--force"), "ban #{target}")
      end
      wait_until(15, "the older bans of both families in the table") { ban_content(faulted.fetch(:table).call).fetch("ranges").size == 2 }
      state[:bans] = ban_content(faulted.fetch(:table).call)
      faulted.fetch(:stop).call(unit)
      numbers, clean = calibrate.call(faulted, published, "fail-clean-#{word.call(published)}")
      state[:clean] = warnings.call(clean)
      faulted.fetch(:stop).call(faulted.fetch(:start).call(!published))
      path = "#{traces}/fail-#{word.call(published)}"
      state[:unit] = faulted.fetch(:start).call(published, wrapper: traced.call(path, "error=ENOBUFS:when=#{numbers[:before]}"))
      calls = traced_calls(path)
      failed = calls.select { |call| call.fetch(:injected) }.map { |call| call.values_at(:call, :number) }
      state[:hit] = failed == [["setsockopt", numbers[:before]]] && calls.none? { |call| layout_batch?(call) }
    end

    holds "refused: #{turn} fails and alters the installed table" do
      prepare.call
      table = faulted.fetch(:table).call
      seen = layout_of(table)
      same = ban_content(table) == state.fetch(:bans)
      [state.fetch(:hit) && seen == layout.call(!published) && same,
       "the change failed at its send timeout=#{state.fetch(:hit)}; layout #{seen}; bans unchanged=#{same}"]
    end

    holds "accepted: after #{turn} fails, status is DEGRADED with FirewallLayoutNotApplied and status and lookup #{claim}" do
      raise "the failing start did not run" unless state[:unit]

      wanted = if published
                 coverage_expected("Covers: this host only (published ports unconfirmed)", "host_published_unconfirmed")
               else
                 coverage_expected("Covers: this host and its published ports", "host_and_published")
               end
      status = firewall_status(broken).values_at("protection", "cause")
      text = require_success(list_cli(broken, "status"), "read status")
      views = %w[198.51.100.10 2001:db8:c::10].map { |address| coverage_view(broken, address) }
      named = text.include?("DEGRADED (FirewallLayoutNotApplied)")
      [status == %w[degraded FirewallLayoutNotApplied] && named && views.all?(wanted),
       "status #{status.inspect}; text names it=#{named}; #{views.uniq.inspect}"]
    end

    holds "accepted: the start in which #{turn} fails logs one warning more than a start that makes the change" do
      raise "the failing start did not run" unless state[:unit]

      extra = warnings.call(state.fetch(:unit))
      state.fetch(:clean).each { |line| (index = extra.index(line)) && extra.delete_at(index) }
      [extra.size == 1, "#{extra.size} more: #{extra.map { |line| line[0, 160] }.inspect}"]
    end

    holds "refused: after #{turn} fails, a client banned before the start or after it reaches this host" do
      raise "the failing start did not run" unless state[:unit]

      client = state.fetch(:client)
      to = lambda do |sources, port|
        sources.to_h { |source| [source, ["tcp", source, hosts.fetch(source.include?(":") ? 1 : 0), port]] }
      end
      all = ->(sources, outcome) { sources.to_h { |source| [source, outcome] } }
      older_seen = observe(all.call(older, "blocked")) { client.call("probe", to.call(older, Proof::PROBE_PORT)) }
      open_before = client.call("probe", to.call(fresh + other, Proof::PROBE_PORT))
      fresh.each do |address|
        require_success(broken.fetch(:client).call("ban", address, "--jail", "live", "--force"), "ban #{address} after the failure")
      end
      banned_now = older + fresh
      seen = observe(all.call(banned_now, "blocked")) { client.call("probe", to.call(banned_now, Proof::PROBE_PORT)) }
      judged = { "banned before the start" => [older_seen, all.call(older, "blocked")],
                 "open before the new ban" => [open_before, all.call(fresh + other, "open")],
                 "all banned" => [seen, all.call(banned_now, "blocked")],
                 "other sources" => [client.call("probe", to.call(other, Proof::PROBE_PORT)), all.call(other, "open")] }
      # Why: When the change that turns the setting off fails, the published port stays covered, as the line says.
      unless published
        judged["published port, banned"] = [client.call("probe", to.call(banned_now, 8080)), all.call(banned_now, "blocked")]
        judged["published port, other sources"] = [client.call("probe", to.call(other, 8080)), all.call(other, "open")]
      end
      results = judged.transform_values { |got, wanted| tally(got, wanted) }
      kept = layout_of(faulted.fetch(:table).call)
      [results.values.all?(&:first) && kept == layout.call(!published),
       "#{results.map { |name, (_, detail)| "#{name}: #{detail}" }.join(' | ')}; layout #{kept}"]
    end
  end
end
