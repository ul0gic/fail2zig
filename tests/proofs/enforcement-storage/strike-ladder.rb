# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that detection bans run 1 hour, 1 day and 7 days by one per-address strike across jails, and what adds no strike.
# Holds: Bans end only by expiry or jail retirement, neither of which clears a strike, so every count read was earned in the fixture.

require_relative "../proof"

Proof.run "CTL-122" do
  daemon = firewall_fixture("nftables", name: "ladder")
  config = daemon.fetch(:config)
  state = "#{File.dirname(config)}/state.sqlite"
  client = daemon.fetch(:client)
  quiet_log = File.join(File.dirname(daemon.fetch(:live)), "quiet.log")
  File.write quiet_log, ""
  base, rest = File.read(config).split("[jails.live]\n", 2)
  live_body, short_body = rest.split("[jails.short]\n", 2)
  live_jail = "[jails.live]\n#{live_body}"
  short_jail = "[jails.short]\n#{short_body}"
  quiet_jail = <<~TOML
    [jails.quiet]
    enforce = false
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{quiet_log}"]
  TOML
  logs = { "live" => daemon.fetch(:live), "short" => daemon.fetch(:short), "quiet" => quiet_log }
  File.write config, base + live_jail + short_jail + quiet_jail
  unit = daemon.fetch(:unit)
  require_success(daemon.fetch(:launch).call(unit), "start the ladder fixture")

  ladder = "192.0.2.122"
  during = "192.0.2.123"
  logged = "192.0.2.124"
  operator = "192.0.2.125"
  lapsed = "192.0.2.126"
  inside = "192.0.2.127"
  bans = ->(address) { proof_json(client.call("list"), "read active bans").select { |row| row.fetch("ip") == address } }
  consumed = lambda do |jail|
    firewall_status(daemon).fetch("sources").any? { |row| row.fetch("jail") == jail && row.fetch("committed_offset") == File.size(logs.fetch(jail)) }
  end
  # Why: The receipt, the source position and the ban commit together, so a consumed line has either placed its ban or placed nothing.
  detect = lambda do |jail, address|
    firewall_failures logs.fetch(jail), [address]
    wait_until(15, "#{jail} to read the line for #{address}") { consumed.call(jail) }
  end
  step = lambda do |jail, address, strike, term, since: Time.now.to_r|
    detect.call(jail, address)
    item = nil
    wait_until(15, "the #{jail} ban of #{address}") do
      rows = bans.call(address)
      item = rows.first if rows.size == 1 && rows.first.fetch("confirmed")
      item && firewall_peers(daemon).include?(address)
    end
    due = Rational(item.fetch("expiry_us"), 1_000_000)
    [item.values_at("origin", "jail", "strike") == ["detection", jail, strike] && due.between?(since + term - 1, Time.now.to_r + term),
     "#{address} by #{jail}: origin #{item.fetch('origin')}, strike #{item.fetch('strike')}, ends #{(due - since).to_f.round} s after the line"]
  end
  retire = lambda do |sections, gone|
    File.write config, base + sections.join
    require_success(client.call("reload"), "reload the ladder jails")
    wait_until(18, "the retired jail's bans to close") { (firewall_peers(daemon) & gone).empty? && (firewall_owners(daemon) & gone).empty? }
  end

  holds("accepted: a first detection bans for 3,600 s at strike 1") { step.call("live", ladder, 1, 3_600) }
  [during, lapsed, inside].each do |address|
    passed, observed = step.call("live", address, 1, 3_600)
    raise "first-strike set-up: #{observed}" unless passed
  end

  holds "refused: a detection by another jail during a live ban places a ban or adds a strike" do
    before = bans.call(during)
    detect.call("short", during)
    after = bans.call(during)
    [after == before && after.size == 1 && after.first.values_at("jail", "strike") == ["live", 1], "bans of #{during}: #{after.inspect}"]
  end

  holds "refused: a log-only decision adds a strike" do
    detect.call("quiet", logged)
    record = nil
    wait_until(10, "the log-only record") do
      items = proof_json(client.call("history", "--limit", "16"), "read closed records").fetch("items")
      record = items.find { |item| item.fetch("entry") == logged && item.fetch("end") == "log_only" }
    end
    passed, observed = step.call("live", logged, 1, 3_600)
    [passed && bans.call(logged).size == 1, "log-only record #{record.fetch('id')}; then #{observed}"]
  end

  holds "refused: an operator's ban, or a detection during it, adds a strike" do
    seconds = daemon.fetch(:short_seconds)
    require_success(client.call("ban", operator, "--jail", "live", "--duration", "#{seconds}s"), "place the operator's ban")
    detect.call("live", operator)
    held = bans.call(operator)
    raise "expected the operator's ban alone: #{held.inspect}" unless held.size == 1 && held.first.fetch("origin") == "manual"

    wait_until(seconds + 16, "the operator's ban to expire") { bans.call(operator).empty? && !firewall_peers(daemon).include?(operator) }
    step.call("live", operator, 1, 3_600)
  end

  retire.call([short_jail, quiet_jail], [ladder, during, logged, operator, lapsed, inside])
  # Why: A record's end is its placed time plus its end offset, so moving placed_us moves the end the 30-day window is measured from.
  stopped_fixture daemon, unit
  { lapsed => 2_595_600, inside => 2_588_400 }.each do |address, seconds|
    changed = fixture_write(state, <<~SQL).strip
      UPDATE record SET placed_us=placed_us-#{seconds * 1_000_000} WHERE scope=#{fixture_host_scope(address)} AND strike=1;
      SELECT changes();
    SQL
    raise "expected one strike-1 record for #{address}, changed #{changed}" unless changed == "1"
  end
  unit = "#{daemon.fetch(:unit_prefix)}-aged.service"
  require_success(daemon.fetch(:launch).call(unit), "restart on the aged records")

  holds("accepted: a strike earned in one jail sets a 86,400 s ban by another jail") { step.call("short", ladder, 2, 86_400) }
  holds("refused: the detection during a live ban counted as a strike") { step.call("short", during, 2, 86_400) }
  holds("refused: a detection 30 days and 1 hour after the last ban ended is counted as more than a first") { step.call("short", lapsed, 1, 3_600) }
  holds("accepted: a detection 29 days and 23 hours after the last ban ended is the next strike") { step.call("short", inside, 2, 86_400) }

  readmitted = Time.now.to_r
  retire.call([live_jail, quiet_jail], [ladder, during, lapsed, inside])
  holds "accepted: a third strike bans for 604,800 s and each record keeps its strike and term" do
    wait_until(15, "the readmitted jail to reach the end of its log") { consumed.call("live") }
    passed, observed = step.call("live", ladder, 3, 604_800, since: readmitted)
    records = proof_json(client.call("history", "--address", ladder, "--limit", "16"), "read the ladder's records").fetch("items")
    kept = records.map { |item| item.values_at("strike", "term_s", "end") }
    [passed && kept == [[2, 86_400, "jail_removed"], [1, 3_600, "jail_removed"]], "#{observed}; records #{kept.inspect}"]
  end
end
