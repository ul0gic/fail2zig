# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the cross-jail strike ladder and address-wide clearing by unban, detection release and history reset.
# Holds: Clearing cases use separate daemons; reset keeps enforcement and records intact.

require_relative "../proof"

Proof.run "CTL-122" do
  clearing_fixture = lambda do |name, diag_rate: nil|
    fixture = firewall_fixture("nftables", name: name)
    unit = "#{fixture.fetch(:unit_prefix)}-clearing.service"
    launch_options = diag_rate ? { binary: diag_executable, environment: ["F2Z_DIAG_CLOCK_RATE=#{diag_rate}"] } : {}
    require_success(fixture.fetch(:launch).call(unit, **launch_options), "start #{name} strike-clearing fixture")
    { daemon: fixture, logs: { "live" => fixture.fetch(:live), "short" => fixture.fetch(:short) }, unit: unit }
  end
  clearing_detect = lambda do |fixture, jail, address, strike|
    daemon = fixture.fetch(:daemon)
    state = "#{File.dirname(daemon.fetch(:config))}/state.sqlite"
    firewall_failures(fixture.fetch(:logs).fetch(jail), [address])
    wait_until(15, "#{jail} to commit the detection for #{address}") do
      fixture_file_committed?(state, jail, fixture.fetch(:logs).fetch(jail))
    end
    row = nil
    wait_until(15, "#{jail} strike #{strike} ban of #{address}") do
      row = proof_json(daemon.fetch(:client).call("list"), "read cleared-strike test bans").find { |item| item.fetch("ip") == address }
      row && row.fetch("strike") == strike && row.fetch("confirmed") && firewall_peers(daemon).include?(address)
    end
    row
  end
  history_items = lambda do |fixture, address|
    proof_json(fixture.fetch(:daemon).fetch(:client).call("history", "--address", address, "--limit", "16"), "read strike-clearing history").fetch("items")
  end

  holds "accepted: successful unban clears strikes address-wide and the next jail's detection is strike 1" do
    fixture = clearing_fixture.call("ladder-unban-clear")
    daemon = fixture.fetch(:daemon)
    address = "192.0.2.128"
    first = clearing_detect.call(fixture, "live", address, 1)
    unban = daemon.fetch(:client).call("unban", address, "--jail", "live")
    result = proof_json(unban, "unban and clear strikes")
    closed = history_items.call(fixture, address)
    began = Time.now.to_r
    second = clearing_detect.call(fixture, "short", address, 1)
    due = Rational(second.fetch("expiry_us"), 1_000_000)
    closed_after = history_items.call(fixture, address)
    stopped_fixture daemon, fixture.fetch(:unit)
    [first.fetch("strike") == 1 && unban.status.exitstatus.zero? && result.fetch("strikes_cleared") &&
       result.fetch("outcome") == "applied" && closed.size == 1 && closed.first.values_at("strike", "end") == [1, "unban"] &&
       second.values_at("origin", "jail", "strike") == ["detection", "short", 1] && due.between?(began + 3_600 - 1, Time.now.to_r + 3_600) &&
       closed_after.map { |item| item.fetch("id") } == closed.map { |item| item.fetch("id") },
     "unban exit=#{unban.status.exitstatus}; strikes_cleared=#{result['strikes_cleared']}; next #{second.fetch('jail')} strike=#{second.fetch('strike')}; prior record retained=#{closed_after.map { |item| item.fetch('id') } == closed.map { |item| item.fetch('id') }}"]
  end

  holds "accepted: releasing a detection-owned standing ban clears strikes before another jail's next detection" do
    fixture = clearing_fixture.call("ladder-release-clear")
    daemon = fixture.fetch(:daemon)
    address = "192.0.2.129"
    first = clearing_detect.call(fixture, "live", address, 1)
    promoted = daemon.fetch(:client).call("promote", address, "--force")
    wait_standing(daemon, address, 20)
    standing = standing_lookup(daemon, address).fetch("placements")
    released = release_standing(daemon, address)
    release_result = proof_json(released, "release detection-owned standing placement")
    closed = history_items.call(fixture, address)
    began = Time.now.to_r
    next_ban = clearing_detect.call(fixture, "short", address, 1)
    due = Rational(next_ban.fetch("expiry_us"), 1_000_000)
    stopped_fixture daemon, fixture.fetch(:unit)
    [first.fetch("strike") == 1 && [0, 4].include?(promoted.status.exitstatus) && released.status.exitstatus.zero? &&
       standing.any? { |row| row.values_at("origin", "state") == ["detection", "standing"] } &&
       release_result.fetch("strikes_cleared") && closed.any? { |row| row.values_at("strike", "end") == [1, "release"] } &&
       next_ban.values_at("origin", "jail", "strike") == ["detection", "short", 1] &&
       due.between?(began + 3_600 - 1, Time.now.to_r + 3_600),
     "promote exit=#{promoted.status.exitstatus}; detection-owned placement released; strikes_cleared=#{release_result['strikes_cleared']}; next jail strike=#{next_ban.fetch('strike')} with 3,600 s term"]
  end

  holds "accepted: history reset clears strikes across jails without ending the active ban or deleting records" do
    # Why: The diagnostic clock refuses step mode while nftables enforces bans, so accelerate ordinary deadlines instead.
    fixture = clearing_fixture.call("ladder-history-reset-clear", diag_rate: 512)
    daemon = fixture.fetch(:daemon)
    client = daemon.fetch(:client)
    first_address = "192.0.2.130"
    second_address = "192.0.2.131"
    list_row_for = lambda do |address|
      proof_json(client.call("list"), "read reset-test active bans").find { |item| item.fetch("ip") == address }
    end
    wait_for_expiry = lambda do |address, id|
      wait_until(25, "#{address} strike record #{id} to expire") do
        row = history_items.call(fixture, address).find { |item| item.fetch("id") == id }
        !list_row_for.call(address) && !firewall_peers(daemon).include?(address) && row && row.fetch("end") == "expired"
      end
      history_items.call(fixture, address).find { |item| item.fetch("id") == id }
    end

    first = clearing_detect.call(fixture, "live", first_address, 1)
    first_record = wait_for_expiry.call(first_address, first.fetch("id"))
    reset_expired = client.call("history", "reset", first_address)
    expired_result = proof_json(reset_expired, "reset strikes on an expired record")
    expired_after_reset = history_items.call(fixture, first_address)
    first_next = clearing_detect.call(fixture, "short", first_address, 1)

    second = clearing_detect.call(fixture, "live", second_address, 1)
    reset_active = client.call("history", "reset", second_address)
    active_result = proof_json(reset_active, "reset strikes while the live ban remains active")
    active_after_reset = list_row_for.call(second_address)
    active_preserved = active_after_reset && active_after_reset.values_at("id", "strike", "expiry_us", "confirmed") ==
                       second.values_at("id", "strike", "expiry_us", "confirmed") &&
                       firewall_peers(daemon).include?(second_address)
    second_record = wait_for_expiry.call(second_address, second.fetch("id"))
    second_next = clearing_detect.call(fixture, "short", second_address, 1)
    stopped_fixture daemon, fixture.fetch(:unit)
    first_kept = expired_after_reset.any? { |row| row.values_at("id", "strike", "forgiven") == [first_record.fetch("id"), 1, true] }
    second_kept = second_record.values_at("id", "strike", "forgiven") == [second.fetch("id"), 1, true]
    [first.fetch("strike") == 1 && reset_expired.status.exitstatus.zero? && expired_result.fetch("strikes_cleared") && first_kept &&
       first_next.values_at("origin", "jail", "strike") == ["detection", "short", 1] &&
       second.fetch("strike") == 1 && reset_active.status.exitstatus.zero? && active_result.fetch("strikes_cleared") && active_preserved &&
       second_kept && second_next.values_at("origin", "jail", "strike") == ["detection", "short", 1],
     "expired reset exit=#{reset_expired.status.exitstatus}, record id #{first_record.fetch('id')} kept and forgiven=#{first_kept}, next short strike=#{first_next.fetch('strike')}; active reset exit=#{reset_active.status.exitstatus}, id/deadline/kernel kept=#{active_preserved}, next short strike=#{second_next.fetch('strike')}, expired record kept and forgiven=#{second_kept}"]
  end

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
    fixture_file_committed?(state, jail, logs.fetch(jail))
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
