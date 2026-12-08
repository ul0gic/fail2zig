# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that one ceiling counts every standing entry: a request past it is refused whole and a fourth strike past it is held 7 days.
# Holds: Every entry and ceiling lives in the proof's private namespace, scratch state and scratch configuration.

require_relative "../proof"

Proof.run "CTL-121" do
  holds "accepted: ipset standing sets use the fixed maximum with a ceiling of one" do
    fixture = firewall_fixture("ipset", name: "ceiling-ipset")
    config = fixture.fetch(:config)
    File.write(config, File.read(config).sub("[global]\n", "[global]\nstanding_ceiling = 1\n"))
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start the ipset ceiling fixture")
    names = standing_names(fixture).values
    headers = firewall_kernel(fixture, "ipset", "save").lines.map(&:split).select do |verb, name|
      verb == "create" && names.include?(name)
    end
    limits = headers.to_h { |fields| [fields[1], fields.drop(3).each_slice(2).to_h.fetch("maxelem", nil)] }
    ceiling = firewall_status(fixture).fetch("standing").fetch("ceiling")
    stopped_fixture fixture
    [ceiling == 1 && headers.size == names.size && limits == names.to_h { |name| [name, "16777216"] },
     "ceiling=#{ceiling}; standing set maxelem=#{limits.inspect}"]
  end

  daemon = firewall_fixture("nftables", name: "ceiling")
  config = daemon.fetch(:config)
  dir = File.dirname(config)
  state = "#{dir}/state.sqlite"
  socket = "#{dir}/fail2zig.sock"
  client = daemon.fetch(:client)
  logs = File.dirname(daemon.fetch(:live))
  base = File.read(config).split("[jails.live]\n", 2).first
  operator = "192.0.2.160"
  fourth = "192.0.2.161"
  held = "192.0.2.162"
  configured = "192.0.2.163"
  refused = "192.0.2.164"
  bound = "global.standing_ceiling: must be between 0 and 16777216"
  log_of = ->(round) { "#{logs}/round-#{round}.log" }
  # Why: A jail removed by reload retires its bans without clearing strikes, so each round's new jail places the next strike.
  write = lambda do |ceiling, round, banip: []|
    File.write log_of.call(round), "" unless File.exist?(log_of.call(round))
    listed = banip.empty? ? "" : "banip = #{JSON.generate(banip)}\n"
    File.write config, base.sub("[global]\n", "[global]\nstanding_ceiling = #{ceiling}\n") + <<~TOML
      [jails.r#{round}]
      #{listed}filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{log_of.call(round)}"]
    TOML
  end
  reload = -> { client.call("reload") }
  standing = -> { firewall_status(daemon).fetch("standing") }
  members = -> { Integer(fixture_sql(state, "SELECT count(*) FROM membership;").strip) }
  hosts = -> { standing_kernel(daemon).fetch("hosts4", []) }
  bans = ->(address) { proof_json(client.call("list"), "read active bans").select { |row| row.fetch("ip") == address } }
  detect = lambda do |round, addresses|
    log = log_of.call(round)
    raise "round #{round} fixture log is missing before detection" unless File.file?(log)
    prior_size = File.size(log)
    wait_until(15, "jail r#{round} to commit the existing source cursor at #{prior_size}") do
      File.size(log) == prior_size && fixture_file_committed?(state, "r#{round}", log)
    end
    firewall_failures log, addresses
    wait_until(15, "jail r#{round} to read #{addresses.join(', ')}") do
      fixture_file_committed?(state, "r#{round}", log)
    end
  end
  strike = lambda do |round, addresses|
    detect.call(round, addresses)
    wait_until(15, "strike #{round} for #{addresses.join(', ')}") do
      addresses.all? { |address| bans.call(address).map { |row| row.values_at("strike", "confirmed") } == [[round, true]] }
    end
  end
  advance = lambda do |round, ceiling, gone|
    write.call(ceiling, round)
    require_success(reload.call, "reload into round #{round}")
    wait_until(18, "the retired jail's bans to close") { (firewall_peers(daemon) & gone).empty? && (firewall_owners(daemon) & gone).empty? }
  end

  write.call(2, 1)
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the ceiling fixture")

  holds "accepted: an operator's permanent ban is a standing entry counted against the ceiling and its setting named" do
    place_standing(daemon, operator)
    held_now = nil
    wait_until(15, "the operator entry to reach the published standing count") do
      held_now = standing.call
      held_now.fetch("entries") == 1
    end
    [held_now.values_at("entries", "ceiling", "ceiling_setting") == [1, 2, "standing_ceiling"] && hosts.call.include?(operator),
     "standing #{held_now.values_at('entries', 'ceiling', 'ceiling_setting').inspect}; kernel hosts #{hosts.call.inspect}"]
  end

  strike.call(1, [fourth, held])
  advance.call(2, 2, [fourth, held])
  strike.call(2, [fourth, held])
  advance.call(3, 2, [fourth, held])
  strike.call(3, [fourth, held])
  advance.call(4, 2, [fourth, held])

  holds "accepted: a fourth strike with room places one standing entry of strike 4 and no active ban" do
    detect.call(4, [fourth])
    wait_standing(daemon, fourth)
    wait_until(15, "the published standing count after the fourth strike") do
      standing.call.values_at("entries", "promotions_waiting") == [2, 0]
    end
    found = standing_lookup(daemon, fourth)
    rows = found.fetch("placements").map { |row| row.values_at("state", "origin", "jail", "strike", "permanent") }
    [rows == [["standing", "detection", "r4", 4, true]] && bans.call(fourth).empty? && standing.call.fetch("entries") == 2,
     "placements #{rows.inspect}; entries #{standing.call.fetch('entries')}"]
  end

  holds "refused: a fourth strike past the ceiling becomes a standing entry instead of a 7-day ban held for room" do
    began = Time.now.to_r
    detect.call(4, [held])
    item = nil
    wait_until(15, "the held fourth strike") do
      item = bans.call(held).first
      item&.fetch("confirmed")
    end
    due = Rational(item.fetch("expiry_us"), 1_000_000)
    candidates = nil
    wait_until(15, "the only held fourth-strike promotion candidate") do
      candidates = proof_json(client.call("activity", "candidates"), "read promotion candidates").fetch("items")
      candidates.one? && candidates.first.values_at("address", "strike", "cause") == [held, 4, "ceiling"]
    end
    candidate = candidates.first
    warning = "fourth strike for #{held} held as a 7-day ban: standing ceiling reached"
    wait_until(15, "the ceiling warning for the held fourth strike") { journal(daemon.fetch(:unit)).include?(warning) }
    warned = journal(daemon.fetch(:unit)).include?(warning)
    wait_until(15, "the exact standing entry and held count") do
      standing.call.values_at("entries", "promotions_waiting") == [2, 1] && !hosts.call.include?(held)
    end
    checks = [item.values_at("strike", "held") == [4, "ceiling"], due.between?(began + 604_800 - 1, Time.now.to_r + 604_800),
              standing_lookup(daemon, held).fetch("state") == "active", candidate.values_at("strike", "cause") == [4, "ceiling"],
              standing.call.values_at("entries", "promotions_waiting") == [2, 1] && !hosts.call.include?(held), warned]
    [checks.all?, "list #{item.values_at('strike', 'held').inspect}, ends #{(due - began).to_f.round} s after the line; " \
                  "candidate #{candidate.inspect}; standing #{standing.call.values_at('entries', 'promotions_waiting')}; warned=#{warned}"]
  end

  holds "refused: a permanent ban past the ceiling writes a row or a kernel element" do
    rows = members.call
    kernel = hosts.call
    result = client.call("ban", refused, "--permanent", "--force")
    reply = JSON.parse(result.output)
    stated = reply.values_at("outcome", "refusal", "standing_entries", "ceiling", "ceiling_setting") == ["rejected", "ceiling", 2, 2, "standing_ceiling"]
    unchanged = members.call == rows && hosts.call == kernel && standing_lookup(daemon, refused).fetch("state") == "not_banned"
    [result.status.exitstatus == 1 && stated && unchanged,
     "exit #{result.status.exitstatus}; #{reply.values_at('outcome', 'refusal', 'standing_entries', 'ceiling', 'ceiling_setting').inspect}; " \
     "membership rows #{rows} -> #{members.call}; kernel unchanged=#{hosts.call == kernel}"]
  end

  holds "refused: the client's refusal at the ceiling leaves out the count, the ceiling or the setting that raises it" do
    result = daemon.fetch(:kernel).call(executable, "--socket", socket, "ban", refused, "--permanent", "--force")
    lines = result.output.lines.map(&:strip)
    [result.status.exitstatus == 1 && lines.include?("Not banned: standing is full, 2 of 2 entries held.") &&
       lines.include?("Raise standing_ceiling in the configuration and reload to hold more."),
     "exit #{result.status.exitstatus}: #{lines.first(2).join(' | ')}"]
  end

  holds "refused: a promotion past the ceiling moves the held ban to standing" do
    result = client.call("promote", held, "--force")
    reply = JSON.parse(result.output)
    rows = standing_lookup(daemon, held).fetch("placements").map { |row| row.values_at("state", "strike") }
    [result.status.exitstatus == 1 && reply.values_at("outcome", "refusal") == %w[rejected ceiling] && rows == [["active", 4]] &&
       standing.call.fetch("entries") == 2,
     "exit #{result.status.exitstatus}; #{reply.values_at('outcome', 'refusal').inspect}; placements #{rows.inspect}"]
  end

  holds "refused: a reload adding a permanent banip entry past the ceiling is applied in part" do
    generation = firewall_status(daemon).fetch("generation")
    write.call(2, 4, banip: [configured])
    result = reload.call
    stated = result.output.include?("standing ceiling reached: 2 of 2 entries; raise standing_ceiling")
    unchanged = firewall_status(daemon).fetch("generation") == generation && standing_lookup(daemon, configured).fetch("state") == "not_banned"
    write.call(2, 4)
    [result.status.exitstatus == 1 && stated && unchanged, "exit #{result.status.exitstatus}; refusal stated=#{stated}; nothing applied=#{unchanged}"]
  end

  holds "accepted: lowering the ceiling under the entries held removes none and refuses the next" do
    write.call(1, 4)
    require_success(reload.call, "lower the ceiling to 1")
    result = client.call("ban", refused, "--permanent", "--force")
    reply = JSON.parse(result.output)
    kept = hosts.call.include?(operator) && hosts.call.include?(fourth) && standing.call.values_at("entries", "ceiling") == [2, 1]
    [kept && reply.values_at("refusal", "standing_entries", "ceiling") == ["ceiling", 2, 1],
     "standing #{standing.call.values_at('entries', 'ceiling').inspect}; next #{reply.values_at('outcome', 'refusal').inspect}"]
  end

  holds "accepted: a ceiling raised by reload admits an entry exactly at it" do
    write.call(3, 4)
    require_success(reload.call, "raise the ceiling to 3")
    place_standing(daemon, refused)
    counts = nil
    wait_until(15, "the admitted entry to reach the raised ceiling") do
      counts = standing.call.values_at("entries", "ceiling")
      counts == [3, 3]
    end
    [counts == [3, 3] && hosts.call.include?(refused), "standing #{counts}"]
  end

  holds "accepted: the largest ceiling, 16,777,216, is applied by reload" do
    write.call(16_777_216, 4)
    require_success(reload.call, "set the largest ceiling")
    [standing.call.fetch("ceiling") == 16_777_216, "ceiling #{standing.call.fetch('ceiling')}"]
  end

  holds "refused: a ceiling one past the largest is applied by reload or passes the configuration test" do
    write.call(16_777_217, 4)
    result = reload.call
    reply = JSON.parse(result.output)
    output, diagnostic, status = Open3.capture3("timeout", "10", executable, "--test-config", "--config", config)
    kept = standing.call.fetch("ceiling") == 16_777_216
    write.call(16_777_216, 4)
    reasons = reply.fetch("reasons")
    [result.status.exitstatus == 1 && reply.fetch("outcome") == "rejected" && reasons.any? { |reason| reason.include?(bound) } &&
       kept && status.exitstatus == 2 && output.empty? && diagnostic.include?(bound),
     "reload exit #{result.status.exitstatus}; reasons #{reasons.inspect}; ceiling kept=#{kept}; --test-config exit #{status.exitstatus}: #{diagnostic.strip}"]
  end
end
