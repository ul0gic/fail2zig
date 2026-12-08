# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that exclusions bypass retry admission and that an address every jail ignores passes a standing entry covering it.
# Holds: Every jail uses only fixture addresses and enforces in a private network namespace.

require_relative "../proof"

Proof.run "CTL-034" do
  logs = scratch_dir "logs"
  rules = scratch_dir "rules"
  builtin_log = "#{logs}/auth.log"
  custom_log = "#{logs}/app.log"
  excluded_builtin = "192.0.2.46"
  excluded_custom = "192.0.2.47"
  [builtin_log, custom_log].each { |log| File.write log, "" }
  File.write "#{rules}/ignore", "#{excluded_custom}/32\n"
  File.write "#{rules}/app.json", JSON.generate(
    id: "login", source: "app", format: "template", template: "login failed for {peer:ip} user {user:word}",
    subject: "peer", conditions: [{ field: "user", text: "root" }]
  )
  socket, _, unit = isolated_file_daemon(<<~TOML, maxretry: 2)
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{builtin_log}"]
    ignoreip = ["#{excluded_builtin}"]
    [jails.app]
    filter = "app"
    source = "file"
    timestamp = "undated"
    logpath = ["#{custom_log}"]
    rule_files = ["#{rules}/app.json"]
    ignore_file = "#{rules}/ignore"
  TOML
  status = lambda do
    proof_json(fail2zig("--socket", socket, "--output", "json", "status"), "read retry pool")
  end
  tracked = -> { status.call.fetch("pool_tracked") }
  inventory = -> { isolated_nft_addresses(unit) }
  ssh = ->(peer) { "Failed password for root from #{peer} port 43210 ssh2\n" }
  app = ->(peer) { "login failed for #{peer} user root\n" }
  fixtures = [
    ["built-in", builtin_log, ssh, excluded_builtin, "192.0.2.48", "192.0.2.50"],
    ["custom", custom_log, app, excluded_custom, "192.0.2.49", "192.0.2.51"]
  ]

  fixtures.each do |name, log, line, _, peer, _|
    holds "accepted: #{name} jail tracks an eligible peer and enforces at threshold" do
      initial = tracked.call
      File.write log, line.call(peer), mode: "a"
      wait_until(12, "#{name} retry admission") { tracked.call == initial + 1 }
      present_below_threshold = inventory.call.include?(peer)
      File.write log, line.call(peer), mode: "a"
      wait_until(12, "#{name} threshold ban") { inventory.call.include?(peer) && tracked.call == initial }
      [!present_below_threshold, "peer #{peer} tracked after one failure and installed after two"]
    end
  end

  fixtures.each do |name, log, line, excluded, _, marker|
    holds "refused: #{name} exclusion consumes retry capacity or creates a ban" do
      initial = tracked.call
      before = inventory.call
      confirmed = status.call.fetch("total_bans")
      File.write log, line.call(excluded) + line.call(marker), mode: "a"
      wait_until(12, "#{name} progress marker tracked") { tracked.call >= initial + 1 }
      after_first = tracked.call
      before_threshold = inventory.call
      File.write log, line.call(excluded) * 2 + line.call(marker), mode: "a"
      wait_until(12, "#{name} progress marker confirmed") do
        sample = status.call
        inventory.call.include?(marker) && sample.fetch("total_bans") > confirmed && sample.fetch("pool_tracked") == initial
      end
      final = tracked.call
      installed = inventory.call
      [after_first == initial + 1 && before_threshold == before && final == initial && installed == (before + [marker]).sort,
       "tracked=#{initial}/#{after_first}/#{final}; kernel peers=#{installed.inspect}"]
    end
  end

  cover = firewall_fixture("nftables", name: "cover")
  base = File.read(cover.fetch(:config))
  everyone = "198.51.100.10"
  covered = "198.51.100.140"
  one_jail = "198.51.100.150"
  ignores = lambda do |short|
    File.write cover.fetch(:config), base.sub("[jails.live]\n", "[jails.live]\nignoreip = [\"#{everyone}\", \"198.51.100.128/25\"]\n")
                                         .sub("[jails.short]\n", "[jails.short]\nignoreip = #{JSON.generate(short)}\n")
  end
  # Why: The jails cover the first two addresses with different entries, a /32 against a /28 or a /25, and the third only in one jail.
  ignores.call(["198.51.100.0/28", covered])
  network = traffic_peer(cover, hosts: ["198.51.100.1/24"], peers: [everyone, covered, one_jail].map { |address| "#{address}/24" })
  reach = ->(source) { network.fetch(:reach).call(source, "198.51.100.1") }
  require_success(cover.fetch(:launch).call(cover.fetch(:unit)), "start the ignore cover fixture")
  place_standing(cover, "198.51.100.0/24", "198.51.100.20")

  holds "accepted: under a permanent range an address every jail ignores, by equal or wider entries, connects and looks up as ignored" do
    seen = [everyone, covered].map { |address| reach.call(address) }
    ignored = [everyone, covered].map { |address| standing_lookup(cover, address)["ignored"] }
    [seen == %w[open open] && ignored == [{ "source" => "config" }] * 2, "connects #{seen.inspect}; ignored #{ignored.inspect}"]
  end

  holds "refused: under a permanent range an address only one jail ignores connects" do
    seen = reach.call(one_jail)
    ignored = standing_lookup(cover, one_jail)["ignored"]
    [seen == "blocked" && ignored.nil?, "#{one_jail} #{seen}; ignored #{ignored.inspect}"]
  end

  holds "accepted: the live ignore slot holds the narrowest entry every jail covers and no entry only one jail holds" do
    kernel = standing_kernel(cover)
    slots = [kernel.fetch("ignore4_a"), kernel.fetch("ignore4_b")]
    live = slots.max_by(&:size)
    partial = %w[198.51.100.128/25 198.51.100.0/28] << one_jail
    [slots.min_by(&:size).empty? && live.include?(everyone) && live.include?(covered) && (live & partial).empty?, "live slot #{live.inspect}"]
  end

  holds "accepted: a reload that makes every jail ignore an address lets it connect within 60 s of the reply" do
    ignores.call(["198.51.100.0/28", covered, one_jail])
    require_success(cover.fetch(:client).call("reload"), "reload with the added ignore entry")
    replied = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    wait_until(60, "#{one_jail} let through after the reload") { reach.call(one_jail) == "open" }
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - replied
    ignored = standing_lookup(cover, one_jail)["ignored"]
    [took <= 60 && ignored == { "source" => "config" }, format("connects %.1f s after the reply (target 5 s); ignored %s", took, ignored.inspect)]
  end

  shared_custom = "198.51.100.60"
  shared_mixed = "198.51.100.80"
  builtin_only = "198.51.100.70"
  probe_exclusions = lambda do |fixture, live_custom:, live_ignore:, short_ignore:|
    configuration = File.read(fixture.fetch(:config))
    [["live", live_custom, live_ignore], ["short", true, short_ignore]].each do |name, custom, entries|
      section = "[jails.#{name}]\n"
      filter = custom ? "filter = \"app\"\nrule_files = [\"#{rules}/app.json\"]" : 'filter = "sshd"'
      configuration = configuration.sub(section + 'filter = "sshd"', "#{section}ignoreip = #{JSON.generate(entries)}\n#{filter}")
    end
    File.write fixture.fetch(:config), configuration
    peers = (live_ignore + short_ignore).uniq.map { |address| "#{address}/24" }
    network = traffic_peer(fixture, hosts: ["198.51.100.1/24"], peers: peers)
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start the exclusion fixture")
    place_standing(fixture, "198.51.100.0/24", "198.51.100.20")
    network.fetch(:reach)
  end
  ignore_slots = ->(fixture) { standing_kernel(fixture).values_at("ignore4_a", "ignore4_b") }

  holds "accepted: all custom jails publish their shared exclusion and allow it under the permanent range" do
    fixture = firewall_fixture("nftables", name: "all-custom")
    connect = probe_exclusions.call(fixture, live_custom: true, live_ignore: [shared_custom], short_ignore: [shared_custom])
    wait_until(15, "the custom jails' shared exclusion in the live slot") do
      slots = ignore_slots.call(fixture)
      slots.min_by(&:size).empty? && slots.flatten.count(shared_custom) == 1
    end
    seen = connect.call(shared_custom, "198.51.100.1")
    ignored = standing_lookup(fixture, shared_custom)["ignored"]
    [ignore_slots.call(fixture).flatten.count(shared_custom) == 1 && seen == "open" && ignored == { "source" => "config" },
     "shared exclusion appears once in the live slot; permanent range traffic=#{seen}; ignored=#{ignored.inspect}"]
  end

  holds "refused: a built-in-only exclusion is omitted from the mixed jail slot and the permanent range still blocks it" do
    fixture = firewall_fixture("nftables", name: "mixed")
    connect = probe_exclusions.call(fixture, live_custom: false, live_ignore: [builtin_only, shared_mixed], short_ignore: [shared_mixed])
    wait_until(15, "the mixed common exclusion to publish without the built-in-only address") do
      slots = ignore_slots.call(fixture)
      slots.min_by(&:size).empty? && slots.flatten.count(shared_mixed) == 1 && !slots.flatten.include?(builtin_only)
    end
    allowed = connect.call(shared_mixed, "198.51.100.1")
    seen = connect.call(builtin_only, "198.51.100.1")
    lookup = standing_lookup(fixture, builtin_only)
    [allowed == "open" && !ignore_slots.call(fixture).flatten.include?(builtin_only) && seen == "blocked" &&
       lookup.fetch("state") == "standing" && lookup["ignored"].nil?,
     "common address #{allowed}; built-in-only exclusion omitted; range state=#{lookup.fetch('state')}; traffic=#{seen}; ignored=#{lookup['ignored'].inspect}"]
  end
end
