#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks which confirmations recidive counts and how it recovers its place after interruption or a capacity wait.
# Holds: Each daemon enforces in a network namespace the proof creates and deletes; the host firewall and service are untouched.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-022" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-history-#{token}"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  log = "#{logs}/auth.log"
  attacker = "192.0.2.77"
  # Why: Under undated the sshd patterns see the whole line and are anchored at the message body, so the line carries no tag.
  failure = "Failed password for root from #{attacker} port 50022 ssh2\n"

  File.write log, ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    maxretry = 1
    findtime = 600
    bantime = 4
    logpath = ["#{log}"]
    [jails.recidive]
    filter = "recidive"
    source = "internal"
    maxretry = 3
    findtime = 600
    bantime = 600
  TOML

  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  generation = 0
  # Why: Each start uses a new transient unit, since systemd removes a transient unit once its process is killed.
  start = lambda do
    generation += 1
    unit = "f2z-proof-history-#{token}-#{generation}.service"
    start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH], network: "NetworkNamespacePath=/run/netns/#{netns}"
    unit
  end
  # Why: SIGKILL gives the daemon no chance to finish a transaction or advance a checkpoint, the interruption the control must survive.
  crash = ->(unit) { command "systemctl", "kill", "--signal=KILL", unit }
  banned_in = ->(jail) { fail2zig("--socket", socket, "list").output.lines.any? { |l| l.include?(attacker) && l.include?(jail) } }
  sshd_bans = -> { fail2zig("--socket", socket, "--output", "plain", "history", "--jail", "sshd").output.lines.count { |l| l.include?(attacker) } }
  ban_once = lambda do
    wait_until(30, "the previous sshd ban to expire") { !banned_in.call("sshd") }
    File.write log, failure, mode: "a"
  end

  unit = start.call
  ban_once.call
  wait_until(15, "the first sshd ban") { banned_in.call("sshd") }

  ban_once.call
  crash.call unit
  unit = start.call

  holds "accepted: a ban whose line was read just before a kill is confirmed after the restart" do
    wait_until(30, "the second sshd ban after the restart") { sshd_bans.call >= 2 }
    [true, "sshd history holds #{sshd_bans.call} bans of #{attacker}"]
  end

  ban_once.call
  wait_until(15, "the third sshd ban") { banned_in.call("sshd") }
  crash.call unit
  unit = start.call

  holds "accepted: recidive bans after the third confirmed ban although the daemon was killed while consuming history" do
    wait_until(30, "the recidive ban") { banned_in.call("recidive") }
    [true, "recidive banned #{attacker} after #{sshd_bans.call} sshd bans and two kills"]
  end

  holds "refused: a duplicate or lost sshd ban across the kills" do
    count = sshd_bans.call
    [count == 3, "sshd history holds #{count} bans of #{attacker}; expected 3"]
  end

  holds "accepted: the first event keeps its checkpoint while the second waits for storage and then resumes once" do
    fixture = firewall_fixture("nftables", name: "prefix")
    cfg = fixture.fetch(:config)
    dir = File.dirname(cfg)
    state = "#{dir}/fail2zig.sqlite"
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    raise "need the candidate's f2z-load-fixture at #{helper}" unless File.executable?(helper)
    available = require_success(command("df", "--output=avail", "-B1", dir), "check fixture space").lines.last
    raise "need two GiB free for the capacity fixture" if Integer(available) < 2 * 1024**3
    File.write cfg, File.read(cfg).sub("#{dir}/state.sqlite", state) + <<~TOML
      [jails.recidive]
      filter = "recidive"
      source = "internal"
      maxretry = 1
      findtime = 600
      bantime = 600
    TOML
    sql = ->(query) { fixture_sql(state, query).strip }
    sequence = -> { fixture_history_sequence(state) }
    # Why: Seed the saved file checkpoint and the owned kernel set before appending a stopped-state fixture.
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start prefix fixture")
    seed = "192.0.2.78"
    firewall_failures fixture.fetch(:live), [seed]
    wait_until(20, "both seed confirmations and a caught-up history checkpoint") do
      sequence.call == 2 && Integer(sql.call("SELECT head FROM confirmed_history_stream;")) == 2
    end
    placement = firewall_nft_peer_set(fixture, seed)
    stopped_fixture fixture
    require_success(command(helper, "attach", dir, "jail=live", "count=2", "address_start=1", "normalize=0", as: "fail2zig", seconds: 30),
                    "prepare two queued native confirmations")
    manifest = JSON.parse(File.read("#{dir}/fixture-attach.json")).fetch("attach")
    budget = manifest.fetch("intake_pages")
    initial = sequence.call
    events = sql.call(<<~SQL).lines.map { |line| line.strip.split("|") }
      SELECT s.sequence,lower(hex(e.event_id)),hex(d.subject)
      FROM confirmed_history_sequence s JOIN confirmed_effect_events e USING(event_id)
      JOIN retry_decision_details d ON d.jail=e.jail AND d.effect_decision_id=e.decision_id
      WHERE s.sequence>#{initial} AND e.jail='live' ORDER BY s.sequence;
    SQL
    raise "expected two distinct queued native confirmations: #{events.inspect}" unless
      manifest.fetch("history").fetch("backlog") == 2 && events.map(&:last).sort == %w[C6130001 C6130002] &&
      events.map { |r| Integer(r.first) } == [initial + 1, initial + 2]
    firewall_kernel fixture, "nft", "add", "element", *placement, "{ 198.19.0.1 timeout 10m, 198.19.0.2 timeout 10m }"

    # Why: The first event gets the last record reservation. Its new recidive owner increases owed pages before event two.
    target = budget.fetch("capacity") - budget.fetch("record") - budget.fetch("owed")
    used = -> { Integer(sql.call("SELECT page_count-freelist_count FROM pragma_page_count,pragma_freelist_count;")) }
    write = lambda do |statement|
      require_success(command("sqlite3", "-batch", "-bail", "-cmd", ".timeout 5000", state, statement, as: "fail2zig", seconds: 120), "size private capacity fixture")
    end
    raise "fixture needs 4 KiB pages" unless Integer(sql.call("PRAGMA page_size;")) == 4096
    write.call("PRAGMA journal_mode=DELETE; CREATE TABLE proof_room(x BLOB); INSERT INTO proof_room VALUES(zeroblob(8388608)); CREATE TABLE proof_fill(x BLOB);")
    # Why: An overflow page holds 4092 bytes. Leave the final page for a b-tree root and verify the SQLite footprint.
    while (remaining = target - used.call) > 1
      bytes = [remaining - 1, 16_384].min * 4092
      write.call("PRAGMA synchronous=OFF; INSERT INTO proof_fill VALUES(zeroblob(#{bytes}));")
    end
    write.call("CREATE TABLE proof_last_page(x);") if target - used.call == 1
    raise "fixture used #{used.call} pages, expected #{target}" unless used.call == target
    result = -> { sql.call("SELECT CAST(cursor AS TEXT),occurrence FROM source_cursors WHERE jail='recidive' AND source='confirmed-effects';") }
    counts = lambda do
      sql.call("SELECT hex(subject),decisions FROM retry_states WHERE jail='recidive' AND hex(subject) IN ('C6130001','C6130002') ORDER BY subject;").lines.map(&:strip)
    end
    first, second = events
    active = "#{fixture.fetch(:unit_prefix)}-capacity.service"
    require_success(fixture.fetch(:launch).call(active), "start with two queued events")
    wait_until(20, "the recidive jail to report StorageCapacity") do
      jails = proof_json(fixture.fetch(:client).call("jails"), "read recidive admission")
      jails.any? { |j| j.fetch("name") == "recidive" && j.fetch("cause") == "StorageCapacity" }
    end
    observations = [sequence.call, result.call, counts.call]
    expected = [Integer(first[0]), first.take(2).join("|"), ["#{first.last}|1"]]
    raise "under pressure: checkpoint/cursor/counts #{observations.inspect}, expected #{expected.inspect}" unless observations == expected

    write.call("PRAGMA secure_delete=OFF; DROP TABLE proof_room;")
    wait_until(25, "the second event to resume on the same daemon") do
      sequence.call >= Integer(second[0]) && result.call == second.take(2).join("|") && counts.call == %w[C6130001|1 C6130002|1]
    end
    [true, "recidive waited at sequence #{first.first}, resumed through #{second.first}, and counted each distinct subject once"]
  end

  [0, 1].each do |limit|
    holds "accepted: one native detection counts once with history_max_matches=#{limit}" do
      f = firewall_fixture("nftables", name: "origins-#{limit}")
      cfg = f.fetch(:config)
      state = "#{File.dirname(cfg)}/state.sqlite"
      peer, manual, configured, log_only = %w[192.0.2.87 192.0.2.88 192.0.2.89 192.0.2.90]
      config = File.read(cfg).sub("[global]\n", "[global]\nhistory_max_matches = #{limit}\n")
                             .sub("[jails.live]\n", "[jails.live]\nbanip = [\"#{configured}\"]\n")
                             .sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
      File.write(cfg, config + <<~TOML)

        [jails.recidive]
        filter = "recidive"
        source = "internal"
        maxretry = 1
        bantime = "1h"
        history_max_matches = 0
      TOML
      require_success(f.fetch(:launch).call(f.fetch(:unit)), "start private recurrence fixture")
      client = f.fetch(:client)
      require_success(client.call("ban", manual, "--jail", "live"), "install manual ban")
      firewall_failures(f.fetch(:short), [log_only])
      firewall_failures(f.fetch(:live), [peer])
      history = -> { proof_json(client.call("history", "--limit", "16", "--details"), "read confirmed history").fetch("items") }
      sql = ->(query) { fixture_sql(state, query).strip }
      expected_origins = { peer => "detection", manual => "manual", configured => "config" }
      evidence = {}
      wait_until(20, "all three origins in history and the kernel, plus the log-only source cursor") do
        evidence = history.call.select { |event| event.fetch("jail") == "live" }.to_h { |event| [event.fetch("scope").fetch("address"), event] }
        evidence.keys.sort == expected_origins.keys.sort && firewall_peers(f) == expected_origins.keys.sort &&
          sql.call("SELECT count(*) FROM retry_decisions d JOIN source_cursors c USING(jail,source,occurrence) WHERE d.jail='short' AND d.subject=x'C000025A' AND d.enforce=0;") == "1"
      end
      source = evidence.fetch(peer)
      # Why: Once history covers recidive's own confirmation, the internal source must still point to the original file ban.
      own = nil
      wait_until(20, "the history checkpoint to cover the confirmed events") do
        events = history.call
        own = events.find { |event| event.fetch("jail") == "recidive" && event.fetch("scope").fetch("address") == peer }
        (!source.fetch("native_retry") || own) && fixture_history_sequence(state) >= events.map { |event| event.fetch("sequence") }.max
      end
      decisions = sql.call("SELECT hex(subject),decisions FROM retry_states WHERE jail='recidive' ORDER BY subject;")
      cursor = sql.call("SELECT occurrence FROM source_cursors WHERE jail='recidive' AND source='confirmed-effects';")
      expected_text = limit.zero? ? [] : ["Failed password for root from #{peer} port 43210 ssh2"]
      actual = evidence.transform_values { |event| [event.fetch("origin"), event.fetch("native_retry")] }
      expected = expected_origins.to_h { |address, origin| [address, [origin, address == peer]] }
      [actual == expected && source.fetch("matches") == expected_text && own&.fetch("native_retry") && own.fetch("matches").empty? &&
       decisions == "C0000257|1" && cursor == source.fetch("event_id_hex"),
       "origins and native flags=#{actual.inspect}, source matches=#{source.fetch('matches').length}, own event=#{!own.nil?}, recidive rows=#{decisions.inspect}, cursor matches source=#{cursor == source.fetch('event_id_hex')}"]
    end
  end
end
