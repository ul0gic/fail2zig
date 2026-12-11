# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks recorded admin outcomes, failed outcome writes and interrupted disable cleanup across restart.
# Holds: Only well-formed fixture mutations use the isolated administrative socket.

require "timeout"
require_relative "../proof"

Proof.run "CTL-117" do
  daemon = operator_fixture
  request = lambda do |id, body|
    json = JSON.generate(body).b
    frame = [8].pack("C") + id + [json.bytesize].pack("V") + json
    UNIXSocket.open(daemon.fetch(:socket)) do |socket|
      response = Timeout.timeout(7) do
        socket.write([frame.bytesize].pack("V") + frame)
        header = socket.read(4)
        raise "missing request response" unless header&.bytesize == 4

        length = header.unpack1("V")
        raise "invalid response frame length #{length}" unless length.between?(1, 1_048_576)

        body = socket.read(length)
        raise "incomplete response frame" unless body&.bytesize == length

        body
      end

      if response.getbyte(0).zero?
        [0, JSON.parse(response.byteslice(5..))]
      else
        [response.byteslice(1, 2).unpack1("v"), JSON.parse(response.byteslice(7..))]
      end
    end
  end
  initial = firewall_status(daemon)
  peer = "192.0.2.117"
  payload = { schema_version: 1, kind: "ban", jail: "live", address: peer, duration_s: 300,
              expected_generation: initial.fetch("generation"), expected_mutation_revision: initial.fetch("mutation_revision") }
  id = "\x11".b * 32
  recorded = nil
  holds "accepted: first admin request applies one owner" do
    code, recorded = request.call(id, payload)
    [code.zero? && recorded.fetch("outcome") == "applied" && recorded.fetch("request_id") == id.unpack1("H*") &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "applied once with the fixture request id"]
  end
  holds "refused: replay repeats a previously applied mutation" do
    before = firewall_status(daemon)
    code, replay = request.call(id, payload)
    after = firewall_status(daemon)
    [code.zero? && %w[request_id outcome mutation_revision].all? { |key| replay.fetch(key) == recorded.fetch(key) } &&
       %w[mutation_revision total_bans].all? { |key| after.fetch(key) == before.fetch(key) } &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "recorded outcome returned; ownership, history and revision unchanged"]
  end
  holds "refused: a fresh request uses a stale expected revision" do
    code, reply = request.call("\x12".b * 32, payload.merge(address: "192.0.2.118"))
    [code == 409 && reply.fetch("outcome") == "rejected" && firewall_peers(daemon) == [peer] &&
       firewall_owners(daemon) == [peer], "protocol status=#{code}; previous owner preserved"]
  end

  state = daemon.fetch(:state)
  jail = lambda do |name|
    rows = proof_json(daemon.fetch(:client).call("jails"), "read jail state")
    rows.find { |row| row.fetch("name") == name } || raise("missing fixture jail #{name}")
  end
  admin_payload = lambda do |kind, name, status|
    { schema_version: 1, kind: kind, jail: name, expected_generation: status.fetch("generation"),
      expected_mutation_revision: status.fetch("mutation_revision") }
  end
  same_outcome = lambda do |left, right|
    %w[outcome request_id mutation_revision].all? { |key| left.fetch(key) == right.fetch(key) }
  end

  holds "refused: an outcome-write failure applies or consumes the request" do
    request_id = "\x19".b * 32
    request_hex = request_id.unpack1("H*")
    before = firewall_status(daemon)
    pause = admin_payload.call("group_pause", "short", before)
    baseline = firewall_peers(daemon)
    raise "fixture jail is already paused" if jail.call("short").fetch("paused")

    fixture_sql(state, <<~SQL, readonly: false, context: "install outcome-write trigger")
      CREATE TRIGGER proof_fail_outcome BEFORE INSERT ON admin_requests
      WHEN NEW.request_id = X'#{request_hex}' BEGIN SELECT RAISE(FAIL, 'proof outcome write fault'); END;
    SQL
    installed = true
    code, uncertain = request.call(request_id, pause)
    unchanged = !jail.call("short").fetch("paused") && firewall_peers(daemon) == baseline &&
                firewall_status(daemon).fetch("mutation_revision") == before.fetch("mutation_revision")
    fixture_sql(state, "DROP TRIGGER proof_fail_outcome;", readonly: false, context: "remove outcome-write trigger")
    installed = false

    wait_until(12, "storage to accept requests again") { firewall_status(daemon).fetch("storage") == "healthy" }
    applied_code, applied = request.call(request_id, pause)
    revision = firewall_status(daemon).fetch("mutation_revision")
    replay_code, replay = request.call(request_id, pause)
    [code == 508 && uncertain.fetch("outcome") == "uncertain" && uncertain.fetch("request_id") == request_hex && unchanged &&
       applied_code.zero? && applied.fetch("outcome") == "applied" && jail.call("short").fetch("paused") &&
       replay_code.zero? && same_outcome.call(applied, replay) && firewall_status(daemon).fetch("mutation_revision") == revision &&
       firewall_peers(daemon) == baseline, "uncertain=#{code}; unchanged=#{unchanged}; retry=#{applied_code}; replay=#{replay_code}"]
  ensure
    fixture_sql(state, "DROP TRIGGER IF EXISTS proof_fail_outcome;", readonly: false) if installed
  end

  holds "accepted: a recorded partial disable survives restart and finishes under the same id" do
    added = (1..66).map { |number| "198.51.100.#{number}" }
    expected = (firewall_peers(daemon) + added).sort
    firewall_failures daemon.fetch(:live), added
    wait_until(20, "enough confirmed owners to release more than one page") do
      peers = firewall_peers(daemon)
      owners_match = firewall_owners_match?(daemon, expected)
      peers == expected && owners_match
    end
    # Why: Faulting the live jail's highest placement id leaves the earlier retire pages released and stops the last one.
    last_id = fixture_sql(state, "SELECT max(id) FROM placement WHERE placer=(SELECT id FROM placer WHERE kind=1 AND name='live');").strip
    raise "fixture has no final placement of the live jail" unless last_id.match?(/\A\d+\z/)

    fixture_sql(state, <<~SQL, readonly: false, context: "install late-release trigger")
      CREATE TRIGGER proof_fail_late_release BEFORE UPDATE OF state ON placement
      WHEN OLD.id=#{last_id} AND NEW.state=5
      BEGIN SELECT RAISE(FAIL, 'proof later disable page fault'); END;
    SQL
    installed = true
    request_id = "\x21".b * 32
    payload = admin_payload.call("group_disable", "live", firewall_status(daemon))
    code, partial = request.call(request_id, payload)
    partial_outcome = partial.fetch("outcome")
    puts "initial disable: code=#{code}; outcome=#{partial_outcome}"

    wait_until(15, "the first release to reach the kernel while a later page is blocked") do
      remaining = firewall_peers(daemon)
      !remaining.empty? && remaining.size < expected.size
    end
    remaining = firewall_peers(daemon)
    replay_code, replay = request.call(request_id, payload)
    replay_matches = same_outcome.call(partial, replay)
    replay_peers = firewall_peers(daemon)
    puts "replay before restart: code=#{replay_code}; recorded fields match=#{replay_matches}; " \
         "kernel count=#{remaining.size}->#{replay_peers.size}"
    stopped_fixture daemon
    fixture_sql(state, "DROP TRIGGER proof_fail_late_release;", readonly: false, context: "remove late-release trigger")
    installed = false

    restarted = "#{daemon.fetch(:unit_prefix)}-partial.service"
    require_success(daemon.fetch(:launch).call(restarted), "reopen the partially disabled jail")
    after_enabled = jail.call("live").fetch("enabled")
    puts "after restart: jail enabled=#{after_enabled}"

    pending_cleanup = final_peers = nil
    begin
      wait_until(20, "completion of the recorded disable and confirmed removal") do
        pending_cleanup = jail.call("live").fetch("disable_cleanup_pending")
        final_peers = firewall_peers(daemon)
        pending_cleanup == false && final_peers.empty?
      end
    ensure
      puts "cleanup pending=#{pending_cleanup.inspect}; kernel peers remaining=#{final_peers&.size.inspect}"
    end
    before_replay = firewall_status(daemon).fetch("mutation_revision")
    finish_code, completed = request.call(request_id, payload)
    final_code, final = request.call(request_id, payload)
    after_replay = firewall_status(daemon).fetch("mutation_revision")
    final_matches = same_outcome.call(completed, final)
    final_enabled = jail.call("live").fetch("enabled")
    kernel = firewall_peers(daemon)
    outcome = completed.fetch("outcome")
    same_id = completed.fetch("request_id") == request_id.unpack1("H*")
    checks = [code == 507, partial_outcome == "partial", replay_code == 507, replay_matches, replay_peers == remaining,
              after_enabled == false, finish_code.zero?, outcome == "applied", same_id, final_code.zero?, final_matches,
              final_enabled == false, before_replay == after_replay, kernel.empty?]
    [checks.all?, "completion code=#{finish_code}; outcome=#{outcome}; original ID=#{same_id}; " \
                  "final replay code=#{final_code}; recorded fields match=#{final_matches}; enabled=#{final_enabled}; " \
                  "mutation revision=#{before_replay}->#{after_replay}; kernel=#{kernel.inspect}"]
  ensure
    fixture_sql(state, "DROP TRIGGER IF EXISTS proof_fail_late_release;", readonly: false) if installed
  end
end
