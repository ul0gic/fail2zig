# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks list staging, refusals and uninterrupted traffic protection through a committed replacement's recovery.
# Holds: Every administrative request and traffic probe reaches only the proof's private daemon and network.

require_relative "../proof"

Proof.run "CTL-125" do
  daemon = firewall_fixture("nftables", name: "load-session")
  config = daemon.fetch(:config)
  state = "#{File.dirname(config)}/state.sqlite"
  unit = daemon.fetch(:unit)
  ceiling = 1000
  File.write config, File.read(config).sub("[global]\n", "[global]\nstanding_ceiling = #{ceiling}\n")
  require_success(daemon.fetch(:launch).call(unit), "start the load-session fixture")
  members = -> { Integer(fixture_sql(state, "SELECT count(*) FROM membership;").strip) }
  membership = lambda do |id|
    sql = "SELECT count(*) FILTER (WHERE placement=#{Integer(id)}), count(*) FROM membership;"
    fixture_sql(state, sql).strip.split("|").map { |count| Integer(count) }
  end
  # Why: Abandonment closes the load immediately, but worker turns reclaim its accepted chunks after the reply.
  wait_retired = lambda do |id, before, accepted|
    first = nil
    wait_until(15, "load #{id} to release #{accepted} staged entries and leave #{before} members") do
      staged, total = membership.call(id)
      first ||= staged
      unless staged.between?(0, accepted) && total == before + staged
        raise "load #{id} holds #{staged} of #{accepted} accepted entries, #{total} total, expected #{before} other members"
      end
      staged.zero?
    end
    first
  end
  kernel = -> { standing_kernel(daemon) }
  names = -> { list_rows(daemon).fetch("items").map { |row| row.fetch("name") }.sort }
  hosts = ->(base, count) { Array.new(count) { |i| "#{base}.#{i / 254 + 1}.#{i % 254 + 1}" } }
  alpha = %w[203.0.113.5 203.0.113.6 203.0.113.7 203.0.113.8 2001:db8:a::1 2001:db8:a::2 198.51.100.0/28 198.51.100.64/26 2001:db8:b::/48 2001:db8:c::/64]
  ended = lambda do |name, word|
    row = list_row(daemon, name)
    row && row.dig("load", "state") == "failed" && row.dig("load", "refusal") == word
  end
  open_load = lambda do |name, count, entries: []|
    began = load_begin(daemon, name, count, entries: entries)
    raise "begin of #{name}: #{began.code} #{began.text}" unless began.code.zero?

    began.body.fetch("load_id")
  end
  stated = ->(reply, code, outcome, word) { reply.code == code && reply.outcome == outcome && reply.refusal == word }

  holds "accepted: a complete load of three chunks is in force nowhere until its commit and then every entry is" do
    before = members.call
    id = open_load.call("alpha", alpha.size, entries: alpha)
    received = alpha.each_slice(4).with_index.map { |slice, index| chunk_request(daemon, id, index, slice) }
    echoed = received.map { |reply| reply.code.zero? ? reply.body.values_at("load_id", "chunk", "received") : reply.text }
    staged = kernel.call.values.flatten.none? { |element| alpha.include?(element) }
    loading = list_row(daemon, "alpha")
    committed = load_commit(daemon, id, alpha.size)
    wait_list(daemon, "alpha", id)
    row = list_row(daemon, "alpha")
    held = kernel.call
    in_kernel = alpha.first(4).all? { |entry| held.fetch("hosts4", []).include?(entry) } &&
                alpha[4, 2].all? { |entry| held.fetch("hosts6", []).include?(entry) } &&
                alpha[6, 2].all? { |entry| (held.fetch("ranges4_a", []) + held.fetch("ranges4_b", [])).include?(entry) } &&
                alpha[8, 2].all? { |entry| (held.fetch("ranges6_a", []) + held.fetch("ranges6_b", [])).include?(entry) }
    entries = list_entries(daemon, "alpha")
    [echoed == [[id, 0, 4], [id, 1, 8], [id, 2, 10]] && staged && loading&.dig("load", "state") == "loading" && loading["state"] == "none" &&
       committed.pending? && committed.body.values_at("list", "load_id").last == id &&
       row.values_at("state", "entries") == ["loaded", 10] && in_kernel && entries == list_order(alpha) && members.call == before + 10,
     "chunks answered #{echoed.inspect}; kernel held none before the commit=#{staged}; commit #{committed.outcome}; row #{row.values_at('state', 'entries').inspect}; " \
     "entries in the daemon's order=#{entries == list_order(alpha)}; in kernel=#{in_kernel}; membership rows #{before} -> #{members.call}"]
  end

  holds "accepted: a committed replacement survives a restart and keeps its shared address blocked" do
    host = "192.0.2.1"
    shared, old_only, new_only = %w[192.0.2.91 192.0.2.92 192.0.2.93]
    network = traffic_peer(daemon, hosts: ["#{host}/24"], peers: [shared, old_only, new_only].map { |address| "#{address}/24" })
    traffic = -> { [shared, old_only, new_only].map { |address| network.fetch(:reach).call(address, host) } }
    before = members.call
    load_list(daemon, "replacing", [shared, old_only])
    prior = traffic.call
    replacement = [shared, new_only, *hosts.call("198.18", 512)]
    input = File.join(scratch_dir("replacement"), "list.txt")
    File.write input, replacement.join("\n") + "\n"
    stopped_fixture daemon, unit
    unit = "#{daemon.fetch(:unit_prefix)}-commit.service"
    require_success(daemon.fetch(:launch).call(unit, binary: diag_executable, environment: ["F2Z_DIAG_STOP_AT=load_committed"]),
                    "start the replacement crash fixture")
    samples = probe_series(network, shared, host)
    background "ip", "netns", "exec", daemon.fetch(:unit_prefix), executable, "--socket", fixture_socket(daemon),
               "blocklist", "load", input, "--name", "replacing", out: File::NULL, err: File::NULL
    pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read the daemon PID"))
    wait_until(15, "the daemon to stop after replacement commit") do
      pid.positive? && File.read("/proc/#{pid}/stat").rpartition(")").last.split.first == "T"
    end
    require_success(command("systemctl", "kill", "--signal=SIGKILL", unit), "kill the daemon after replacement commit")
    wait_until(10, "the interrupted replacement unit to end") { !command("systemctl", "is-active", "--quiet", unit).success? }
    unit = "#{daemon.fetch(:unit_prefix)}-recovered.service"
    require_success(daemon.fetch(:launch).call(unit), "restart after replacement commit")
    wait_until(30, "the complete replacement to publish") do
      row = list_row(daemon, "replacing")
      row&.values_at("state", "entries", "load") == ["loaded", replacement.size, nil]
    end
    wait_until(15, "the old-only entry to leave the kernel") { !kernel.call.fetch("hosts4").include?(old_only) }
    outcomes = samples.call
    current = traffic.call
    recovered = list_entries(daemon, "replacing") == list_order(replacement) && (replacement - kernel.call.fetch("hosts4")).empty?
    removal = admin_request(daemon, "blocklist_remove", name: "replacing")
    wait_until(15, "the fixture list to leave the kernel and store") do
      (kernel.call.fetch("hosts4") & [shared, new_only]).empty? && members.call == before
    end
    [recovered && prior == %w[blocked blocked open] && outcomes.all? { |outcome| outcome == "blocked" } &&
       current == %w[blocked open blocked] && removal.pending? && traffic.call == %w[open open open],
     "#{replacement.size} replacement entries recovered=#{recovered}; shared address blocked in #{outcomes.count('blocked')} of #{outcomes.size} samples; " \
     "before #{prior.join(' ')}; after #{current.join(' ')}"]
  end

  holds "refused: a second load or a removal while one load is open, though the first loader's connection closed" do
    first = open_load.call("beta", 2)
    second = load_begin(daemon, "gamma", 2)
    removal = admin_request(daemon, "blocklist_remove", name: "alpha")
    planned = query_request(daemon, "blocklist_plan", name: "gamma", hosts_v4: 2, nets_v4: 0, hosts_v6: 0, nets_v6: 0)
    load_abort(daemon, first)
    third = open_load.call("gamma", 2)
    load_abort(daemon, third)
    [stated.call(second, 409, "rejected", "load_running") && stated.call(removal, 409, "rejected", "load_running") &&
       planned.body.is_a?(Hash) && planned.body["refusal"] == "load_running" && list_row(daemon, "alpha").fetch("entries") == 10,
     "begin #{second.code} #{second.refusal}; remove #{removal.code} #{removal.refusal}; plan refusal #{planned.body['refusal'].inspect}; alpha kept 10 entries"]
  end

  {
    "one past the ceiling" => ["huge", 991, "ceiling"],
    "far past the ceiling" => ["huge", 16_777_216, "ceiling"],
    "a replacement counted out of the ceiling and then one past it" => ["alpha", ceiling + 1, "ceiling"],
    "no entries declared" => ["huge", 0, "empty"]
  }.each do |label, (name, count, word)|
    holds "refused: a load that declares #{label}" do
      before = [members.call, names.call]
      reply = load_begin(daemon, name, count)
      untouched = [members.call, names.call] == before && list_row(daemon, "huge").nil?
      [stated.call(reply, 409, "rejected", word) && untouched, "begin #{reply.code} #{reply.refusal.inspect}; no row written and no load opened=#{untouched}"]
    end
  end

  {
    "exactly at the ceiling" => ["huge", ceiling - 10],
    "a replacement of alpha counted out of the ceiling" => ["alpha", ceiling],
    "the longest name, 32 bytes" => ["a" * 32, 1],
    "a name with every punctuation mark the rule allows" => ["a.b_c-d", 1],
    "a name of one digit" => ["9", 1]
  }.each do |label, (name, count)|
    holds "accepted: a load that declares #{label}" do
      reply = load_begin(daemon, name, count)
      id = reply.body["load_id"] if reply.code.zero?
      load_abort(daemon, id) if id
      [reply.code.zero? && id.is_a?(Integer), "begin #{reply.code}; load #{id.inspect}"]
    end
  end

  ["", "a" * 33, "Alpha", "-lead", ".lead", "_lead", "a b", "a/b", "a\nb", "..", "café"].each do |name|
    holds "refused: a load named #{name.inspect}" do
      before = names.call
      reply = load_begin(daemon, name, 1)
      [reply.code == 400 && names.call == before, "begin #{reply.code}; list names unchanged=#{names.call == before}"]
    end
  end

  holds "refused: a chunk out of order leaves the load open, and the one before it is answered again and not applied twice" do
    entries = hosts.call("198.19", 6)
    id = open_load.call("order", 6, entries: entries)
    early = chunk_request(daemon, id, 1, entries[3, 3])
    open_still = list_row(daemon, "order")&.dig("load", "state") == "loading"
    first = chunk_request(daemon, id, 0, entries[0, 3])
    again = chunk_request(daemon, id, 0, entries[0, 3])
    skipped = chunk_request(daemon, id, 2, entries[3, 3])
    second = chunk_request(daemon, id, 1, entries[3, 3])
    committed = load_commit(daemon, id, 6)
    wait_list(daemon, "order", id)
    row = list_row(daemon, "order")
    [stated.call(early, 409, "rejected", "chunk_order") && open_still && first.body["received"] == 3 && again.code.zero? && again.body["received"] == 3 &&
       stated.call(skipped, 409, "rejected", "chunk_order") && second.body["received"] == 6 && committed.pending? && row.fetch("entries") == 6,
     "chunk 1 first #{early.refusal}; chunk 0 sent twice received #{first.body['received']} then #{again.body['received']}; chunk 2 early #{skipped.refusal}; " \
     "list holds #{row.fetch('entries')} entries"]
  end

  holds "refused: a chunk of 513 entries or past 16 KiB is a 400 and leaves the load open" do
    before = members.call
    id = open_load.call("sized", 600)
    many = chunk_request(daemon, id, 0, hosts.call("198.20", 513))
    heavy = chunk_request(daemon, id, 0, Array.new(400) { |i| format("2001:0db8:0000:0000:0000:0000:0000:%04x", i) })
    open_still = list_row(daemon, "sized")&.dig("load", "state") == "loading"
    exact = chunk_request(daemon, id, 0, hosts.call("198.20", 512))
    received = membership.call(id).first
    aborted = load_abort(daemon, id)
    wait_retired.call(id, before, 512)
    [many.code == 400 && heavy.code == 400 && open_still && exact.code.zero? && exact.body["received"] == 512 &&
       received == 512 && aborted.code.zero? && aborted.body["changed"] == true,
     "513 entries #{many.code}; 400 long entries #{heavy.code}; load open=#{open_still}; #{received} staged and reclaimed; membership back to #{before}"]
  end

  published = lambda do
    row = list_row(daemon, "alpha")
    unless row.values_at("state", "entries") == ["loaded", alpha.size]
      raise "expected alpha with #{alpha.size} entries, got #{row.values_at('state', 'entries').inspect}"
    end
    [row.fetch("load_id"), kernel.call.fetch("hosts4")]
  end
  {
    "a chunk that takes the total past the count declared" => [4, nil],
    "a commit that claims more entries than were received" => [3, 4],
    "a commit that claims the declared count after fewer entries arrived" => [2, 3]
  }.each do |label, (sent, claimed)|
    holds "refused: #{label}" do
      before = members.call
      baseline = published.call
      entries = hosts.call("198.21", sent)
      id = open_load.call("mismatch", 3, entries: entries)
      reply = chunk_request(daemon, id, 0, entries)
      if claimed
        counts = membership.call(id)
        unless reply.code.zero? && reply.body.values_at("load_id", "chunk", "received") == [id, 0, sent] && counts == [sent, before + sent]
          raise "load #{id} expected #{sent} staged entries, got #{reply.code} #{reply.text}, membership #{counts.inspect}"
        end
        reply = load_commit(daemon, id, claimed)
      end
      follow = chunk_request(daemon, id, 1, ["198.21.9.9"])
      row = list_row(daemon, "mismatch")
      terminal = [row.fetch("state"), row.dig("load", "state"), row.dig("load", "refusal")]
      current = published.call
      observed = "load #{id} sent #{sent}, claimed #{claimed.inspect}, reply #{reply.code} #{reply.outcome} #{reply.refusal}, " \
                 "next chunk #{follow.code} #{follow.outcome} #{follow.refusal}, row #{terminal.inspect}, published state unchanged=#{current == baseline}"
      unless stated.call(reply, 409, "rejected", "count_mismatch") && stated.call(follow, 404, "absent", "no_load") &&
             terminal == %w[none failed count_mismatch] && current == baseline
        raise observed
      end
      first = wait_retired.call(id, before, claimed ? sent : 0)
      kept = published.call == baseline
      [kept, "#{observed}, staged #{first} -> 0, total #{before}, alpha #{alpha.size}, unchanged after cleanup=#{kept}"]
    end
  end

  {
    "host bits set" => "192.0.2.5/24", "an octet past 255" => "10.0.0.300", "a hostname" => "example.com", "an empty entry" => "",
    "a range with no prefix" => "192.0.2.0/", "a prefix past 32" => "192.0.2.0/33", "a prefix past 128" => "2001:db8::/129",
    "an a-b range" => "192.0.2.1-192.0.2.9", "an address with a port" => "192.0.2.1:22"
  }.each do |label, bad|
    holds "refused: a chunk holding #{label} aborts the whole load" do
      before = [members.call, list_row(daemon, "alpha").fetch("entries")]
      id = open_load.call("badentry", 2)
      reply = chunk_request(daemon, id, 0, ["203.0.113.1", bad])
      follow = load_commit(daemon, id, 2)
      done = stated.call(reply, 409, "rejected", "bad_entry") && stated.call(follow, 404, "absent", "no_load") && ended.call("badentry", "bad_entry")
      [done && [members.call, list_row(daemon, "alpha").fetch("entries")] == before,
       "chunk #{reply.code} #{reply.refusal.inspect}; commit after it #{follow.code} #{follow.refusal.inspect}; nothing staged remains=#{members.call == before.first}"]
    end
  end

  holds "refused: a chunk, a commit or an abort of a load that is not open" do
    id = open_load.call("closed", 1)
    load_abort(daemon, id)
    dead = [chunk_request(daemon, id, 0, ["203.0.113.2"]), load_commit(daemon, id, 1), chunk_request(daemon, 987_654, 0, ["203.0.113.2"]), load_commit(daemon, 987_654, 1)]
    again = load_abort(daemon, id)
    unknown = load_abort(daemon, 987_654)
    [dead.all? { |reply| stated.call(reply, 404, "absent", "no_load") } && [again, unknown].all? { |reply| reply.code.zero? && reply.outcome == "applied" && reply.body["changed"] == false },
     "chunk and commit #{dead.map { |reply| [reply.code, reply.refusal] }.inspect}; abort of a dead load applied unchanged=#{again.body['changed'] == false}"]
  end

  holds "accepted: a load idle for 60 s is abandoned, and until then it holds the one slot" do
    entries = hosts.call("198.22", 4)
    before = members.call
    baseline = published.call
    id = open_load.call("idle", 4, entries: entries)
    sent = chunk_request(daemon, id, 0, entries.first(2))
    began = Time.now.to_r
    raise "idle load #{id} did not stage two entries" unless sent.code.zero? && membership.call(id) == [2, before + 2]

    sleep 30
    blocked = load_begin(daemon, "other", 1)
    row = nil
    wait_until(75, "the idle load to be abandoned") do
      row = list_row(daemon, "idle")
      row&.dig("load", "state") == "failed"
    end
    idle_s = Rational(row.dig("load", "ended_us"), 1_000_000) - began
    late = chunk_request(daemon, id, 1, entries.last(2))
    free = load_begin(daemon, "other", 1)
    load_abort(daemon, free.body["load_id"]) if free.code.zero?
    logged = journal(unit).include?("list idle: load not completed (idle)")
    kept = row.fetch("state") == "none" && published.call == baseline
    first = wait_retired.call(id, before, 2)
    [stated.call(blocked, 409, "rejected", "load_running") && row.dig("load", "refusal") == "idle" && idle_s.between?(59, 62) &&
       stated.call(late, 404, "absent", "no_load") && free.code.zero? && logged && kept && published.call == baseline,
     "second load at 30 s #{blocked.refusal.inspect}; abandoned #{idle_s.to_f.round(2)} s after its last chunk (accepted 59 to 62); late chunk #{late.refusal.inspect}; " \
     "slot free=#{free.code.zero?}, journal line=#{logged}, unpublished=#{kept}, staged #{first} -> 0, total #{before}"]
  end

  stopped_fixture(daemon, unit)
  require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-second.service"), "restart the load-session fixture")

  holds "refused: a 65th list is begun, and a replacement of a held name is not a new list" do
    held = names.call.count { |name| list_row(daemon, name).fetch("state") == "loaded" }
    (1..(64 - held)).each { |index| load_list(daemon, format("l%02d", index), ["198.23.#{index}.1"]) }
    rows = list_rows(daemon)
    full = rows.fetch("items").count { |row| row.fetch("state") == "loaded" }
    over = load_begin(daemon, "l99", 1)
    planned = query_request(daemon, "blocklist_plan", name: "l99", hosts_v4: 1, nets_v4: 0, hosts_v6: 0, nets_v6: 0)
    replace = load_begin(daemon, "l01", 1)
    load_abort(daemon, replace.body["load_id"]) if replace.code.zero?
    [full == 64 && rows.dig("limits", "lists") == 64 && stated.call(over, 409, "rejected", "list_limit") && planned.body["refusal"] == "list_limit" && replace.code.zero?,
     "lists held #{full}; 65th begin #{over.code} #{over.refusal.inspect}; plan refusal #{planned.body['refusal'].inspect}; replacing l01 begins=#{replace.code.zero?}"]
  end
end
