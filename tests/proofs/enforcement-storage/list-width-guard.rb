# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a list entry wider than its family limit is refused by the loader and the daemon and that only its own flag admits it.
# Holds: Every list, entry and request stays in the proof's private namespace and scratch state; a refused load changes nothing.

require_relative "../proof"

Proof.run "CTL-132" do
  daemon = firewall_fixture("nftables", name: "width")
  config = daemon.fetch(:config)
  state = "#{File.dirname(config)}/state.sqlite"
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the width-guard fixture")
  dir = scratch_dir "lists"
  require_success(netns_command(daemon, "ip", "addr", "add", "100.64.0.5/32", "dev", "lo"), "add the host address the wide entries cover")
  members = -> { Integer(fixture_sql(state, "SELECT count(*) FROM membership;").strip) }
  ranges = -> { standing_kernel(daemon).values_at("ranges4_a", "ranges4_b", "ranges6_a", "ranges6_b").flatten.compact }
  write = lambda do |name, lines|
    path = "#{dir}/#{name}"
    File.write path, "#{lines.join("\n")}\n"
    path
  end
  load_file = ->(path, *flags, env: []) { list_cli(daemon, "blocklist", "load", path, "--name", "wide", *flags, env: env, seconds: 60) }
  prior = %w[203.0.113.20 203.0.113.21 2001:db8:e::5]
  stated = ->(reply, word) { reply.code == 409 && reply.outcome == "rejected" && reply.refusal == word }
  snapshot = -> { list_row(daemon, "wide").values_at("state", "entries", "sha256") + [list_entries(daemon, "wide")] }
  load_list(daemon, "wide", prior)
  edition = snapshot.call

  holds "accepted: the daemon reports the limits of 12 and 29 and the client reads them from it" do
    limits = list_rows(daemon).fetch("limits")
    [limits.values_at("min_prefix_v4", "min_prefix_v6", "chunk_entries", "lists", "name_bytes") == [12, 29, 512, 64, 32],
     "limits #{limits.inspect}"]
  end

  { "an IPv4 /12" => ["203.0.0.0/12", "edge4"], "an IPv6 /29" => ["2001:db8::/29", "edge6"] }.each do |label, (entry, name)|
    holds "accepted: #{label}, the widest entry its family allows" do
      result = list_cli(daemon, "blocklist", "load", write.call(name, ["203.0.113.1", entry]), "--name", name, seconds: 60)
      row = list_row(daemon, name)
      [result.status.exitstatus.zero? && row&.fetch("entries") == 2 && list_entries(daemon, name).include?(entry),
       "exit #{result.status.exitstatus}: #{result.output.lines.last.to_s.strip}; list holds #{row&.fetch('entries').inspect}"]
    end
  end

  {
    "an IPv4 /11, one past the limit" => [["203.0.0.0/11"], "line 1: 203.0.0.0/11", 12],
    "an IPv4 /8 on line 12" => [Array.new(11) { |i| "198.51.100.#{i + 1}" } + ["10.0.0.0/8"], "line 12: 10.0.0.0/8", 12],
    "an IPv4 /0" => [["0.0.0.0/0"], "line 1: 0.0.0.0/0", 12],
    "an IPv6 /28, one past the limit" => [["2001:db0::/28"], "line 1: 2001:db0::/28", 29],
    "an IPv6 /0" => [["::/0"], "line 1: ::/0", 29]
  }.each do |label, (lines, named, limit)|
    holds "refused: the loader reads #{label} and sends nothing" do
      before = [members.call, snapshot.call]
      result = load_file.call(write.call("wide.txt", lines))
      text = result.output
      [result.status.exitstatus == 1 && text.include?("Not loaded: #{named} is wider than a list entry may be (/#{limit})") &&
         text.include?("Use --allow-wide to load them anyway.") && [members.call, snapshot.call] == before,
       "exit #{result.status.exitstatus}: #{text.lines.first.to_s.strip}; previous edition and membership unchanged=#{[members.call, snapshot.call] == before}"]
    end
  end

  holds "refused: eleven wide entries are named up to eight, with the count of the rest, in the table and in the dry-run document" do
    wide = Array.new(11) { |i| "#{20 + i}.0.0.0/8" }
    path = write.call("eleven.txt", wide)
    table = load_file.call(path)
    named = wide.first(8).each_with_index.all? { |entry, i| table.output.include?("line #{i + 1}: #{entry}") }
    json_stdout, _json_stderr, json_status = Open3.capture3(
      "timeout", "60", "ip", "netns", "exec", daemon.fetch(:unit_prefix), executable,
      "--socket", fixture_socket(daemon), "--output", "json", "blocklist", "load", path, "--name", "wide", "--dry-run"
    )
    document = JSON.parse(json_stdout)
    hits = document.dig("width", "hits") || []
    [table.status.exitstatus == 1 && named && !table.output.include?(wide[8]) && table.output.include?("and 3 more entries") && json_status.exitstatus == 1 &&
       hits.size == 8 && hits.first.values_at("entry", "line") == [wide.first, 1] && document.dig("width", "total") == 11,
     "table exit #{table.status.exitstatus}, eight named=#{named}, '3 more'=#{table.output.include?('and 3 more entries')}; document hits #{hits.size} of #{document.dig('width', 'total').inspect}"]
  end

  holds "refused: --force alone loads a wide entry" do
    before = snapshot.call
    result = load_file.call(write.call("force.txt", ["10.0.0.0/8"]), "--force")
    [result.status.exitstatus == 1 && result.output.include?("is wider than a list entry may be (/12)") && snapshot.call == before,
     "exit #{result.status.exitstatus}: #{result.output.lines.first.to_s.strip}"]
  end

  # Why: A published replacement can still be releasing the previous edition's membership rows.
  holds "refused: the daemon takes a wide entry from a caller that is not the loader, and the previous edition stays" do
    before = [members.call, snapshot.call, ranges.call]
    raise "prior list changed before the refusal" unless before[1] == edition
    id = load_begin(daemon, "wide", 2).body.fetch("load_id")
    chunk = chunk_request(daemon, id, 0, ["203.0.113.50", "10.0.0.0/8"])
    commit = load_commit(daemon, id, 2)
    row = list_row(daemon, "wide")
    after = [members.call, snapshot.call, ranges.call]
    matches = before.zip(after).map { |expected, observed| expected == observed }
    [stated.call(chunk, "too_wide") && chunk.text.include?("10.0.0.0/8") && chunk.text.include?("/12") && chunk.body.values_at("chunk", "index") == [0, 1] && commit.code == 404 && commit.refusal == "no_load" &&
       row.dig("load", "state") == "failed" && row.dig("load", "refusal") == "too_wide" && after == before,
     "chunk #{chunk.code} #{chunk.refusal.inspect}, position=#{chunk.body.values_at('chunk', 'index').inspect}; commit #{commit.code} #{commit.refusal.inspect}; " \
     "load=#{row.dig('load', 'state').inspect}/#{row.dig('load', 'refusal').inspect}; members #{before.first} to #{after.first}, membership, edition and ranges unchanged=#{matches.inspect}"]
  end

  {
    "the host's own address" => ["100.64.0.0/10", [], "100.64.0.5"],
    "the SSH peer of the session" => ["198.0.0.0/8", ["SSH_CONNECTION=198.51.100.54 40000 203.0.113.99 22"], "198.51.100.54"]
  }.each do |label, (entry, env, covered)|
    holds "refused: --allow-wide alone loads a wide entry that covers #{label}, and with --force it is loaded" do
      path = write.call("covers.txt", [entry])
      before = snapshot.call
      alone = load_file.call(path, "--allow-wide", env: env)
      refused = alone.status.exitstatus == 1 && alone.output.include?("#{entry} covers") && alone.output.include?(covered) &&
                alone.output.include?("Use --force to load them anyway.") && !alone.output.include?("is wider than") && snapshot.call == before
      both = load_file.call(path, "--allow-wide", "--force", env: env)
      loaded = both.status.exitstatus.zero? && list_entries(daemon, "wide") == [entry]
      load_list(daemon, "wide", prior)
      [refused && loaded, "--allow-wide alone exit #{alone.status.exitstatus}: #{alone.output.lines.first.to_s.strip[0, 90]}; with --force exit #{both.status.exitstatus}, loaded=#{loaded}"]
    end
  end

  holds "accepted: --allow-wide loads an entry wider than the limit that covers nothing of the host, and it blocks" do
    result = load_file.call(write.call("allowed.txt", ["10.0.0.0/8", "203.0.113.30"]), "--allow-wide")
    row = list_row(daemon, "wide")
    held = list_entries(daemon, "wide")
    in_kernel = ranges.call.include?("10.0.0.0/8")
    found = standing_lookup(daemon, "10.9.9.9")
    load_list(daemon, "wide", prior)
    [result.status.exitstatus.zero? && held == list_order(["10.0.0.0/8", "203.0.113.30"]) && in_kernel && found.fetch("state") == "standing" && row.fetch("entries") == 2,
     "exit #{result.status.exitstatus}; list #{held.inspect}; kernel range present=#{in_kernel}; lookup of 10.9.9.9 #{found.fetch('state')}"]
  end

  {
    "an IPv4 /12" => ["203.0.0.0/12", true], "an IPv4 /11" => ["203.0.0.0/11", false], "an IPv6 /29" => ["2001:db8::/29", true],
    "an IPv6 /28" => ["2001:db0::/28", false], "an IPv4 /32 host" => ["203.0.113.60/32", true], "an IPv4 /0" => ["0.0.0.0/0", false],
    "an IPv6 /0" => ["::/0", false]
  }.each do |label, (entry, accepted)|
    holds "#{accepted ? 'accepted' : 'refused'}: the daemon takes #{label} in a load begun without --allow-wide" do
      id = load_begin(daemon, "edge", 1).body.fetch("load_id")
      chunk = chunk_request(daemon, id, 0, [entry])
      load_abort(daemon, id)
      [accepted ? chunk.code.zero? : stated.call(chunk, "too_wide"), "chunk #{chunk.code} #{chunk.refusal.inspect}"]
    end
  end

  holds "refused: allow_wide false and an absent allow_wide both keep the guard, and allow_wide true switches off that check alone" do
    explicit = load_begin(daemon, "edge", 1, allow_wide: false)
    first = chunk_request(daemon, explicit.body.fetch("load_id"), 0, ["10.0.0.0/8"])
    wide = load_begin(daemon, "edge", 2, allow_wide: true)
    id = wide.body.fetch("load_id")
    admitted = chunk_request(daemon, id, 0, ["10.0.0.0/8"])
    bits = chunk_request(daemon, id, 1, ["10.0.0.1/8"])
    dead = load_commit(daemon, id, 2)
    named = load_begin(daemon, "Not Valid", 1, allow_wide: true)
    [stated.call(first, "too_wide") && admitted.code.zero? && stated.call(bits, "bad_entry") && dead.refusal == "no_load" && named.code == 400,
     "allow_wide false: #{first.refusal.inspect}; true: wide entry #{admitted.code}, host bits #{bits.refusal.inspect}, bad name #{named.code}"]
  end
end
