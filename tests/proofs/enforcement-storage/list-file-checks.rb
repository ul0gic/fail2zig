# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that the loader reads a list file as one grammar and refuses every bad file before it sends the daemon a single entry.
# Holds: Every file, list and daemon lives in the proof's private scratch folder, namespace and state; a refused file leaves no list row.

require_relative "../proof"

Proof.run "CTL-126" do
  daemon = firewall_fixture("nftables", name: "file-checks")
  config = daemon.fetch(:config)
  state = "#{File.dirname(config)}/state.sqlite"
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the file-check fixture")
  dir = scratch_dir "lists"
  members = -> { Integer(fixture_sql(state, "SELECT count(*) FROM membership;").strip) }
  load_file = ->(path, name, *flags) { list_cli(daemon, "blocklist", "load", path, "--name", name, *flags, seconds: 60) }
  entries = %w[203.0.113.4 203.0.113.5 2001:db8::7 198.51.100.0/28 2001:db8:d::/48 203.0.113.64/26]
  write = lambda do |name, text|
    path = "#{dir}/#{name}"
    File.binwrite path, text
    path
  end

  {
    "lines with comments, blank lines, CRLF, quotes, a trailing comment, a CSV column and a byte-order mark" => [
      "lines.txt", "\xEF\xBB\xBF# a list\r\n\r\n203.0.113.4\r\n; note\r\n\"203.0.113.5\"\r\n2001:db8::7 # seven\r\n198.51.100.0/28,XX\r\n2001:db8:d::/48\r\n203.0.113.64/26\r\n", []
    ],
    "a CSV file whose first line is a header, with --header" => ["list.csv", "ip,country\n#{entries.map { |entry| "#{entry},ZZ" }.join("\n")}\n", ["--header"]],
    "a JSON array of strings" => ["list.json", "[\n#{entries.map { |entry| "  \"#{entry}\"" }.join(",\n")}\n]\n", []],
    "a line of exactly 4,096 bytes" => ["longest.txt", "#{entries.first} ##{'x' * (4_096 - entries.first.size - 2)}\n#{entries.drop(1).join("\n")}\n", []],
    "repeated entries, each counted once" => ["dupes.txt", "#{(entries + entries.first(3)).join("\n")}\n", []]
  }.each_with_index do |(label, (file, text, flags)), index|
    holds "accepted: #{label}" do
      name = "format#{index}"
      result = load_file.call(write.call(file, text), name, *flags)
      row = list_row(daemon, name)
      listed = row && list_entries(daemon, name)
      [result.status.exitstatus.zero? && row&.fetch("state") == "loaded" && listed == list_order(entries) && row.fetch("entries") == entries.size,
       "exit #{result.status.exitstatus}: #{result.output.lines.last.to_s.strip}; list holds #{row&.fetch('entries').inspect} entries in the daemon's order=#{listed == list_order(entries)}"]
    end
  end

  holds "accepted: a link to a regular file is followed, and --dry-run reads the file and sends nothing" do
    path = write.call("target.txt", "#{entries.join("\n")}\n")
    File.symlink path, "#{dir}/link.txt"
    before = [members.call, list_rows(daemon).fetch("items").size]
    dry = load_file.call(path, "dry", "--dry-run")
    linked = load_file.call("#{dir}/link.txt", "linked")
    [dry.status.exitstatus.zero? && dry.output.include?("Dry run: nothing was loaded.") && list_row(daemon, "dry").nil? &&
       linked.status.exitstatus.zero? && list_row(daemon, "linked")&.fetch("entries") == entries.size && before.first == members.call - entries.size,
     "dry run exit #{dry.status.exitstatus}, no row=#{list_row(daemon, 'dry').nil?}; link exit #{linked.status.exitstatus}"]
  end

  long = "203.0.113.9 ##{'x' * 4_084}"
  fifo = "#{dir}/pipe.txt"
  File.mkfifo fifo
  Dir.mkdir "#{dir}/folder"
  {
    "a bad line 7" => ["#{entries.join("\n")}\n10.0.0.300\n", [], 1, "Not loaded: line 7 is not an address or a range: \"10.0.0.300\""],
    "host bits set on line 3" => ["203.0.113.4\n203.0.113.5\n192.0.2.77/24\n", [], 1, "line 3: 192.0.2.77/24 has host bits set; write 192.0.2.0/24"],
    "a hostname" => ["203.0.113.4\nexample.com\n", [], 1, "line 2 is not an address or a range"],
    "an a-b range" => ["203.0.113.1-203.0.113.9\n", [], 1, "line 1 is not an address or a range"],
    "a CSV header without --header" => ["ip,country\n203.0.113.1,US\n", [], 1,
                                        "line 1 is not an address or a range: \"ip,country\"; pass --header if the first line is a header"],
    "a line of 4,097 bytes" => ["203.0.113.4\n#{long}\n", [], 1, "line 2 is longer than 4,096 bytes"],
    "a file beginning with a JSON object" => ["{\"203.0.113.1\": 1}\n", [], 1, "line 1"],
    "a JSON array holding a number" => ["[\"203.0.113.1\", 5]\n", [], 1, "a JSON list must be one array of strings"],
    "text after a JSON array" => ["[\"203.0.113.1\"]\nstray\n", [], 1, "line 2"],
    "a JSON file with --header" => ["[\"203.0.113.1\"]\n", ["--header"], 2, "error: --header applies to a file of lines, and this file is JSON"],
    "a file with no entry" => ["# nothing\n\n; here\n", [], 1, "Not loaded: the file holds no entry. To remove a list: fail2zig blocklist remove"],
    "a directory" => [nil, [], 1, "is not a regular file.", "#{dir}/folder"],
    "a named pipe, without blocking" => [nil, [], 1, "is not a regular file.", fifo],
    "a missing file" => [nil, [], 1, "error: cannot open #{dir}/missing.txt", "#{dir}/missing.txt"]
  }.each_with_index do |(label, (text, flags, status, message, given)), index|
    holds "refused: #{label}" do
      path = given || write.call("bad#{index}.txt", text)
      before = members.call
      result = load_file.call(path, "refused", *flags)
      sent = list_row(daemon, "refused")
      [result.status.exitstatus == status && result.output.include?(message) && sent.nil? && members.call == before,
       "exit #{result.status.exitstatus}: #{result.output.lines.first.to_s.strip[0, 110]}; list row #{sent ? 'written' : 'absent'}; membership rows unchanged=#{members.call == before}"]
    end
  end

  holds "refused: a file read from standard input, and a list name outside the rule" do
    stdin = list_cli(daemon, "blocklist", "load", "-", "--name", "refused")
    named = load_file.call(write.call("good.txt", "203.0.113.4\n"), "Bad Name")
    [[1, 2].include?(stdin.status.exitstatus) && list_row(daemon, "refused").nil? && named.status.exitstatus == 2 &&
       named.output.include?("error: invalid list name \"Bad Name\": use 1 to 32 of a-z, 0-9"),
     "stdin exit #{stdin.status.exitstatus}: #{stdin.first_line}; name exit #{named.status.exitstatus}: #{named.first_line}"]
  end

  # Why: The limit is 64 bytes for each of the 1,048,576 entries of the default ceiling: 67,108,864 bytes pass and one more is refused.
  limit = 64 * 1_048_576
  padded = lambda do |name, size|
    head = "#{entries.join("\n")}\n"
    lines = []
    remaining = size - head.bytesize
    while remaining.positive?
      take = [remaining, 4_000].min
      lines << ("#{'#' * (take - 1)}\n")
      remaining -= take
    end
    write.call(name, head + lines.join)
  end
  holds "accepted: a file of exactly 64 MiB passes the size check, read to its end" do
    path = padded.call("exact.txt", limit)
    result = load_file.call(path, "refused", "--dry-run")
    [File.size(path) == limit && result.status.exitstatus.zero? && result.output.include?("Dry run: nothing was loaded."),
     "file #{File.size(path)} bytes; exit #{result.status.exitstatus}: #{result.output.lines.last.to_s.strip}"]
  end

  holds "refused: a file one byte over 64 MiB, before its entries are read" do
    path = padded.call("over.txt", limit + 1)
    result = load_file.call(path, "refused")
    [File.size(path) == limit + 1 && result.status.exitstatus == 1 && result.output.include?("Not loaded: the file is") &&
       result.output.include?("(64 bytes for each of the 1,048,576 entries standing can hold).") && list_row(daemon, "refused").nil?,
     "file #{File.size(path)} bytes; exit #{result.status.exitstatus}: #{result.first_line[0, 120]}"]
  end

  holds "refused: a file that changes between the two passes, and the list's previous edition stays" do
    first = write.call("first.txt", "#{entries.join("\n")}\n")
    require_success(load_file.call(first, "changing"), "load the first edition")
    edition = list_row(daemon, "changing")
    big, facts = list_fixture_file(dir, "big.txt", hosts4: 300_000, hosts6: 0, nets4: 0, nets6: 0, nested: 0, seed: 11)
    before = members.call
    output = "#{dir}/changing.out"
    pid = Process.spawn("ip", "netns", "exec", daemon.fetch(:unit_prefix), executable, "--socket", fixture_socket(daemon), "blocklist", "load", big,
                        "--name", "changing", out: output, err: [:child, :out])
    on_exit do
      Process.kill("TERM", pid)
    rescue Errno::ESRCH
      nil
    end
    wait_until(60, "the second pass to send the first chunks") do
      row = list_row(daemon, "changing")
      row&.dig("load", "state") == "loading" && row.dig("load", "percent").to_i >= 2
    end
    # Why: The tail of the file is read last by the second pass, so a digit changed there after the pass began cannot be missed.
    File.open(big, "r+b") do |file|
      file.seek(-2, IO::SEEK_END)
      digit = file.read(1)
      file.seek(-2, IO::SEEK_END)
      file.write(digit == "1" ? "2" : "1")
    end
    _, status = Timeout.timeout(300) { Process.wait2(pid) }
    changed = File.read(output).include?("Not loaded: the file changed while it was being loaded. Nothing was loaded; load it again.")
    row = list_row(daemon, "changing")
    kept = row.values_at("state", "entries", "sha256") == edition.values_at("state", "entries", "sha256") &&
           list_entries(daemon, "changing") == list_order(entries)
    wait_until(30, "the staging rows of the abandoned edition to be reclaimed") { members.call == before }
    [status.exitstatus == 1 && changed && kept && row.dig("load", "state") == "failed" && row.dig("load", "refusal") == "aborted",
     "#{facts['lines']} lines; client exit #{status.exitstatus}; reported file change=#{changed}; edition kept=#{kept}; " \
     "load row #{row.dig('load', 'state')}/#{row.dig('load', 'refusal')}; membership rows #{before} -> #{members.call}"]
  end
end
