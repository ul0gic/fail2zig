# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks protected addresses before the client opens the control socket for a ban, and before it begins a list load.
# Holds: The interface, Unix listener and target addresses are private fixtures.

require_relative "../proof"

Proof.run "CTL-054" do
  daemon = operator_fixture
  inside = daemon.fetch(:kernel)
  require_success(inside.call("ip", "addr", "add", "192.0.2.154/32", "dev", "lo"), "add protected fixture address")
  holds "accepted: the client sends an unprotected ban" do
    accepts_result = daemon.fetch(:client).call("ban", "192.0.2.155", "--jail", "live")
    [accepts_result.success? && firewall_peers(daemon) == ["192.0.2.155"], "unprotected peer installed"]
  end
  holds "accepted: the client sends an unprotected permanent ban" do
    result = daemon.fetch(:client).call("ban", "192.0.2.156", "--permanent")
    found = standing_lookup(daemon, "192.0.2.156")
    [[0, 4].include?(result.status.exitstatus) && found.fetch("state") == "standing", "exit=#{result.status.exitstatus}; lookup #{found.fetch('state')}"]
  end
  guarded = lambda do |name, args|
    path = "#{scratch_dir(name.tr(' ', '-'))}/socket"
    listener = UNIXServer.new(path)
    begin
      result = inside.call("env", "SSH_CONNECTION=198.51.100.54 12345 192.0.2.154 22", executable, "--socket", path, *args)
      connected = !IO.select([listener], nil, nil, 0).nil?
      [result.status.exitstatus == 1 && !connected, "exit=#{result.status.exitstatus}; socket connection=#{connected}"]
    ensure
      listener.close
    end
  end
  {
    "loopback" => ["127.0.0.1"],
    "interface address" => ["192.0.2.154"],
    "SSH peer" => ["198.51.100.54"],
    "network covering the SSH peer" => ["198.51.100.3", "--scope", "net", "198.51.100.0/24"]
  }.each do |label, target|
    holds("refused: #{label} reaches the daemon") { guarded.call(label, ["ban", *target, "--jail", "live"]) }
  end
  { "loopback" => "127.0.0.1", "interface address" => "192.0.2.154", "SSH peer" => "198.51.100.54",
    "network covering the SSH peer" => "198.51.100.0/24" }.each do |label, target|
    holds("refused: a permanent ban of #{label} reaches the daemon") { guarded.call("permanent #{label}", ["ban", target, "--permanent"]) }
    holds("refused: a promotion of #{label} reaches the daemon") { guarded.call("promote #{label}", ["promote", target]) }
  end

  list_dir = scratch_dir "guard-lists"
  peer_env = ["SSH_CONNECTION=198.51.100.54 12345 192.0.2.154 22"]
  write = lambda do |name, lines|
    path = "#{list_dir}/#{name}.txt"
    File.write path, "#{lines.join("\n")}\n"
    path
  end
  load_list_file = ->(path, name, *flags) { list_cli(daemon, "blocklist", "load", path, "--name", name, *flags, env: peer_env, seconds: 60) }
  holds "accepted: a list that covers no address of the host and not the SSH peer is loaded" do
    result = load_list_file.call(write.call("clean", ["203.0.113.80", "203.0.113.96/28"]), "clean")
    [result.status.exitstatus.zero? && list_row(daemon, "clean")&.fetch("entries") == 2, "exit #{result.status.exitstatus}: #{result.output.lines.last.to_s.strip}"]
  end

  {
    "an entry covering loopback" => ["127.0.0.0/12", "guard-loopback"],
    "an entry covering an interface address" => ["192.0.2.128/25", "guard-interface"],
    "an entry covering the SSH peer" => ["198.51.100.0/24", "guard-peer"]
  }.each do |label, (entry, name)|
    holds "refused: a list load with #{label} is not begun, and --force loads it" do
      path = write.call(name, ["203.0.113.81", entry])
      refused = load_list_file.call(path, name)
      absent = list_row(daemon, name).nil?
      forced = load_list_file.call(path, name, "--force")
      [refused.status.exitstatus == 1 && refused.output.include?("line 2: #{entry} covers") && refused.output.include?("Use --force to load them anyway.") && absent &&
         forced.status.exitstatus.zero? && list_row(daemon, name)&.fetch("entries") == 2,
       "exit #{refused.status.exitstatus}: #{refused.output.lines.first.to_s.strip[0, 100]}; list row absent=#{absent}; --force exit #{forced.status.exitstatus}"]
    end
  end

  holds "refused: eleven entries covering the host are named up to eight, with the count of the rest" do
    covering = (22..32).to_a.reverse.map do |prefix|
      network = IPAddr.new("192.0.2.154/#{prefix}").to_s
      "#{network}/#{prefix}"
    end
    result = load_list_file.call(write.call("guard-many", covering), "guard-many")
    rows = result.output.lines.filter_map do |line|
      match = line.strip.match(/\A(?:Not loaded:\s*)?line (\d+): (\S+) covers\b/)
      [match[1].to_i, match[2]] if match
    end
    expected_rows = covering.first(8).each_with_index.map { |entry, index| [index + 1, entry.delete_suffix("/32")] }
    named = rows == expected_rows
    more = result.output.include?("and 3 more entries")
    unchanged = list_row(daemon, "guard-many").nil?
    [result.status.exitstatus == 1 && named && rows.size == 8 && !result.output.include?("line 9:") && more && unchanged,
     "exit #{result.status.exitstatus}; rows=#{rows.inspect}; exact first eight=#{named}; '3 more'=#{more}; list absent=#{unchanged}"]
  end
end
