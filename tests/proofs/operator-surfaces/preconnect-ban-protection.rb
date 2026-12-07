# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks protected addresses before the client opens the control socket.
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
end
