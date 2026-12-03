# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the connection peer in published OpenSSH failure formats and in records with unusable peer fields.
# Holds: Offline rule evaluation leaves daemon and firewall state untouched.

require_relative "../proof"

Proof.run "CTL-032" do
  sample = lambda do |line|
    result = fail2zig "rule-test", "--record", line, "--service", "sshd", "--timestamp", "undated", "--output", "json"
    proof_json(result, "evaluate SSH record").fetch("samples").fetch(0)
  end

  {
    "password failure" => ["Failed password for root from 192.0.2.10 port 43210 ssh2", "192.0.2.10"],
    "invalid-user password failure" => ["Failed password for invalid user admin from 192.0.2.11 port 22 ssh2", "192.0.2.11"],
    "invalid user" => ["Invalid user testuser from 192.0.2.12 port 54321", "192.0.2.12"],
    "closed authenticating connection" => ["Connection closed by authenticating user root 192.0.2.13 port 11111 [preauth]", "192.0.2.13"],
    "disconnected authenticating user" => ["Disconnected from authenticating user root 192.0.2.14 port 11111 [preauth]", "192.0.2.14"],
    "PAM authentication failure" => ["error: PAM: Authentication failure for root from 192.0.2.15", "192.0.2.15"],
    "received disconnect" => ["Received disconnect from 192.0.2.16 port 22:11: Bye Bye [preauth]", "192.0.2.16"],
    "bad protocol version" => ["Bad protocol version identification 'GET / HTTP/1.0' from 192.0.2.17 port 55678", "192.0.2.17"],
    "authentication limit" => ["maximum authentication attempts exceeded for root from 192.0.2.18 port 22 ssh2", "192.0.2.18"],
    "IPv6 peer with an address-like user" => ["Failed password for 192.0.2.19 from 2001:db8::20 port 22 ssh2", "2001:db8::20"]
  }.each do |name, (line, peer)|
    holds "accepted: #{name}" do
      row = sample.call(line)
      [row.fetch("outcome") == "match" && row.fetch("identity") == peer,
       "outcome=#{row.fetch('outcome')}; identity=#{row['identity'].inspect}"]
    end
  end

  {
    "missing peer" => "Failed password for 192.0.2.21 from port 22 ssh2",
    "malformed peer" => "Failed password for 192.0.2.21 from 192.0.2.999 port 22 ssh2",
    "ambiguous peer field" => "Failed password for root from 192.0.2.21 192.0.2.22 port 22 ssh2"
  }.each do |name, line|
    holds "refused: #{name}" do
      row = sample.call(line)
      [row.fetch("outcome") == "miss", "outcome=#{row.fetch('outcome')}; identity=#{row['identity'].inspect}"]
    end
  end
end
