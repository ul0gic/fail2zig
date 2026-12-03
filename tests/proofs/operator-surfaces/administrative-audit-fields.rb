# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks correlation of representative mutation outcomes with their audit records.
# Holds: All mutation requests are sent to the scratch daemon.

require_relative "../proof"

Proof.run "CTL-047" do
  daemon = operator_fixture(log: true, log_only_short: true)
  client = daemon.fetch(:client)
  peer = "192.0.2.147"
  jails = proof_json(client.call("jails"), "read audit fixture jails")
  log_only = jails.find { |row| row.fetch("name") == "short" }
  raise "fixture short jail must be log-only" unless log_only && log_only.fetch("enforce_configured") == false
  [
    ["ban", ["ban", peer, "--jail", "live"], "applied", 0],
    ["ban", ["ban", "192.0.2.149", "--jail", "short"], "rejected", 1],
    ["unban", ["unban", peer, "--jail", "live"], "applied", 0],
    ["reload", ["reload"], "noop", 0],
    ["firewall withdraw", ["firewall", "withdraw"], "applied", 0]
  ].each do |name, args, outcome, exit_class|
    label = exit_class.zero? ? "accepted: #{name}" : "refused: a ban on a log-only jail"
    holds "#{label} records the caller and response outcome" do
      as_service = name == "ban" && exit_class.zero?
      result = if as_service
                 fail2zig "--socket", daemon.fetch(:socket), "--output", "json", *args, as: "fail2zig"
               else
                 client.call(*args)
               end
      expected_uid = as_service ? uid("fail2zig") : Process.euid
      document = JSON.parse(result.output)
      id = document.fetch("request_id")
      entry = nil
      wait_until(5, "audit record for #{name}") do
        entry = File.readlines(daemon.fetch(:log_file)).map { |line| JSON.parse(line) }
                    .find { |line| line["scope"] == "audit" && line["request"] == id }
      end
      refused_state_unchanged = exit_class.zero? || firewall_peers(daemon) == [peer]
      [refused_state_unchanged && result.status.exitstatus == exit_class && document.fetch("outcome") == outcome && entry.fetch("command") == name &&
       entry.fetch("uid") == expected_uid && entry.fetch("outcome") == outcome,
       "exit=#{result.status.exitstatus}; command=#{name}; uid=#{entry.fetch('uid')}; outcome=#{entry.fetch('outcome')}; " \
       "refusal kernel state intact=#{refused_state_unchanged}"]
    end
  end
end
