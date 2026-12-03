# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the policy and generation visible after applied and refused reloads.
# Holds: All settings and observations belong to the isolated daemon.

require_relative "../proof"

Proof.run "CTL-075" do
  daemon = operator_fixture
  config = daemon.fetch(:config)
  source = File.read(config)
  client = daemon.fetch(:client)
  threshold = lambda do
    proof_json(client.call("jails", "--details"), "read current jail policy").find { |entry| entry.fetch("name") == "live" }.fetch("maxretry")
  end
  accepted = nil
  holds "accepted: a valid change publishes and reopens its effective policy" do
    original = firewall_status(daemon).fetch("generation")
    File.write config, source.sub("maxretry = 1", "maxretry = 3")
    reply = proof_json(client.call("reload"), "apply valid policy")
    accepted = reply.fetch("generation")
    wait_until(12, "accepted policy and generation") { firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3 }
    stopped_fixture daemon
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-reopen.service"), "reopen accepted generation")
    [accepted != original && firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3,
     "new generation and threshold survive restart"]
  end
  holds "refused: an invalid reload publishes proposed settings" do
    File.write config, source.sub("maxretry = 1", "maxretry = 0")
    result = client.call("reload")
    reply = JSON.parse(result.output)
    [result.status.exitstatus == 1 && reply.fetch("outcome") == "rejected" &&
       firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3,
     "exit=#{result.status.exitstatus}; prior generation and threshold retained"]
  end
end
