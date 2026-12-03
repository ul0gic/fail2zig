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
  current = source.sub("maxretry = 1", "maxretry = 3")
  reopened = "#{daemon.fetch(:unit_prefix)}-reopen.service"
  peer = "192.0.2.75"
  outcome = lambda do |result, code, name, generation|
    reply = JSON.parse(result.output)
    result.status.exitstatus == code && reply.fetch("outcome") == name && reply.fetch("generation") == generation
  end
  holds "accepted: a valid change publishes and reopens its effective policy" do
    original = firewall_status(daemon).fetch("generation")
    File.write config, current
    reply = proof_json(client.call("reload"), "apply valid policy")
    accepted = reply.fetch("generation")
    wait_until(12, "accepted policy and generation") { firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3 }
    stopped_fixture daemon
    require_success(daemon.fetch(:launch).call(reopened), "reopen accepted generation")
    [accepted != original && firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3,
     "new generation and threshold survive restart"]
  end

  holds "accepted: reloading the same policy returns noop and keeps the generation" do
    require_success(client.call("ban", peer, "--jail", "live", "--duration", "10m", "--force"), "confirm reload fixture owner")
    result = client.call("reload")
    [outcome.call(result, 0, "noop", accepted) && firewall_status(daemon).fetch("generation") == accepted &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "noop with the admitted generation and owner"]
  end

  holds "refused: a restart-only edit replaces the running generation or ban" do
    File.write config, current.sub("[jails.live]\n", "[jails.live]\nfindtime = \"15m\"\n")
    result = client.call("reload")
    [outcome.call(result, 1, "restart_required", accepted) && firewall_status(daemon).fetch("generation") == accepted &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "restart_required with the admitted generation and owner"]
  ensure
    File.write config, current
  end

  holds "refused: an invalid reload publishes proposed settings" do
    File.write config, current.sub("maxretry = 3", "maxretry = 0")
    result = client.call("reload")
    [outcome.call(result, 1, "rejected", accepted) && firewall_status(daemon).fetch("generation") == accepted && threshold.call == 3 &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer],
     "exit=#{result.status.exitstatus}; prior generation, threshold and ban retained"]
  ensure
    File.write config, current
  end

  holds "refused: a stopped-time retry edit opens the saved generation" do
    admitted = current.sub('bantime = "10m"', 'bantime = "11m"')
    File.write config, admitted
    require_success(command("systemctl", "kill", "--kill-who=main", "--signal=HUP", reopened), "reload live bantime")
    generation = nil
    wait_until(15, "the live bantime and new generation") do
      rows = proof_json(client.call("config"), "read live jail settings").fetch("jails")
      generation = firewall_status(daemon).fetch("generation")
      new_bantime = rows.find { |row| row.fetch("name") == "live" }.fetch("bantime")
      generation != accepted && new_bantime == 11 * 60
    end
    stopped_fixture daemon, reopened

    File.write config, admitted.sub("maxretry = 3", "maxretry = 4")
    unit = "#{daemon.fetch(:unit_prefix)}-changed.service"
    result = daemon.fetch(:launch).call(unit)
    refused, code = fixture_refused_exit(unit, result)
    log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read saved-policy refusal")
    named = log.match?(/\bRetryGenerationMismatch\b/)
    retained = firewall_peers(daemon) == [peer]

    File.write config, admitted
    resumed = "#{daemon.fetch(:unit_prefix)}-restored.service"
    require_success(daemon.fetch(:launch).call(resumed), "restore the last admitted policy")
    wait_until(15, "the restored effect and owner") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }
    [refused && named && retained && firewall_status(daemon).fetch("generation") == generation && threshold.call == 3,
     "changed start exit=#{code}; RetryGenerationMismatch=#{named}; original generation and owner restored"]
  end
end
