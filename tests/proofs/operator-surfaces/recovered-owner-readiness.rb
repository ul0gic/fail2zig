# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks readiness and the accepted generation after owner recovery and across accepted reloads.
# Holds: The restart reuses only the isolation fixture state and firewall.

require_relative "../proof"

Proof.run "CTL-016" do
  daemon = operator_fixture(metrics: true)
  peer = "192.0.2.116"
  firewall_failures daemon.fetch(:live), [peer]
  wait_until(15, "initial ownership") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }
  generation = firewall_status(daemon).fetch("generation")
  holds "accepted: readiness follows recovery of the accepted generation" do
    require_success(command("systemctl", "stop", daemon.fetch(:unit)), "stop first instance")
    unit = "#{daemon.fetch(:unit_prefix)}-restart.service"
    require_success(daemon.fetch(:launch).call(unit), "restart and await systemd readiness")
    health = proof_json(daemon.fetch(:kernel).call("curl", "--fail", "-sS", "http://127.0.0.1:9100/api/health"), "ready endpoint")
    ready = health.fetch("ready")
    owners = firewall_owners(daemon)
    current = firewall_status(daemon).fetch("generation")
    [ready && owners == [peer] && firewall_peers(daemon) == [peer] && current == generation,
     "ready=#{ready}; owner recovered=#{owners == [peer]}; generation preserved=#{current == generation}"]
  end

  holds "refused: a rejected reload replaces the running generation" do
    config = daemon.fetch(:config)
    prior = File.read(config)
    File.write config, prior.sub("maxretry = 1", "maxretry = 0")
    result = daemon.fetch(:client).call("reload")
    document = JSON.parse(result.output)
    active_generation = firewall_status(daemon).fetch("generation")
    [result.status.exitstatus == 1 && document.fetch("outcome") == "rejected" &&
       active_generation == generation && firewall_owners(daemon) == [peer] && firewall_peers(daemon) == [peer],
     "exit=#{result.status.exitstatus}; outcome=#{document.fetch('outcome')}; generation unchanged=#{active_generation == generation}"]
  ensure
    File.write config, prior
  end

  holds "accepted: socket health pairs each reloaded generation with its own readiness" do
    config = daemon.fetch(:config)
    prior = File.read(config)
    replies = []
    running = true
    reader = Thread.new { replies << query_request(daemon, "health") while running }
    accepted = [generation] + (2..7).map do |retries|
      File.write config, prior.sub("maxretry = 1", "maxretry = #{retries}")
      reload = proof_json(daemon.fetch(:client).call("reload"), "reload with maxretry #{retries}").fetch("generation")
      # Why: A readiness withdrawn within a generation shows only in one that was watched until it was ready.
      wait_until(9, "generation #{reload} to be ready") do
        raise "the health reader stopped" unless reader.alive?

        page = replies.last&.body
        page.is_a?(Hash) && page.values_at("generation", "ready") == [reload, true]
      end
      reload
    end
    running = false
    reader.join
    refused = replies.reject { |reply| reply.code.zero? }.map(&:code).tally
    answered = replies.select { |reply| reply.code.zero? }.map { |reply| reply.body.values_at("generation", "ready") }
    spans = answered.chunk_while { |before, after| before.first == after.first }.to_a
    recovering = spans.count { |span| !span.first.last }
    withdrawn = spans.count { |span| span.each_cons(2).any? { |before, after| before.last && !after.last } }
    [refused.empty? && spans.map { |span| span.first.first } == accepted && recovering.positive? && withdrawn.zero?,
     "replies=#{replies.length}; refused=#{refused}; generations=#{spans.length}/#{accepted.length}; " \
     "first seen recovering=#{recovering}; ready then withdrawn=#{withdrawn}"]
  ensure
    running = false
    File.write config, prior
  end
end
