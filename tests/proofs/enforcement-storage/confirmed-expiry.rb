# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that expiry removes confirmed host and supported network bans from the daemon and kernel.
# Holds: The independent clock brackets each fixture's short ban request.

require_relative "../proof"

Proof.run "CTL-006" do
  %w[nftables ipset iptables].each do |backend|
    daemon = firewall_fixture(backend)
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
    short = "192.0.2.106"
    live = "192.0.2.107"
    started = nil
    holds "accepted: #{backend} confirms both the short and live fixture bans" do
      require_success(daemon.fetch(:client).call("ban", live, "--jail", "live"), "install live ban")
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      require_success(daemon.fetch(:client).call("ban", short, "--jail", "short", "--duration", "#{daemon.fetch(:short_seconds)}s"),
                      "install short ban")
      installed = [short, live].sort
      wait_until(8, "the two fixture bans") { firewall_peers(daemon) == installed && firewall_owners_match?(daemon, installed) }
      [true, "both fixture peers present"]
    end

    holds "refused: #{backend} retains the expired peer in the confirmed view" do
      duration = daemon.fetch(:short_seconds)
      wait_until(duration + 16, "expiry and settlement on #{backend}") do
        firewall_peers(daemon) == [live] && firewall_owners_match?(daemon, [live]) &&
          firewall_status(daemon).fetch("active_bans") == 1
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      [elapsed >= duration - 1, format("expired peer absent and live peer retained at %.2f s for a %d s lease", elapsed, duration)]
    end
  end

  %w[nftables ipset].each do |backend|
    holds "refused: #{backend} retains any part of an expired network scope" do
      fixture = firewall_fixture(backend, name: "scope-#{backend}")
      require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start timed scope fixture")
      snapshot = lambda do
        if backend == "nftables"
          { "nftables" => firewall_kernel(fixture, "nft", "-s", "list", "ruleset").lines.map(&:strip) }
        else
          { "ipset" => firewall_kernel(fixture, "ipset", "save").lines.map(&:strip),
            "iptables" => firewall_kernel(fixture, "iptables-save").lines.reject { |line| line.start_with?("#") }.map(&:strip) }
        end
      end
      # Why: A range's final old-slot flush can advance the marker after every family reports confirmed.
      baseline = nil
      wait_until(15, "the six standing sets confirmed and the kernel baseline stable across polls") do
        sets = firewall_status(fixture).fetch("standing").fetch("sets")
        confirmed = sets.size == 6 && sets.all? { |set| set.fetch("confirmed") }
        previous = baseline
        baseline = confirmed ? snapshot.call : nil
        baseline && baseline == previous
      end
      scope = "198.51.100.0/24"
      peer = "198.51.100.17"
      duration = fixture.fetch(:short_seconds)
      reply = fixture.fetch(:client).call("ban", peer, "--jail", "short", "--scope", "net", scope, "--duration", "#{duration}s", "--force")
      installed = snapshot.call
      listed = firewall_owners(fixture)
      added = installed.to_h { |name, lines| [name, lines - baseline.fetch(name)] }
      outcome = JSON.parse(reply.output)["outcome"]
      present = added.values.flatten.any? { |line| line.include?(scope) }
      puts "#{backend} install: exit=#{reply.status.exitstatus}; outcome=#{outcome.inspect}; list=#{listed.inspect}; rules added=#{added.inspect}"

      final = settled = nil
      begin
        wait_until(duration + 16, "the network scope to expire and settle in #{backend}") do
          final = snapshot.call
          settled = firewall_owners(fixture)
          final == baseline && settled.empty?
        end
      ensure
        puts "#{backend} expiry: kernel restored=#{final == baseline}; list=#{settled.inspect}"
        final&.each do |name, lines|
          next if lines == baseline.fetch(name)

          puts "#{backend} #{name} gained=#{(lines - baseline.fetch(name)).inspect}; lost=#{(baseline.fetch(name) - lines).inspect}"
        end
      end
      checks = [reply.success?, outcome == "applied", listed == [scope], present]
      [checks.all?, "listed scope=#{listed.inspect}; CIDR in installed rule group=#{present}; kernel returned to baseline=#{final == baseline}"]
    end
  end
end
