# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks release and reacquisition of a host scope on each backend, and that churn leaves only the current revision's answer settled.
# Holds: Each backend has its own state and namespace; the churn case races revisions and cannot force an answer for an older one.

require_relative "../proof"

Proof.run "CTL-028" do
  %w[nftables ipset iptables].each do |backend|
    holds "refused: #{backend} an answer for an older revision settles the address after release and detection churn" do
      daemon = firewall_fixture(backend, name: "revision-#{backend}")
      require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} revision fixture")
      client = daemon.fetch(:client)
      log = daemon.fetch(:live)
      state = "#{File.dirname(daemon.fetch(:config))}/state.sqlite"
      peer = "192.0.2.129"
      evidence = lambda do
        fixture_sql(state, "SELECT wanted_rev,confirmed_rev,confirmed_present FROM active_evidence WHERE scope=#{fixture_host_scope(peer)};").strip
      end
      consumed = lambda do
        firewall_status(daemon).fetch("sources").any? { |row| row.fetch("path") == log && row.fetch("committed_offset") == File.size(log) }
      end
      writing = true
      # Why: Interleaved detections and releases of one address give a kernel answer the chance to arrive after a newer revision.
      writer = Thread.new do
        while writing
          firewall_failures log, [peer]
          sleep 0.05
        end
      end
      begin
        24.times do
          client.call("unban", peer, "--jail", "live")
          sleep 0.1
        end
      ensure
        writing = false
        writer.join
      end
      wait_until(15, "the #{backend} log consumed after the churn") { consumed.call }
      released = proof_json(client.call("unban", peer, "--jail", "live"), "final release")
      absent = nil
      wait_until(10, "the #{backend} release settled") do
        absent = evidence.call
        firewall_peers(daemon).empty? && firewall_owners(daemon).empty? && absent.empty?
      end
      firewall_failures log, [peer]
      present = nil
      wait_until(15, "the #{backend} ban after the churn settled") do
        present = evidence.call.split("|")
        firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) && present.size == 3 && present[0] == present[1]
      end
      [%w[applied absent].include?(released.fetch("outcome")) && present[2] == "1",
       "release #{released.fetch('outcome')} left no evidence row; ban settled at revision #{present[0]} with present=#{present[2]}"]
    end

    holds "accepted: #{backend} releases and then reacquires the same owner" do
      daemon = firewall_fixture(backend)
      require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
      client = daemon.fetch(:client)
      peer = "192.0.2.128"
      first = proof_json(client.call("ban", peer, "--jail", "live"), "install first lease")
      raise "first lease not installed" unless firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer]
      released = proof_json(client.call("unban", peer, "--jail", "live"), "release fixture lease")
      raise "release left an effect or owner" unless firewall_peers(daemon).empty? && firewall_owners(daemon).empty?
      reacquired = proof_json(client.call("ban", peer, "--jail", "live"), "reacquire fixture lease")
      revisions = [first, released, reacquired].map { |row| row.fetch("mutation_revision") }
      wait_until(15, "reacquired kernel and owners") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }
      [revisions.each_cons(2).all? { |left, right| left < right },
       "confirmed release and reacquisition; mutation revisions=#{revisions.inspect}"]
    end
  end
end
