#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks skipped and cached hostname subjects and the operator-visible hold for a transient hostname exclusion failure.
# Holds: The proof's resolvers and kernel rules stay in private network namespaces.

require_relative "../proof"

Proof.run "CTL-105" do
  subject = isolated_dns_fixture
  name = "silent-subject.example"
  append_subject = -> { File.write(subject.fetch(:log), "login failed for #{name} user root\n", mode: "a") }
  attempts = nil
  holds "refused: an unresolved hostname subject holds the line or produces a ban" do
    before = dns_fixture_status(subject).fetch("committed_records")
    append_subject.call
    held = false
    wait_until(8, "the unresolved subject record to commit") do
      status = dns_fixture_status(subject)
      held ||= !dns_fixture_hold(subject, status).nil?
      status.fetch("committed_records") == before + 1
    end
    attempts = dns_fixture_queries(subject, name)
    peers = isolated_nft_addresses(subject.fetch(:unit))
    [attempts.length.between?(1, 2) && !held && peers.empty?,
     "record committed; queries=#{attempts.length}; held=#{held}; kernel peers=#{peers.inspect}"]
  end

  holds "refused: a cached subject failure starts another lookup" do
    raise "no initial lookup was observed" unless attempts && !attempts.empty?

    before = dns_fixture_status(subject).fetch("committed_records")
    append_subject.call
    wait_until(8, "the second record for the cached name to commit") do
      dns_fixture_status(subject).fetch("committed_records") == before + 1
    end
    after = dns_fixture_queries(subject, name)
    peers = isolated_nft_addresses(subject.fetch(:unit))
    [after == attempts && dns_fixture_hold(subject).nil? && peers.empty?,
     "second record committed; queries #{attempts.length}->#{after.length}; kernel peers=#{peers.inspect}"]
  end

  exclusion = isolated_dns_fixture(name: "ex", exclusion: "ignore.example")
  baseline = dns_fixture_status(exclusion)
  peer = "192.0.2.200"
  File.write exclusion.fetch(:log), "login failed for #{peer} user root\n", mode: "a"
  held = nil

  holds "accepted: a transient exclusion lookup reports why the line is waiting" do
    wait_until(10, "the exclusion to show as held") { held = dns_fixture_hold(exclusion) }
    status = dns_fixture_status(exclusion)
    peers = isolated_nft_addresses(exclusion.fetch(:unit))
    [held.fetch("resolver_cause") == "expired" && status.fetch("committed_records") == baseline.fetch("committed_records") && peers.empty?,
     "resolver cause=#{held.fetch('resolver_cause')}; no record committed or peer banned"]
  end

  holds "accepted: the hold's age grows and protection stays at its baseline" do
    raise "no exclusion hold was observed" unless held

    current = nil
    status = nil
    wait_until(5, "the exclusion hold's age to increase") do
      status = dns_fixture_status(exclusion)
      current = dns_fixture_hold(exclusion, status)
      current && current.fetch("held_ms") > held.fetch("held_ms")
    end
    [status.fetch("protection") == baseline.fetch("protection"),
     "held_ms #{held.fetch('held_ms')}->#{current.fetch('held_ms')}; protection=#{status.fetch('protection')}"]
  end

  holds "accepted: the table and plain outputs name the exclusion hold" do
    socket = exclusion.fetch(:socket)
    log = exclusion.fetch(:log)
    table = require_success(fail2zig("--socket", socket, "status"), "read table hold status")
    plain = require_success(fail2zig("--socket", socket, "status", "--output", "plain"), "read plain hold status")
    waiting = table.lines.find { |line| line.start_with?("Waiting: app ") }
    row = plain.lines.map { |line| line.chomp.split("\t") }.find { |fields| fields.take(3) == ["source_dns_hold", "app", log] }
    [waiting && waiting.start_with?("Waiting: app #{log}") && row && row[3] == "expired" && Integer(row[4]).positive?,
     "table=#{waiting&.strip.inspect}; plain cause=#{row&.at(3).inspect}; plain held_ms=#{row&.at(4).inspect}"]
  end

  holds "accepted: a definite exclusion answer clears an observed hold and the line advances" do
    raise "no exclusion hold was observed" if dns_fixture_hold(exclusion).nil?

    set_dns_fixture exclusion, "matching", peers: ["192.0.2.201"], ipv6: "2001:db8::201"
    wait_until(12, "the hold to clear and the line to commit") do
      status = dns_fixture_status(exclusion)
      dns_fixture_hold(exclusion, status).nil? && status.fetch("committed_records") == baseline.fetch("committed_records") + 1 &&
        isolated_nft_addresses(exclusion.fetch(:unit)) == [peer]
    end
    [true, "hold cleared; record committed and its peer installed"]
  end
end
