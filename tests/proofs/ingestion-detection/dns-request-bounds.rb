# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the DNS result width, lookup deadline and sibling jail progress during a lookup.
# Holds: The resolver is reachable only over loopback in the proof daemon's private network namespace.

require_relative "../proof"

Proof.run "CTL-044" do
  fixture = isolated_dns_fixture
  addresses = -> { isolated_nft_addresses(fixture.fetch(:unit)) }
  append = lambda do |target, name|
    File.write target.fetch(:log), "login failed for #{name} user root\n", mode: "a"
  end
  warned = lambda do |target, name, cause|
    log = require_success(command("journalctl", "-u", target.fetch(:unit), "--no-pager", "-o", "cat"), "read DNS warning")
    log.lines.any? { |line| line.include?("jail app: log subject #{name} gave no usable answer (#{cause})") }
  end
  boundary = (1..15).map { |n| "198.51.100.#{n}" }
  boundary_v6 = "2001:db8::1"

  holds "accepted: 16 addresses fit in one lookup result" do
    set_dns_fixture fixture, "matching", peers: boundary, ipv6: boundary_v6
    append.call(fixture, "boundary.example")
    wait_until(14, "all fixture peers at the documented width") { addresses.call == (boundary + [boundary_v6]).sort }
    [dns_fixture_hold(fixture).nil?, "#{addresses.call.length} addresses installed"]
  end

  holds "refused: a lookup admits more than 16 addresses" do
    before = addresses.call
    records = dns_fixture_status(fixture).fetch("committed_records")
    excess = (31..46).map { |n| "198.51.100.#{n}" } + ["2001:db8::2"]
    set_dns_fixture fixture, "matching", peers: excess.take(16), ipv6: excess.last
    append.call(fixture, "excess.example")
    wait_until(8, "the over-width line to commit and report capacity") do
      dns_fixture_status(fixture).fetch("committed_records") == records + 1 && warned.call(fixture, "excess.example", "capacity")
    end
    attempts = dns_fixture_queries(fixture, "excess.example")
    after = addresses.call
    [attempts.length == 2 && dns_fixture_hold(fixture).nil? && after == before,
     "capacity warning; 17 offered; #{(after & excess).length} installed; #{attempts.length} queries"]
  end

  holds "refused: a silent lookup runs past its deadline or stalls another jail" do
    silent = isolated_dns_fixture(sibling: true, name: "silent-dns")
    peers = -> { isolated_nft_addresses(silent.fetch(:unit)) }
    before = dns_fixture_status(silent).fetch("committed_records")
    append.call(silent, "silent.example")
    first_query = nil
    wait_until(5, "the fixture's first query for the silent name") do
      first_query = dns_fixture_queries(silent, "silent.example").first
    end
    sibling = "192.0.2.88"
    File.write silent.fetch(:sibling), "Failed password for root from #{sibling} port 43210 ssh2\n", mode: "a"
    sibling_during_lookup = false
    held = false
    wait_until(8, "the two records to commit and the silent lookup to report expired") do
      kernel = peers.call
      status = dns_fixture_status(silent)
      records = status.fetch("committed_records")
      held ||= !dns_fixture_hold(silent, status).nil?
      sibling_during_lookup ||= kernel.include?(sibling) && records == before + 1
      records == before + 2 && warned.call(silent, "silent.example", "expired")
    end
    seconds = Process.clock_gettime(Process::CLOCK_MONOTONIC) - first_query.fetch("received")
    # Why: Observation includes the next proof poll and the client and journal reads after the four-second lookup.
    [seconds <= 5.0 && sibling_during_lookup && !held && peers.call == [sibling] &&
       dns_fixture_queries(silent, "silent.example").length.between?(1, 2),
     format("expiry and commit observed at %.2f s; sibling installed before subject commit=%s", seconds, sibling_during_lookup)]
  end
end
