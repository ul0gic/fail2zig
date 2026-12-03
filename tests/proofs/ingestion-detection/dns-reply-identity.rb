# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that only the configured resolver and matching DNS question can supply addresses for a hostname subject.
# Holds: The resolver fixture and daemon exchange only loopback traffic in a private network namespace.

require_relative "../proof"

Proof.run "CTL-043" do
  fixture = isolated_dns_fixture
  addresses = -> { isolated_nft_addresses(fixture.fetch(:unit)) }
  append = lambda do |name|
    File.write fixture.fetch(:log), "login failed for #{name} user root\n", mode: "a"
  end
  confirmed = %w[192.0.2.90 2001:db8::90]

  holds "accepted: matching endpoint and question admit the answer addresses" do
    set_dns_fixture fixture, "matching", peers: [confirmed.first], ipv6: confirmed.last
    append.call("correct.example")
    wait_until(12, "both addresses from the matching reply") { addresses.call == confirmed.sort }
    [dns_fixture_hold(fixture).nil?, "kernel peers=#{addresses.call.inspect}"]
  end

  %w[wrong_port wrong_address wrong_id wrong_name wrong_type].each_with_index do |mode, index|
    holds "refused: reply with #{mode.tr('_', ' ')}" do
      name = "reply-#{index}.example"
      baseline = addresses.call
      before = dns_fixture_status(fixture).fetch("committed_records")
      set_dns_fixture fixture, mode, peers: ["192.0.2.99"], ipv6: "2001:db8::99"
      append.call(name)
      status = nil
      wait_until(8, "the line with the mismatched reply to commit") do
        status = dns_fixture_status(fixture)
        status.fetch("committed_records") == before + 1
      end
      attempts = dns_fixture_queries(fixture, name)
      final = addresses.call
      [attempts.length.between?(1, 2) && attempts.all? { |row| row.fetch("mode") == mode } &&
       dns_fixture_hold(fixture, status).nil? && final == baseline,
       "record committed; queries=#{attempts.length}; kernel peers=#{final.inspect}"]
    end
  end
end
