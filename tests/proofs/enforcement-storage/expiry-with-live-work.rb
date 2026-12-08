# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that live installs and full expiry settlement both make progress during the same workload.
# Holds: Only fixture records and kernel state in private namespaces are used.

require_relative "../proof"

Proof.run "CTL-010" do
  %w[nftables ipset iptables].each do |backend|
    holds "accepted: #{backend} settles expiries while fresh peers are still arriving" do
      daemon = firewall_fixture(backend)
      require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
      expired = (1..8).map { |n| "192.0.2.#{n}" }
      live = (1..30).map { |n| "198.51.100.#{n}" }
      expired.each do |peer|
        require_success(daemon.fetch(:client).call("ban", peer, "--jail", "short", "--duration", "#{daemon.fetch(:short_seconds)}s"),
                        "install short-lived peer")
      end
      wait_until(9, "confirmed short-lived peers") do
        firewall_peers(daemon) == expired.sort && firewall_owners_match?(daemon, expired.sort)
      end

      sent = []
      expiry_seen = nil
      install_seen = false
      live.each do |peer|
        firewall_failures daemon.fetch(:live), [peer]
        sent << peer
        kernel = firewall_peers(daemon)
        install_seen ||= !(kernel & sent).empty? && !(kernel & expired).empty?
        expiry_seen ||= sent.length if (kernel & expired).empty? && firewall_owners_match?(daemon, kernel)
        sleep 0.7
      end
      wait_until(20, "final live group after expiry") do
        firewall_peers(daemon) == live.sort && firewall_owners_match?(daemon, live.sort)
      end
      uncertain = journal(daemon.fetch(:unit)).lines.select { |line| line.include?("uncertain at") }
      [install_seen && expiry_seen && expiry_seen < live.length && uncertain.empty?,
       "live and expiring peers overlapped=#{install_seen}; expired after #{expiry_seen.inspect}/#{live.length} submissions; uncertain dispatches=#{uncertain.inspect}"]
    end
  end
end
