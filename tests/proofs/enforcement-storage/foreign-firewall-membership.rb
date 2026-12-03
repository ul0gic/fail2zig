# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks ownership and protection reporting when an external writer adds an unowned firewall entry.
# Holds: Every external write targets a fixture set or chain in its private network namespace.

require_relative "../proof"

Proof.run "CTL-063" do
  %w[nftables ipset iptables].each do |backend|
    daemon = firewall_fixture(backend)
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
    own = "192.0.2.164"
    other = "192.0.2.165"
    holds "accepted: #{backend} reports the fixture peer as owned" do
      require_success(daemon.fetch(:client).call("ban", own, "--jail", "live"), "install owned peer")
      wait_until(12, "the one installed owned peer") do
        firewall_status(daemon).fetch("protection") == "active" && firewall_peers(daemon) == [own]
      end
      [firewall_owners(daemon) == [own], "confirmed owner=#{own}"]
    end

    holds "refused: #{backend} adopts or deletes a foreign member" do
      if backend == "nftables"
        placement = firewall_nft_peer_set(daemon, own)
        firewall_kernel daemon, "nft", "add", "element", *placement, "{ #{other} timeout 2m }"
        remove = -> { firewall_kernel daemon, "nft", "delete", "element", *placement, "{ #{other} }" }
      elsif backend == "ipset"
        line = firewall_kernel(daemon, "ipset", "save").lines.find do |row|
          fields = row.split
          fields.first == "add" && fields[2] == own
        end
        raise "owned fixture peer has no ipset set" unless line

        set = line.split.fetch(1)
        firewall_kernel daemon, "ipset", "add", set, other, "timeout", "120"
        remove = -> { firewall_kernel daemon, "ipset", "del", set, other }
      else
        rules = firewall_kernel(daemon, "iptables", "-S")
        chain = rules[/^-A (\S+) -s #{Regexp.escape(own)}\/32 .*?-j DROP(?:\s|$)/, 1]
        raise "owned fixture peer has no iptables rule" unless chain

        firewall_kernel daemon, "iptables", "-I", chain, "1", "-s", other, "-j", "DROP"
        remove = -> { firewall_kernel daemon, "iptables", "-D", chain, "-s", other, "-j", "DROP" }
      end
      expected = [own, other].sort
      reported = nil
      wait_until(20, "foreign member identified with degraded protection") do
        page = proof_json(daemon.fetch(:client).call("firewall", "show"), "read sampled firewall")
        origins = page.fetch("items").map { |entry| entry.fetch("origin") }
        if page.fetch("observation")&.fetch("observed_total") == 2 && origins.count(nil) == 1 &&
           origins.count("manual") == 1 && firewall_status(daemon).fetch("protection") == "degraded"
          reported = origins
        end
      end
      preserved = firewall_peers(daemon) == expected && firewall_owners(daemon) == [own]
      remove.call
      wait_until(20, "protection recovery after operator removal") do
        firewall_status(daemon).fetch("protection") == "active" && firewall_peers(daemon) == [own]
      end
      [preserved && firewall_owners(daemon) == [own], "origins=#{reported.inspect}; both kernel members preserved=#{preserved}; recovered"]
    end
  end
end
