# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks network-scope readback and shared-rule retention until the final owner is released.
# Holds: All owners, addresses and firewall objects belong to private proof namespaces.

require_relative "../proof"

Proof.run "CTL-119" do
  %w[nftables ipset iptables].each do |backend|
    daemon = firewall_fixture(backend)
    config = daemon.fetch(:config)
    text = File.read(config)
    File.write config, text.sub("bantime = \"#{daemon.fetch(:short_seconds)}s\"", 'bantime = "permanent"')
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} shared ownership fixture")
    client = daemon.fetch(:client)
    list = -> { proof_json(client.call("list"), "read #{backend} owners") }
    admin = ->(*args) { proof_json(client.call(*args), "#{backend} #{args.first}") }

    if backend == "nftables"
      holds "accepted: a network ban lists and reads back as the canonical CIDR" do
        host = "198.51.100.23"
        cidr = "198.51.100.0/24"
        ruleset = -> { firewall_kernel(daemon, "nft", "-s", "list", "ruleset").lines.map(&:strip) }
        baseline = ruleset.call
        observe = lambda do |verb, *options|
          mutation = client.call(verb, host, "--jail", "live", *options)
          listing = client.call("list")
          kernel = ruleset.call
          added = kernel - baseline
          removed = baseline - kernel
          puts "#{verb}: rules added=#{added.inspect}; baseline lines removed=#{removed.inspect}"
          listed = if listing.success?
                     JSON.parse(listing.output).map { |row| row.fetch("ip") }
                   else
                     listing.first_line
                   end
          puts "#{verb}: list exit=#{listing.status.exitstatus}; listed scopes=#{listed.inspect}"
          outcome = JSON.parse(mutation.output)["outcome"]
          puts "#{verb}: mutation exit=#{mutation.status.exitstatus}; outcome=#{outcome.inspect}"
          { mutation: [mutation.status.exitstatus, outcome], list: [listing.status.exitstatus, listed],
            kernel: kernel, added: added, removed: removed }
        end
        installed = observe.call("ban", "--duration", "5m", "--scope", "net", cidr, "--force")
        released = observe.call("unban", "--scope", "net", cidr)
        cidr_rule = installed.fetch(:added).any? { |line| line.split.include?(cidr) && line.split.include?("drop") }
        restored = released.fetch(:kernel) == baseline
        checks = [installed.fetch(:mutation) == [0, "applied"], installed.fetch(:list) == [0, [cidr]],
                  installed.fetch(:removed).empty?, cidr_rule, released.fetch(:mutation) == [0, "applied"],
                  released.fetch(:list) == [0, []], restored]
        [checks.all?, "CIDR drop rule installed=#{cidr_rule}; kernel restored to baseline=#{restored}"]
      end
    end

    { "finite" => "192.0.2.119", "permanent" => "192.0.2.120" }.each do |lease, address|
      holds "refused: #{backend} releasing one owner changes the remaining #{lease} protection" do
        first = admin.call("ban", address, "--jail", "live", "--duration", "6m", "--force")
        raise "first owner did not apply" unless first.fetch("outcome") == "applied"

        if lease == "finite"
          retained = admin.call("ban", address, "--jail", "short", "--duration", "5m", "--force")
          raise "second owner did not apply" unless retained.fetch("outcome") == "applied"
        else
          firewall_failures daemon.fetch(:short), [address]
        end
        before = nil
        wait_until(15, "two #{backend} owners sharing one host rule") do
          rows = list.call.select { |row| row.fetch("ip") == address }
          before = rows.find { |row| row.fetch("jail") == "short" }
          rows.map { |row| row.fetch("jail") }.sort == %w[live short] && firewall_peers(daemon) == [address]
        end
        original_deadline = before.fetch("expiry_us")
        right_lease = lease == "finite" ? original_deadline.is_a?(Integer) : original_deadline.nil?
        one = admin.call("unban", address, "--jail", "live")
        kept = list.call
        remains = kept.size == 1 && kept.first.values_at("ip", "jail", "expiry_us", "confirmed") == [address, "short", original_deadline, true]
        installed = firewall_peers(daemon) == [address]
        last = admin.call("unban", address, "--jail", "short")
        note = one.fetch("reasons").any? && one.fetch("reasons") != last.fetch("reasons")
        [right_lease && one.fetch("outcome") == "applied" && note && remains && installed &&
           last.fetch("outcome") == "applied" && list.call.empty? && firewall_peers(daemon).empty?,
         "one rule for two owners; retained deadline=#{original_deadline.inspect}; first release reports remaining protection=#{note}; final rule removed"]
      end
    end
  end
end
