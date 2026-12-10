# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks network-scope readback, and that claims on one address or network share one entry until all end, a second one included.
# Holds: All claims, addresses and firewall objects belong to private proof namespaces.

require_relative "../proof"

Proof.run "CTL-119" do
  %w[nftables ipset iptables].each do |backend|
    daemon = firewall_fixture(backend)
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} shared ownership fixture")
    client = daemon.fetch(:client)
    list = -> { proof_json(client.call("list"), "read #{backend} active bans") }
    admin = ->(*args) { proof_json(client.call(*args), "#{backend} #{args.first}") }
    # Why: nftables and ipset carry the entry's deadline as a kernel timeout; iptables keeps none, so its entry is read for presence only.
    kernel_left = lambda do |address|
      case backend
      when "nftables"
        text = firewall_kernel(daemon, "nft", "list", "ruleset")
        left = text[/#{Regexp.escape(address)} timeout \S+ expires ((?:\d+d)?(?:\d+h)?(?:\d+m)?\d+s)/, 1]
        left&.scan(/(\d+)([dhms])/)&.sum { |value, unit| Integer(value) * { "d" => 86_400, "h" => 3_600, "m" => 60, "s" => 1 }.fetch(unit) }
      when "ipset"
        firewall_kernel(daemon, "ipset", "list")[/^#{Regexp.escape(address)} timeout (\d+)/, 1]&.to_i
      end
    end

    if backend == "nftables"
      holds "accepted: a network ban lists and reads back as the canonical CIDR" do
        host = "198.51.100.23"
        cidr = "198.51.100.0/24"
        ruleset = -> { firewall_kernel(daemon, "nft", "-s", "list", "ruleset").lines.map(&:strip) }
        # Why: Startup fills the ignore sets and advances the standing marker before the full ruleset is stable.
        wait_until(15, "the six standing sets to confirm before taking the kernel baseline") do
          sets = firewall_status(daemon).fetch("standing").fetch("sets")
          sets.size == 6 && sets.all? { |set| set.fetch("confirmed") }
        end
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

    holds "refused: #{backend} ending the operator's ban changes the remaining detection ban's protection" do
      address = "192.0.2.119"
      firewall_failures daemon.fetch(:short), [address]
      detection = nil
      wait_until(15, "the #{backend} detection ban") do
        detection = list.call.find { |row| row.fetch("ip") == address }
        detection && firewall_peers(daemon) == [address]
      end
      operator = admin.call("ban", address, "--jail", "live", "--duration", "6h", "--force")
      raise "operator's ban did not apply" unless operator.fetch("outcome") == "applied"

      wait_until(15, "two #{backend} claims sharing one entry") do
        list.call.select { |row| row.fetch("ip") == address }.map { |row| row.fetch("jail") }.sort == %w[live short] &&
          firewall_peers(daemon) == [address]
      end
      longest = kernel_left.call(address)
      one = admin.call("unban", address, "--jail", "live")
      remaining = one.fetch("remaining")
      named = one.fetch("remaining_total", nil) == 1 && remaining.size == 1 &&
              remaining.first.values_at("origin", "jail", "entry") == ["detection", "short", address]
      due = Rational(detection.fetch("expiry_us"), 1_000_000)
      shortened = nil
      wait_until(10, "the #{backend} entry to carry the detection ban's deadline") do
        shortened = kernel_left.call(address)
        shortened.nil? || shortened <= (due - Time.now.to_r).ceil + 2
      end
      kept = list.call
      remains = kept.size == 1 && kept.first.values_at("ip", "jail", "expiry_us", "confirmed") == [address, "short", detection.fetch("expiry_us"), true]
      installed = firewall_peers(daemon) == [address]
      last = admin.call("unban", address, "--jail", "short")
      longer_first = longest.nil? || longest > 3_600
      [operator.fetch("outcome") == "applied" && one.fetch("outcome") == "applied" && named && remains && installed && longer_first &&
         last.fetch("outcome") == "applied" && last.fetch("remaining_total", nil) == 0 && last.fetch("remaining", nil) == [] && list.call.empty? && firewall_peers(daemon).empty?,
       "one entry for two claims; kernel time left #{longest.inspect} s then #{shortened.inspect} s; first unban named the remaining claim=#{named}; " \
       "detection deadline kept=#{remains}; final entry removed"]
    end

    holds "refused: #{backend} ending an operator's standing ban, then a list, then a detection ban changes the protection the others give" do
      address = "192.0.2.120"
      other = "203.0.113.120"
      hosts = -> { standing_kernel(daemon).fetch("hosts4", []) }
      firewall_failures daemon.fetch(:short), [address]
      detection = nil
      wait_until(15, "the #{backend} detection ban") do
        detection = list.call.find { |row| row.fetch("ip") == address }
        detection && firewall_peers(daemon) == [address]
      end
      place_standing(daemon, address)
      load_list(daemon, "shared", [address, other])
      claims = standing_lookup(daemon, address)
      origins = claims.fetch("placements").map { |row| row.fetch("origin") }.sort
      once = hosts.call.count(address) == 1
      release = client.call("release", address)
      released = JSON.parse(release.output)
      still = released.fetch("remaining", []).map { |row| row.fetch("origin") }.sort
      held = hosts.call.count(address) == 1 && standing_lookup(daemon, address).fetch("state") == "standing"
      kept = list.call.find { |row| row.fetch("ip") == address }&.fetch("expiry_us") == detection.fetch("expiry_us")
      removal = client.call("blocklist", "remove", "shared")
      wait_until(20, "the list's entries to leave the #{backend} standing set") { !hosts.call.include?(address) && !hosts.call.include?(other) }
      after_list = standing_lookup(daemon, address)
      active = firewall_peers(daemon) == [address] && after_list.fetch("state") == "active"
      last = admin.call("unban", address, "--jail", "short")
      wait_until(15, "the last claim's entry to leave the #{backend} kernel") { firewall_peers(daemon).empty? }
      [origins == %w[detection list manual] && once && [0, 4].include?(release.status.exitstatus) && still == %w[detection list] && held && kept &&
         removal.success? && active && last.fetch("outcome") == "applied" && standing_lookup(daemon, address).fetch("state") == "not_banned",
       "claims #{origins.inspect} on one kernel entry=#{once}; release left #{still.inspect}, entry held by the list=#{held}, detection deadline kept=#{kept}; " \
       "list removed, address still blocked by the detection ban=#{active}; last unban cleared it"]
    end

    # Why: The operator's network ban is refused on the iptables backend, so the case has no claim to place there.
    next if backend == "iptables"

    holds "refused: #{backend} a second claim on an installed network scope changes its kernel entry or stays unconfirmed" do
      host = "198.51.100.119"
      cidr = "198.51.100.0/24"
      rows = -> { list.call.select { |row| row.fetch("ip") == cidr } }
      jails = ->(found) { found.map { |row| row.fetch("jail") }.sort }
      # Why: A network scope is a rule on every backend, so the rule text read without counters is its kernel entry.
      entry = lambda do
        case backend
        when "nftables" then firewall_kernel(daemon, "nft", "-a", "-s", "list", "ruleset").lines.map(&:strip)
        when "ipset" then firewall_kernel(daemon, "ipset", "save").lines.map(&:strip) + firewall_kernel(daemon, "iptables", "-S").lines.map(&:strip)
        end
      end
      first = admin.call("ban", host, "--jail", "live", "--scope", "net", cidr, "--duration", "30m", "--force")
      held = nil
      wait_until(15, "the first #{backend} network claim to confirm") do
        held = rows.call
        jails.call(held) == %w[live] && held.all? { |row| row.fetch("confirmed") }
      end
      before = entry.call
      # Why: The reply may leave before the confirmation lands; the listing below decides, so a late reply is not a failure here.
      second = client.call("ban", host, "--jail", "short", "--scope", "net", cidr, "--duration", "10m", "--force")
      reply = (JSON.parse(second.output) rescue {})
      both = nil
      wait_until(20, "both #{backend} network claims to confirm") do
        both = rows.call
        jails.call(both) == %w[live short] && both.all? { |row| row.fetch("confirmed") }
      end
      after = entry.call
      ends = both.to_h { |row| [row.fetch("jail"), row.fetch("expiry_us")] }
      # Why: The wanted entry carries the longest deadline of its claims, so a shorter second claim asks the kernel for nothing new.
      shorter = ends.fetch("short") < ends.fetch("live") && ends.fetch("live") == held.first.fetch("expiry_us")
      lines = ->(snapshot) { snapshot.select { |line| line.include?(cidr) } }
      puts "#{backend} network claims: first outcome=#{first['outcome'].inspect}; second exit=#{second.status.exitstatus}; second outcome=#{reply['outcome'].inspect}; deadlines=#{ends.inspect}"
      puts "#{backend} network entry before=#{lines.call(before).inspect}; after=#{lines.call(after).inspect}"
      unchanged = after == before
      single = lines.call(after).size == 1
      %w[short live].each { |jail| admin.call("unban", host, "--jail", jail, "--scope", "net", cidr) }
      wait_until(15, "the #{backend} network claims to end") { rows.call.empty? && lines.call(entry.call).empty? }
      [shorter && unchanged && single && first.fetch("outcome") == "applied",
       "two claims listed confirmed with the second ending sooner=#{shorter}; kernel entry unchanged=#{unchanged}; one entry for the scope=#{single}; claims ended and entry removed"]
    end
  end
end
