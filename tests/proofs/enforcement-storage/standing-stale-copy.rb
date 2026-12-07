# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that an older copy of the standing sets, restored three ways on each backend, is found and replaced before it is confirmed.
# Holds: Copies are saved and restored only inside the proof's private namespaces, and every verdict on traffic is a real connect.

require_relative "../proof"

Proof.run "CTL-131" do
  host = "192.0.2.1"
  kept = "192.0.2.180"
  dropped = "192.0.2.181"
  added = "192.0.2.182"
  now_us = -> { (Time.now.to_r * 1_000_000).to_i }
  # Why: A set is checked every 60 s on nftables and every 5 s on the tool backends, and a report within two checks is accepted.
  limits = { "nftables" => 120, "ipset" => 10, "iptables" => 10 }

  %w[nftables ipset iptables].each do |backend|
    nft = backend == "nftables"
    daemon = firewall_fixture(backend, name: "stale-#{backend}")
    network = traffic_peer(daemon, hosts: ["#{host}/24"], peers: [kept, dropped, added].map { |address| "#{address}/24" })
    reach = ->(source) { network.fetch(:reach).call(source, host) }
    unit = daemon.fetch(:unit)
    require_success(daemon.fetch(:launch).call(unit), "start the #{backend} stale-copy fixture")
    starts = 0
    restart = lambda do
      starts += 1
      unit = "#{daemon.fetch(:unit_prefix)}-start-#{starts}.service"
      require_success(daemon.fetch(:launch).call(unit), "start #{unit}")
    end
    lines = lambda do
      command("journalctl", "-u", unit, "--no-pager", "-o", "json").output.lines.filter_map do |line|
        entry = JSON.parse(line)
        [Integer(entry.fetch("__REALTIME_TIMESTAMP")), entry.fetch("MESSAGE").to_s]
      rescue JSON::ParserError
        nil
      end
    end
    sets = -> { firewall_status(daemon).fetch("standing").fetch("sets") }
    copies = scratch_dir "copies-#{backend}"

    # Why: The first entry published becomes the set's probe, so both copies hold the element the presence check reads.
    [kept, dropped].each { |address| place_standing(daemon, address) }
    names = standing_names(daemon)
    token = standing_kernel(daemon).fetch("marker")
    raise "expected one marker element, found #{token.inspect}" unless token.size == 1

    if nft
      table = nft_table(daemon)
      File.write "#{copies}/ruleset.nft", firewall_kernel(daemon, "nft", "list", "ruleset")
      add = "add element inet #{table} #{names.fetch('hosts4')} { #{kept}, #{dropped} }\n" \
            "add element inet #{table} #{names.fetch('marker')} { #{token.first} }\n"
      File.write "#{copies}/live", add
      File.write "#{copies}/flush", "flush set inet #{table} #{names.fetch('hosts4')}\nflush set inet #{table} #{names.fetch('marker')}\n#{add}"
    else
      saved = firewall_kernel(daemon, "ipset", "save")
      File.write "#{copies}/sets", saved
      add = saved.lines.select { |line| line.start_with?("add #{names.fetch('hosts4')} ", "add #{names.fetch('marker')} ") }.join
      File.write "#{copies}/live", add
      File.write "#{copies}/flush", "flush #{names.fetch('hosts4')}\nflush #{names.fetch('marker')}\n#{add}"
      File.write "#{copies}/rules4", firewall_kernel(daemon, "iptables-save")
      File.write "#{copies}/rules6", firewall_kernel(daemon, "ip6tables-save")
    end
    load_copy = lambda do |name|
      nft ? firewall_kernel(daemon, "nft", "-f", "#{copies}/#{name}") : firewall_kernel(daemon, "ipset", "-exist", "-file", "#{copies}/#{name}", "restore")
    end
    release_standing(daemon, dropped)
    place_standing(daemon, added)

    holds "accepted: on #{backend} a restart over the daemon's own standing sets reloads nothing and confirms them" do
      before = standing_kernel(daemon).fetch("marker")
      require_success(command("systemctl", "stop", unit), "stop #{unit}")
      since = now_us.call
      restart.call
      wait_until(15, "every standing set confirmed after the restart") { sets.call.all? { |row| row.fetch("confirmed") } }
      reloaded = lines.call.any? { |at, text| at >= since && text.include?("is not confirmed") }
      kernel = standing_kernel(daemon)
      seen = [kept, dropped, added].map { |address| reach.call(address) }
      [!reloaded && kernel.fetch("marker") == before && kernel.fetch("hosts4") == [kept, added].sort && seen == %w[blocked open blocked],
       "reloaded=#{reloaded}; marker kept=#{kernel.fetch('marker') == before}; hosts4 #{kernel.fetch('hosts4').inspect}; A B C #{seen.join(' ')}"]
    end

    {
      "after a flush within one boot" => -> { load_copy.call("flush") },
      "over the live sets within one boot" => -> { load_copy.call("live") },
      "at boot before the daemon starts" => lambda do
        require_success(command("systemctl", "stop", unit), "stop #{unit}")
        if nft
          firewall_kernel daemon, "nft", "flush", "ruleset"
        else
          { "iptables" => "rules4", "ip6tables" => "rules6" }.each do |tool, file|
            File.read("#{copies}/#{file}").scan(/^\*(\w+)$/).flatten.each do |name|
              firewall_kernel daemon, tool, "-t", name, "-F"
              firewall_kernel daemon, tool, "-t", name, "-X"
            end
          end
          firewall_kernel daemon, "ipset", "destroy"
        end
        if nft
          firewall_kernel daemon, "nft", "-f", "#{copies}/ruleset.nft"
        else
          firewall_kernel daemon, "ipset", "-exist", "-file", "#{copies}/sets", "restore"
          firewall_kernel daemon, "iptables-restore", "#{copies}/rules4"
          firewall_kernel daemon, "ip6tables-restore", "#{copies}/rules6"
        end
        restart.call
      end
    }.each do |way, restore|
      holds "refused: on #{backend} an older copy restored #{way} is confirmed before #{added} drops and #{dropped} connects again" do
        since = now_us.call
        restore.call
        within_boot = way.include?("within one boot")
        flagged = nil
        wait_until(limits.fetch(backend) + 20, "hosts4 reported not confirmed") do
          flagged = lines.call.find { |at, text| at >= since && text.include?("standing set hosts4 is not confirmed (stale)") }
        end
        wait_until(30, "hosts4 confirmed again") do
          sets.call.find { |row| row.fetch("name") == "hosts4" }&.fetch("confirmed") &&
            lines.call.any? { |at, text| at > flagged.first && text.match?(/standing set hosts4 confirmed: 2 entries in \d+ ms/) }
        end
        seen = [kept, dropped, added].map { |address| reach.call(address) }
        kernel = standing_kernel(daemon)
        delay = (flagged.first - since) / 1_000_000.0
        checks = [seen == %w[blocked open blocked], kernel.fetch("hosts4") == [kept, added].sort, kernel.fetch("marker").size == 1,
                  kernel.fetch("marker") != token, !within_boot || delay <= limits.fetch(backend)]
        [checks.all?, format("not confirmed %.1f s after the restore; A B C %s; hosts4 %s; marker %s",
                             delay, seen.join(" "), kernel.fetch("hosts4").inspect, kernel.fetch("marker").inspect)]
      end
    end
  end
end
