# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks periodic kernel evidence and whether individual confirmations stay unknown while readback is stale.
# Holds: Read failures affect only transient unit mounts and never change the kernel ruleset.

require_relative "../proof"

Proof.run "CTL-003" do
  { "nftables" => 60, "ipset" => 5, "iptables" => 5 }.each do |backend, cadence|
    fault = nil
    properties = []
    unless backend == "nftables"
      tools = scratch_dir "reader-#{backend}"
      fault = "#{tools}/fail"
      helper_state = scratch_dir "reader-state-#{backend}", mode: 0o700, owner: "fail2zig"
      one_shot = "#{helper_state}/exit-once"
      repeated = "#{helper_state}/exit-each"
      observed = "#{tools}/attempted"
      exit_observed = "#{helper_state}/exit-attempted"
      File.write observed, ""
      File.write exit_observed, ""
      chown "fail2zig", observed
      chown "fail2zig", exit_observed
      bin = backend == "ipset" ? "/usr/sbin/ipset" : "/usr/sbin/iptables"
      real = "#{tools}/#{File.basename(File.realpath(bin))}"
      wrapper = "#{tools}/read"
      FileUtils.cp bin, real, preserve: true
      condition = backend == "ipset" ? 'ARGV.first == "save"' : 'File.basename($0) == "iptables" && ARGV.include?("-S")'
      File.write wrapper, <<~RUBY
        #!/usr/bin/ruby
        if (File.exist?(#{one_shot.inspect}) || File.exist?(#{repeated.inspect})) && #{condition}
          File.unlink(#{one_shot.inspect}) if File.exist?(#{one_shot.inspect})
          File.write(#{exit_observed.inspect}, "exited\n", mode: "a")
          exit 1
        end
        if File.exist?(#{fault.inspect}) && #{condition}
          File.write(#{observed.inspect}, "started\n", mode: "a")
          sleep 30
          exit 1
        end
        exec([#{real.inspect}, File.basename($0)], *ARGV)
      RUBY
      File.chmod 0o755, wrapper
      properties << "BindReadOnlyPaths=#{wrapper}:#{File.realpath(bin)}"
    end

    daemon = firewall_fixture(backend, extra: properties)
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start #{backend} fixture")
    peer = "192.0.2.103"
    firewall_failures daemon.fetch(:live), [peer]
    holds "accepted: #{backend} renews complete kernel evidence without a mutation" do
      wait_until(25, "initial confirmed peer and fresh readback") do
        firewall_status(daemon).fetch("knowledge") == "fresh" && firewall_peers(daemon) == [peer] &&
          firewall_owners_match?(daemon, [peer])
      end
      first = firewall_status(daemon).fetch("confirmed_at_us")
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      wait_until(cadence + 12, "#{backend} periodic readback") do
        row = firewall_status(daemon)
        row.fetch("knowledge") == "fresh" && row.fetch("confirmed_at_us") > first
      end
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      [firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer],
       format("fresh confirmation renewed in %.2f s with the same kernel member", elapsed)]
    end

    next unless fault

    holds "refused: #{backend} treats retained readback as fresh across helper failure" do
      unchanged = firewall_status(daemon).fetch("active_bans")
      File.write fault, ""
      stale = nil
      wait_until(25, "the stalled helper's stale observation") do
        row = firewall_status(daemon)
        if File.size(observed).positive? && row.fetch("knowledge") == "stale"
          stale = row
        end
      end
      still_owned = firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer]
      File.unlink fault
      wait_until(20, "fresh helper readback after the fault") do
        row = firewall_status(daemon)
        row.fetch("knowledge") == "fresh" && row.fetch("confirmed_at_us") > stale.fetch("confirmed_at_us")
      end
      [stale.fetch("protection") == "degraded" && stale.fetch("active_bans") == unchanged && unchanged == 1 && still_owned,
       "stalled helper witnessed; stale count=#{stale.fetch('active_bans')}; fresh readback recovered"]
    ensure
      File.unlink fault if File.exist?(fault)
    end

    holds "accepted: #{backend} retries a helper that exits nonzero once" do
      before = firewall_status(daemon).fetch("confirmed_at_us")
      File.write one_shot, ""
      wait_until(15, "the one-shot nonzero helper exit") { File.size(exit_observed).positive? }
      stale = nil
      wait_until(15, "stale readback after the one-shot exit") do
        row = firewall_status(daemon)
        stale = row if row.fetch("knowledge") == "stale"
      end
      wait_until(cadence + 12, "fresh readback after the one-shot exit") do
        row = firewall_status(daemon)
        row.fetch("knowledge") == "fresh" && row.fetch("confirmed_at_us") > before
      end
      row = firewall_status(daemon)
      no_intervention = !journal(daemon.fetch(:unit)).match?(/intervention/i)
      [stale.fetch("storage") == "healthy" && row.fetch("storage") == "healthy" && no_intervention &&
         firewall_peers(daemon) == [peer] &&
         firewall_owners_match?(daemon, [peer]),
       "one nonzero helper exit observed; stale storage=#{stale.fetch('storage')}; recovered storage=#{row.fetch('storage')}; " \
       "intervention journaled=#{!no_intervention}; owner and kernel still agree"]
    ensure
      File.unlink one_shot if File.exist?(one_shot)
    end

    holds "refused: #{backend} reports live placements as confirmed or absent while readback is stale" do
      client = daemon.fetch(:client)
      confirmations = lambda do
        jails = proof_json(client.call("jails"), "read jail counts")
        live = jails.find { |row| row.fetch("name") == "live" } || raise("missing live jail")
        placements = proof_json(client.call("list", "--jail", "live"), "list live placements")
        [live.fetch("active_bans"), placements.map { |row| [row.fetch("ip"), row.fetch("confirmed"), row.fetch("enforced")] }.sort]
      end
      before = confirmations.call
      exits = File.readlines(exit_observed).size
      # Why: A single failed read can recover between the status, jails and list queries.
      File.write repeated, ""
      stale = nil
      wait_until(15, "a completed helper failure and stale inventory") do
        row = firewall_status(daemon)
        stale = row if File.readlines(exit_observed).size >= exits + 2 && row.fetch("knowledge") == "stale"
      end
      original = confirmations.call
      added = "192.0.2.104"
      peers = [peer, added]
      firewall_failures daemon.fetch(:live), [added]
      wait_until(15, "the second placement while helper reads fail") { firewall_owners_match?(daemon, peers) }
      pending = confirmations.call
      kernel = firewall_peers(daemon)
      retained = firewall_status(daemon)
      File.unlink repeated
      recovered = nil
      wait_until(20, "both placements to reach the kernel after a fresh read") do
        row = firewall_status(daemon)
        next false unless row.values_at("knowledge", "active_bans") == ["fresh", 2] && row.fetch("confirmed_at_us") > stale.fetch("confirmed_at_us")

        recovered = confirmations.call
        recovered == [2, peers.map { |ip| [ip, true, true] }] && firewall_peers(daemon) == peers
      end
      kept = [stale, retained].all? do |row|
        row.values_at("knowledge", "protection", "active_bans", "confirmed_at_us") == ["stale", "degraded", 1, stale.fetch("confirmed_at_us")]
      end
      [before == [1, [[peer, true, true]]] && kept && kernel == [peer] && original == [nil, [[peer, nil, nil]]] &&
         pending == [nil, peers.map { |ip| [ip, nil, nil] }],
       "before=#{before.inspect}, retained inventory=#{kept}, kernel=#{kernel.inspect}, stale=#{original.inspect}, " \
       "after new placement=#{pending.inspect}, recovered=#{recovered.inspect}"]
    ensure
      File.unlink repeated if File.exist?(repeated)
    end
  end
end
