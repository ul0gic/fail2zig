# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Compares an independent file driver ledger with active bans, closed records and kernel state after seeded process deaths.
# Holds: The driver, writer lock, process signals and firewall reads belong to the campaign fixture.

require "timeout"
require_relative "../proof"

Proof.run "CTL-007" do
  holds "refused: crash and restart lose or replay a decision or publish a mixed policy" do
    Timeout.timeout(570) do
      seed = Integer(ENV.fetch("FAIL2ZIG_CRASH_SEED", "20261203"))
      random = Random.new(seed)
      clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
      puts "crash campaign seed=#{seed}"
      fixture = firewall_fixture("nftables", name: "crash")
      config = fixture.fetch(:config)
      retired_log = File.join(File.dirname(fixture.fetch(:live)), "retiring.log")
      File.write retired_log, ""
      base = File.read(config).sub("maxretry = 1", "maxretry = 2")
      retiring = <<~TOML
        [jails.retiring]
        filter = "sshd"
        source = "file"
        timestamp = "undated"
        logpath = ["#{retired_log}"]
      TOML
      File.write config, base + retiring
      client = fixture.fetch(:client)
      serial = 0
      unit = nil
      restart = lambda do |phase|
        serial += 1
        unit = "#{fixture.fetch(:unit_prefix)}-#{serial}.service"
        status = fixture.fetch(:launch).call(unit)
        unless status.success?
          puts require_success(command("journalctl", "-u", unit, "--no-pager", "-n", "45", "-o", "cat"), "read failed restart journal")
          raise "#{phase}: service did not notify readiness (launcher exit #{status.status.exitstatus})"
        end
        puts "#{phase}: ready at restart #{serial}"
      end
      kill = lambda do |phase|
        require_success(command("systemctl", "kill", "--kill-who=main", "--signal=KILL", unit), "kill campaign daemon")
        wait_until(8, "the killed campaign daemon to exit") do
          require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read killed PID").strip == "0"
        end
        restart.call(phase)
      end
      ledger = {}
      ledger_gate = Mutex.new
      driver = nil
      failures = []
      record = lambda do |name, pass, observation|
        puts "#{name}: #{pass ? 'pass' : 'fail'}; #{observation}"
        failures << name unless pass
      end
      history = lambda do
        cursor = nil
        items = []
        loop do
          args = ["history", "--limit", "256"]
          args.concat(["--cursor", cursor]) if cursor
          page = proof_json(client.call(*args), "read campaign history page")
          items.concat(page.fetch("items"))
          next_cursor = page["next_cursor"]
          break unless next_cursor

          raise "history cursor did not advance" if next_cursor == cursor

          cursor = next_cursor
        end
        items
      end
      audit = lambda do |phase, expected, inactive|
        kernel = listed = confirming_read = nil
        begin
          wait_until(35, "campaign effects to converge at #{phase}") do
            kernel = firewall_peers(fixture)
            listed = firewall_owners(fixture)
            confirming_read = firewall_peers(fixture)
            (expected - inactive - kernel).empty? && kernel == confirming_read
          end
        ensure
          puts "#{phase}: kernel peers=#{kernel&.length}; listed peers=#{listed&.length}; " \
               "second kernel count=#{confirming_read&.length}; expected live=#{(expected - inactive).length}"
        end
        all_known = ledger_gate.synchronize { ledger.keys }
        expected_present = expected - inactive
        closed = open = nil
        # Why: History pages closed records only, so each ban is counted once from the active list or from history, read between equal pages.
        wait_until(10, "a list read between two equal history reads at #{phase}") do
          closed = history.call
          open = firewall_owners(fixture)
          history.call == closed
        end
        counts = Hash.new(0)
        open.each { |peer| counts[peer] += 1 }
        closed.each { |item| counts[item.fetch("entry")] += 1 }
        missing = expected.reject { |peer| counts[peer] == 1 }
        duplicates = counts.select { |_, count| count > 1 }
        unexpected = counts.keys - all_known
        orphaned = kernel - listed
        absent = listed - kernel
        record.call("#{phase} history", missing.empty? && duplicates.empty? && unexpected.empty?,
                    "one ban required=#{expected.length}; missing or repeated=#{missing.first(8).inspect}; " \
                    "duplicate counts=#{duplicates.to_a.first(8).inspect}; unexpected=#{unexpected.first(8).inspect}")
        record.call("#{phase} ownership", orphaned.empty? && absent.empty?,
                    "orphan rules=#{orphaned.first(8).inspect}; missing rules=#{absent.first(8).inspect}")
        retired = kernel & inactive
        nonledger = kernel - all_known
        record.call("#{phase} ledger/kernel", (expected_present - kernel).empty? && nonledger.empty? && retired.empty?,
                    "verified live=#{expected_present.length}; nonledger=#{nonledger.first(8).inspect}; retired=#{retired.first(8).inspect}")
      end
      write_pair = lambda do |path, peer|
        ledger_gate.synchronize do
          firewall_failures path, [peer, peer]
          ledger[peer] = clock.call
        end
      end
      settings = lambda do
        payload = proof_json(client.call("config"), "read the effective campaign configuration")
        [firewall_status(fixture).fetch("generation"), payload.fetch("global").values_at("log_level", "history_max_matches")]
      end

      begin
        restart.call("initial start")
        paths = fixture.values_at(:live, :short)
        driver = Thread.new do
          120.times do |index|
            write_pair.call(paths[index % paths.length], "192.0.2.#{index + 1}")
            sleep 0.12
          end
        end
        3.times do |index|
          delay = random.rand(0.6..1.8)
          sleep delay
          expected = ledger_gate.synchronize { ledger.keys }
          record.call("kill #{index + 1} workload", driver.alive? && !expected.empty?,
                      "written threshold crossings=#{expected.length}; seeded delay=#{format('%.3f', delay)} s")
          kill.call("random kill #{index + 1}")
          audit.call("random kill #{index + 1}", expected, [])
        end
        driver.value
        audit.call("driver complete", ledger.keys, [])

        original = base + retiring
        proposed = original.sub("[global]\n", "[global]\nlog_level = \"warn\"\nhistory_max_matches = 7\n")
        File.write config, proposed
        require_success(client.call("reload"), "admit the proposed generation for comparison")
        new_policy = settings.call
        wait_until(12, "storage after admitting the proposed policy") { firewall_status(fixture).fetch("storage") == "healthy" }
        File.write config, original
        require_success(client.call("reload"), "restore the original generation")
        old_policy = settings.call
        record.call("generation fixtures", old_policy.first != new_policy.first && old_policy.last != new_policy.last,
                    "old=#{old_policy.inspect}; new=#{new_policy.inspect}")
        wait_until(12, "storage before the interrupted reload") { firewall_status(fixture).fetch("storage") == "healthy" }

        pending_reload = nil
        state = File.join(File.dirname(config), "state.sqlite")
        Open3.popen3("timeout", "15", "sqlite3", "-batch", "-bail", state) do |input, output, errors, child|
          input.puts "BEGIN IMMEDIATE;\nSELECT 'locked';"
          input.flush
          raise "scratch database did not grant the reload fixture lock" unless IO.select([output], nil, nil, 5) && output.gets&.strip == "locked"

          File.write config, proposed
          pending_reload = Thread.new { client.call("reload") }
          wait_until(2, "a live reload request and busy worker under the scratch write lock") do
            busy = firewall_status(fixture).fetch("worker_busy")
            pending_reload.alive? && busy
          end
          require_success(command("systemctl", "kill", "--kill-who=main", "--signal=KILL", unit), "interrupt the live reload")
          input.puts "ROLLBACK;\n.quit"
          input.close
          raise "scratch reload lock failed: #{errors.read}" unless child.value.success?
        end
        result = pending_reload.value
        record.call("reload cut", !result.success?, "interrupted reload exit=#{result.status.exitstatus}")
        restart.call("interrupted reload")
        recovered = settings.call
        # Why: The API promises a reload is published whole, not that a cold start reuses the generation id a live reload minted.
        record.call("reload recovery", [old_policy.last, new_policy.last].include?(recovered.last), "recovered=#{recovered.inspect}")
        audit.call("reload recovery", ledger.keys, [])

        retiring_peers = Array.new(384) { |index| "198.18.#{index / 256}.#{index % 256}" }
        before_retirement = firewall_status(fixture).fetch("committed_records")
        ledger_gate.synchronize do
          firewall_failures retired_log, retiring_peers.flat_map { |peer| [peer, peer] }
          at = clock.call
          retiring_peers.each { |peer| ledger[peer] = at }
        end
        old_partial = "192.0.2.249"
        firewall_failures retired_log, [old_partial]
        wait_until(70, "the retiring jail's prepared owner group") do
          kernel = firewall_peers(fixture)
          committed = firewall_status(fixture).fetch("committed_records")
          (retiring_peers - kernel).empty? && committed >= before_retirement + 2 * retiring_peers.length + 1
        end
        without_jail = File.read(config).split("[jails.retiring]", 2).first
        File.write config, without_jail
        retirement = Thread.new { client.call("reload") }
        remaining = nil
        wait_until(18, "an independently observed in-progress retirement") do
          remaining = (firewall_peers(fixture) & retiring_peers).size
          remaining.positive? && remaining < retiring_peers.length
        end
        record.call("retirement cut", true, "retiring rules still installed=#{remaining} of #{retiring_peers.length}")
        kill.call("interrupted retirement")
        retirement.value
        audit.call("retirement recovery", ledger.keys, retiring_peers)

        File.truncate retired_log, 0
        File.write config, without_jail + retiring
        require_success(client.call("reload"), "readmit the retired jail")
        wait_until(12, "healthy storage after fresh admission") { firewall_status(fixture).fetch("storage") == "healthy" }
        before = firewall_status(fixture).fetch("committed_records")
        firewall_failures retired_log, [old_partial]
        wait_until(15, "the first fresh failure to commit") { firewall_status(fixture).fetch("committed_records") > before }
        peer_absent = !firewall_peers(fixture).include?(old_partial)
        owners_absent = !firewall_owners(fixture).include?(old_partial)
        record.call("readmitted retry state", peer_absent && owners_absent,
                    "first fresh failure kernel absent=#{peer_absent}; list absent=#{owners_absent}")
        firewall_failures retired_log, [old_partial]
        ledger[old_partial] = clock.call
        audit.call("final ledger", ledger.keys, retiring_peers)
      ensure
        driver&.join
      end
      [failures.empty?, "seed=#{seed}; threshold crossings=#{ledger.length}; failed observations=#{failures.inspect}"]
    end
  end
end
