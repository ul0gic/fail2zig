# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks periodic kernel evidence on all backends and controlled helper-read failures.
# Holds: Read failures affect only transient unit mounts and never change the kernel ruleset.

require_relative "../proof"

Proof.run "CTL-003" do
  { "nftables" => 60, "ipset" => 5, "iptables" => 5 }.each do |backend, cadence|
    fault = nil
    properties = []
    unless backend == "nftables"
      tools = scratch_dir "reader-#{backend}"
      fault = "#{tools}/fail"
      observed = "#{tools}/attempted"
      File.write observed, ""
      chown "fail2zig", observed
      bin = backend == "ipset" ? "/usr/sbin/ipset" : "/usr/sbin/iptables"
      real = "#{tools}/#{File.basename(File.realpath(bin))}"
      wrapper = "#{tools}/read"
      FileUtils.cp bin, real, preserve: true
      condition = backend == "ipset" ? 'ARGV.first == "save"' : 'File.basename($0) == "iptables" && ARGV.include?("-S")'
      File.write wrapper, <<~RUBY
        #!/usr/bin/ruby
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
  end
end
