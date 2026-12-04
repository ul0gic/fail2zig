# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that file and journal records send only the typed connection address to the firewall.
# Holds: All observed enforcement is confined to the proof daemon's private network namespace.

require_relative "../proof"

Proof.run "CTL-037" do
  log = "#{scratch_dir('logs')}/auth.log"
  File.write log, ""
  _, _, unit = isolated_file_daemon <<~TOML
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML
  user_text = "user;192.0.2.72"
  line = ->(peer) { "Failed password for invalid user #{user_text} from #{peer} port 43210 ssh2\n" }
  addresses = -> { isolated_nft_addresses(unit) }
  trace = "#{scratch_dir('trace')}/exec"
  pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read unit PID"))
  raise "#{unit} has no main process" unless pid.positive?

  tracer = background "strace", "-f", "-qq", "-e", "trace=execve,execveat", "-o", trace, "-p", pid.to_s
  attached = lambda do
    tasks = Dir.glob("/proc/#{pid}/task/*/status")
    !tasks.empty? && tasks.all? { |path| File.read(path)[/^TracerPid:\s+(\d+)/, 1] == tracer.to_s }
  end
  wait_until(5, "the exec observer to attach to the daemon") { attached.call }
  holds "accepted: only the connection peer reaches the kernel" do
    File.write log, line.call("192.0.2.71"), mode: "a"
    wait_until(12, "the typed peer") { addresses.call.include?("192.0.2.71") }
    inventory = addresses.call
    execs = File.size(trace)
    [inventory == ["192.0.2.71"] && attached.call && execs.zero?, "kernel peers=#{inventory.inspect}; exec trace bytes=#{execs}"]
  end

  holds "refused: unrelated user text supplies a scope when the peer is malformed" do
    File.write log, line.call("192.0.2.999") + line.call("192.0.2.73"), mode: "a"
    wait_until(12, "the valid record following the malformed peer") { addresses.call.include?("192.0.2.73") }
    inventory = addresses.call
    execs = File.size(trace)
    [inventory == ["192.0.2.71", "192.0.2.73"] && attached.call && execs.zero?,
     "kernel peers=#{inventory.inspect}; exec trace bytes=#{execs}"]
  end

  [["ipset", "file"], ["iptables", "file"], ["nftables", "journald"]].each do |backend, source|
    holds "accepted: #{source} records enforce only the typed peer through #{backend}" do
      fixture = firewall_fixture(backend, name: "typed-#{backend}")
      config = fixture.fetch(:config)
      logger = "/usr/bin/logger"
      if source == "journald"
        text = File.read(config)
        file_jail = "source = \"file\"\ntimestamp = \"undated\"\nlogpath = [\"#{fixture.fetch(:live)}\"]"
        File.write config, text.sub(file_jail, "source = \"journald\"\njournal_executables = [\"#{logger}\"]")
      end
      require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start #{backend} typed input fixture")
      accepted = %w[192.0.2.174 192.0.2.176]
      records = [line.call(accepted.first), line.call("192.0.2.999"), line.call(accepted.last)]
      observe = -> { wait_until(20, "the valid peer after the malformed record") { firewall_peers(fixture).include?(accepted.last) } }
      if source == "journald"
        Open3.popen3(logger, "-t", "sshd") do |input, _output, errors, child|
          input.write(records.join)
          input.flush
          begin
            observe.call
          ensure
            input.close
          end
          raise "trusted local journal writer failed: #{errors.read}" unless child.value.success?
        end
      else
        File.write fixture.fetch(:live), records.join
        observe.call
      end
      peers = firewall_peers(fixture)
      dumps = case backend
              when "nftables" then [firewall_kernel(fixture, "nft", "list", "ruleset")]
              when "iptables" then [firewall_kernel(fixture, "iptables-save"), firewall_kernel(fixture, "ip6tables-save")]
              when "ipset" then [firewall_kernel(fixture, "ipset", "save"), firewall_kernel(fixture, "iptables-save")]
              end
      marker_present = dumps.any? { |dump| dump.include?(user_text) || dump.include?("192.0.2.72") }
      owners = firewall_owners(fixture)
      checks = [peers == accepted, owners == accepted, !marker_present]
      [checks.all?, "kernel peers=#{peers.inspect}; owners=#{owners.inspect}; user marker in rules=#{marker_present}"]
    end
  end
end
