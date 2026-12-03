# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that enforcement uses the connection address when a file record includes unrelated text.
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
end
