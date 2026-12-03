# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks empty journal poll pacing and continued ingestion after a successful child writes stderr.
# Holds: Only the transient unit sees the substitute journal reader, and the host's journal reader is untouched.

require_relative "../proof"

Proof.run "CTL-039" do
  dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  fixture = scratch_dir "reader"
  reader = "#{fixture}/journalctl"
  trace = "#{dir}/empty-polls"
  emit = "#{fixture}/emit"
  resumed = "#{dir}/resumed"
  cursor = "proof-successful-stderr-cursor"
  noise = "private fixture warning whose text must be discarded\n"
  config = "#{dir}/config.toml"
  socket = "#{dir}/fail2zig.sock"
  unit = "f2z-proof-#{File.basename(File.dirname(dir)).delete_prefix('f2z-proof.')}.service"

  File.write reader, <<~RUBY
    #!/usr/bin/ruby
    require "json"
    if ARGV.any? { |arg| arg.start_with?("--since", "--cursor", "--after-cursor") }
      if File.exist?(#{emit.inspect})
        $stderr.write(#{noise.inspect})
        after_cursor = ARGV.any? { |arg| arg.start_with?("--after-cursor") }
        if ARGV.any? { |arg| arg.include?(#{cursor.inspect}) }
          File.write(#{resumed.inspect}, "resumed\\n", mode: "a")
        end
        unless after_cursor
          puts JSON.generate("__CURSOR" => #{cursor.inspect}, "__REALTIME_TIMESTAMP" => File.read(#{emit.inspect}),
                             "_MACHINE_ID" => File.read("/etc/machine-id").strip, "_UID" => "0", "_TRANSPORT" => "syslog",
                             "_EXE" => "/usr/sbin/sshd", "_COMM" => "sshd", "SYSLOG_IDENTIFIER" => "sshd",
                             "MESSAGE" => "Failed password for root from 192.0.2.39 port 50022 ssh2")
        end
      else
        File.write(#{trace.inspect}, Process.clock_gettime(Process::CLOCK_MONOTONIC).to_s + "\\n", mode: "a")
      end
    end
  RUBY
  File.chmod 0o755, reader
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    metrics_enabled = false
    state_file = "#{dir}/state.sqlite"
    socket_path = "#{socket}"
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "journald"
    journal_executables = ["/usr/sbin/sshd"]
  TOML
  require_success(start_daemon(unit, config, extra: ["BindReadOnlyPaths=#{reader}:/usr/bin/journalctl"]), "start journal proof")

  calls = -> { File.file?(trace) ? File.readlines(trace).map { |line| Float(line) } : [] }
  holds "accepted: an empty journal is polled again without pausing its source" do
    wait_until(10, "three successful empty child calls") { calls.call.length >= 3 }
    result = fail2zig "--socket", socket, "jails", "--output", "json"
    jail = proof_json(result, "read journal jail").find { |row| row.fetch("name") == "sshd" }
    [jail.fetch("source_healthy") && !jail.fetch("source_paused"), "empty polls=#{calls.call.length}; healthy=#{jail.fetch('source_healthy')}"]
  end

  holds "refused: a new poll starts less than one second after an empty poll" do
    wait_until(10, "four successful empty child calls") { calls.call.length >= 4 }
    intervals = calls.call.first(4).each_cons(2).map { |before, after| after - before }
    [intervals.all? { |seconds| seconds >= 1.0 }, "intervals=#{intervals.map { |seconds| format('%.3f s', seconds) }.join(', ')}"]
  end

  holds "accepted: exit zero with stderr commits the journal entry and keeps the source healthy" do
    status = -> { proof_json(fail2zig("--socket", socket, "status", "--output", "json"), "read journal progress") }
    before = status.call.fetch("committed_records")
    File.write emit, (Time.now.to_r * 1_000_000).to_i.to_s
    wait_until(12, "the journal entry to commit and its cursor to be reused") do
      status.call.fetch("committed_records") == before + 1 && File.file?(resumed) && File.readlines(resumed).size >= 2
    end
    result = fail2zig "--socket", socket, "jails", "--output", "json"
    jail = proof_json(result, "read journal stderr status").find { |row| row.fetch("name") == "sshd" }
    logs = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read journal stderr warning")
    counted = logs.lines.grep(/stderr.*\b#{noise.bytesize}\b|\b#{noise.bytesize}\b.*stderr/i)
    discarded = [logs, result.output].none? { |output| output.include?(noise.chomp) }
    [jail.fetch("source_healthy") && !jail.fetch("source_paused") && jail.fetch("source_stderr_present") &&
       counted.size == 1 && discarded,
     "entry committed and cursor reused; healthy=#{jail.fetch('source_healthy')}; stderr present=#{jail.fetch('source_stderr_present')}; " \
     "byte-count warnings=#{counted.size}; raw stderr discarded from output=#{discarded}"]
  end
end
