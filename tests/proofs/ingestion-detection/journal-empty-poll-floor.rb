# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks journal pacing, output pressure, child failure recovery and sibling file progress.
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

  %w[stdout timeout nonzero].each_with_index do |mode, index|
    holds "refused: a #{mode} journal child holds the worker or survives its read" do
      child_dir = scratch_dir "child-#{mode}", owner: "fail2zig"
      child_reader = "#{child_dir}/journalctl"
      armed = "#{child_dir}/armed"
      attempts = "#{child_dir}/attempts"
      File.write(child_reader, <<~RUBY)
        #!/usr/bin/ruby
        if File.exist?(#{armed.inspect}) && ARGV.any? { |arg| arg.start_with?("--since", "--cursor", "--after-cursor") }
          File.write(#{attempts.inspect}, "#{mode} " + Process.pid.to_s + " " +
                     Process.clock_gettime(Process::CLOCK_MONOTONIC).to_s + "\n", mode: "a")
          case #{mode.inspect}
          when "stdout"
            chunk = "x" * 65_536
            256.times { STDOUT.write(chunk) }
          when "timeout"
            sleep 30
          when "nonzero"
            exit 23
          end
        end
      RUBY
      File.chmod 0o755, child_reader
      fixture = firewall_fixture("nftables", name: "journal-#{mode}", extra: ["BindReadOnlyPaths=#{child_reader}:/usr/bin/journalctl"])
      File.open(fixture.fetch(:config), "a") do |file|
        file.write <<~TOML
          [jails.journal_fixture]
          filter = "sshd"
          source = "journald"
          journal_executables = ["/usr/sbin/sshd"]
        TOML
      end
      require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start #{mode} journal fixture")
      child_calls = lambda do
        next [] unless File.file?(attempts)

        File.readlines(attempts).filter_map do |line|
          _, pid, at = line.split
          [Integer(pid), Float(at)] if line.end_with?("\n")
        end
      end
      jail_status = lambda do
        proof_json(fixture.fetch(:client).call("jails"), "read journal child health").find { |row| row.fetch("name") == "journal_fixture" }
      end
      File.write armed, ""
      wait_until(10, "a #{mode} child invocation") { !child_calls.call.empty? }
      first_pid = child_calls.call.first.first
      peer = "192.0.2.#{181 + index}"
      firewall_failures fixture.fetch(:live), [peer]
      first_reaped = false
      first_status = nil
      begin
        wait_until(20, "the journal child to be reaped and the file jail to decide") do
          first_reaped = !File.exist?("/proc/#{first_pid}")
          first_status = jail_status.call
          kernel = firewall_peers(fixture)
          first_reaped && kernel.include?(peer)
        end
      ensure
        puts "#{mode}: pid=#{first_pid}; gone=#{first_reaped}; file peer=#{peer}; journal=#{first_status&.slice('source_healthy', 'source_paused', 'cause', 'source_exit_code').inspect}"
      end
      if mode == "stdout"
        next [first_reaped, "stdout pressure child reaped; file jail reached the kernel"]
      end

      expected_cause = mode == "timeout" ? "JournalTimeout" : "JournalChildFailed"
      first_cause = first_status.fetch("cause")
      if mode == "timeout"
        next [first_cause == expected_cause && first_status.fetch("source_healthy") == false,
              "unhealthy journal cause=#{first_cause.inspect}; timed-out child reaped"]
      end

      final_status = nil
      later_peer = "192.0.2.184"
      sent = false
      begin
        wait_until(360, "nonzero journal retries to reach a paused source") do
          final_status = jail_status.call
          if !sent && child_calls.call.length >= 6
            firewall_failures fixture.fetch(:live), [later_peer]
            sent = true
          end
          final_status.fetch("source_paused")
        end
      ensure
        puts "nonzero: attempts=#{child_calls.call.length}; final status=#{final_status&.slice('source_paused', 'cause', 'source_exit_code').inspect}"
      end
      rows = child_calls.call
      intervals = rows.each_cons(2).map { |previous, current| current.last - previous.last }
      delays = [1, 2, 4, 8, 16] + [30] * [intervals.size - 5, 0].max
      paced = intervals.zip(delays).map { |actual, minimum| actual >= minimum }.all?
      leftovers = rows.map(&:first).select { |pid| File.exist?("/proc/#{pid}") }
      peers = firewall_peers(fixture)
      checks = [first_cause == expected_cause, first_status.fetch("source_healthy") == false,
                first_status.fetch("source_exit_code") == 23, final_status.fetch("cause") == expected_cause,
                [12, 13].include?(rows.length), paced, leftovers.empty?, peers == [peer, later_peer]]
      [checks.all?, "retry intervals=#{intervals.map { |seconds| seconds.round(3) }.inspect}; unreaped pids=#{leftovers.inspect}; file peers=#{peers.inspect}"]
    end
  end
end
