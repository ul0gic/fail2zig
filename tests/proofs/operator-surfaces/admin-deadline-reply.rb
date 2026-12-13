#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks deadline replies, responsive status, clean shutdown and the final audit of requests that outlive their replies.
# Holds: The daemon and its firewall live in a network namespace the proof creates and deletes; only its worker thread is traced.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-114" do
  token = SecureRandom.hex(4)
  netns = "f2z-proof-busy-#{token}"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  File.write "#{logs}/auth.log", ""
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  unit = "f2z-proof-busy-#{token}.service"
  body = ->(maxretry) { <<~TOML }
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/fail2zig.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [defaults]
    maxretry = #{maxretry}
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML
  File.write config, body.call(5)
  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  # Why: A transient unit can disappear before a post-stop query reads its main process exit.
  exit_report = 'ExecStopPost=/usr/bin/echo proof-exit ${SERVICE_RESULT} ${EXIT_CODE} ${EXIT_STATUS}'
  started = start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH],
                         network: "NetworkNamespacePath=/run/netns/#{netns}", extra: [exit_report]
  require_success(started, "start isolated daemon")
  now = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  client = lambda do |*args, seconds: 15|
    began = now.call
    result = command("ip", "netns", "exec", netns, executable, "--socket", socket, "--output", "json", *args, seconds: seconds)
    [result, now.call - began, (JSON.parse(result.output) rescue {})]
  end
  main_pid = require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read main pid").strip
  # Why: The daemon runs one event-loop thread (the main thread) and one storage worker, so the worker is the other task id.
  worker = (Dir.children("/proc/#{main_pid}/task") - [main_pid]).first
  # Why: strace delays only the traced thread's next state-file write (strace(1) inject delay_enter), leaving the event loop untouched.
  trace = nil
  slow_worker = lambda do
    # Why: A thread has one tracer at a time (ptrace(2)), so the previous trace detaches before the next attaches.
    if trace
      Process.kill(:TERM, trace) rescue nil
      Process.wait(trace) rescue nil
    end
    # Why: Startup can still be publishing sets, and an applied reload can leave storage rebuilding and refusing mutations.
    wait_until(15, "healthy storage and confirmed standing sets") do
      state = proof_json(client.call("status").first, "read worker readiness")
      sets = state.fetch("standing").fetch("sets")
      state.fetch("storage") == "healthy" && !sets.empty? && sets.all? { |row| row.fetch("confirmed") }
    end
    trace = background "strace", "-p", worker, "-qq", "-o", "/dev/null", "-e", "trace=pwrite64", "-e", "inject=pwrite64:delay_enter=6s:when=1"
    wait_until(5, "the worker delay to attach") { File.readlines("/proc/#{worker}/status").include?("TracerPid:\t#{trace}\n") }
  end
  id_ok = ->(reply) { reply["request_id"].to_s.match?(/\A\h{64}\z/) }
  unit_log = -> { require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read unit journal").lines(chomp: true) }
  outcomes = lambda do |id, lines = unit_log.call|
    lines.grep(/audit:.*request=#{id}\b/).map { |line| line[/outcome=(\w+)/, 1] }
  end

  holds "setup: the daemon runs one event loop and one worker thread" do
    tasks = Dir.children("/proc/#{main_pid}/task")
    [tasks.size == 2 && !worker.nil?, "tasks #{tasks.sort.join(", ")}; worker #{worker}"]
  end

  ban = nil
  status = nil
  holds "accepted: a ban held by a slow worker gets a pending reply at its 3 s deadline, with a request id" do
    slow_worker.call
    thread = Thread.new { client.call("ban", "192.0.2.99", "--jail", "sshd") }
    sleep 1
    status = client.call("status", seconds: 5)
    ban = thread.value
    result, took, reply = ban
    [result.status.exitstatus == 5 && took.between?(2.8, 4.0) && reply["outcome"] == "pending" && id_ok.call(reply),
     format("%.2f s, outcome %s", took, reply["outcome"])]
  end

  holds "refused: status waiting on the worker while the ban is outstanding" do
    result, took, = status
    [result.success? && took < 1.0, format("status answered in %.2f s", took)]
  end

  holds "accepted: the ban's late outcome is audited under the same request id" do
    id = ban[2]["request_id"].to_s
    wait_until(15, "the late outcome") { outcomes.call(id).size >= 2 }
    audit = outcomes.call(id)
    [audit == %w[pending applied], "audit outcomes #{audit.inspect}"]
  end

  holds "accepted: a reload held by a slow worker replies pending at its 2 s deadline and never claims the old generation" do
    File.write config, body.call(6)
    slow_worker.call
    result, took, reply = client.call("reload")
    text = reply["reasons"].to_a.join(" ")
    @reload_id = reply["request_id"].to_s
    [result.status.exitstatus == 5 && took.between?(1.8, 3.0) && reply["outcome"] == "pending" && id_ok.call(reply) && !text.match?(/kept|retained/),
     format("%.2f s, outcome %s: %s", took, reply["outcome"], text[0, 90])]
  end

  holds "accepted: the reload's late outcome is audited under the same request id" do
    wait_until(15, "the late reload outcome") { outcomes.call(@reload_id).size >= 2 }
    audit = outcomes.call(@reload_id)
    [audit == %w[pending applied], "audit outcomes #{audit.inspect}"]
  end

  holds "refused: SIGTERM waiting for a slow worker's request past a prompt stop" do
    slow_worker.call
    # Why: A pause completes in the delayed transaction, while a ban can still need another worker turn for confirmation.
    result, _, reply = client.call("jail", "pause", "sshd")
    unless result.status.exitstatus == 5 && reply["outcome"] == "pending" && id_ok.call(reply)
      raise "expected a pending pause, exit #{result.status.exitstatus.inspect}, outcome #{reply['outcome'].inspect}, #{reply['reasons'].inspect}"
    end
    id = reply.fetch("request_id")
    wait_until(2, "the pending pause audit") { !outcomes.call(id).empty? }
    raise "pause was not outstanding" unless outcomes.call(id) == ["pending"]
    began = now.call
    require_success(command("systemctl", "stop", unit, seconds: 60), "stop isolated daemon")
    took = now.call - began
    lines = []
    wait_until(5, "the main process exit") do
      lines = unit_log.call
      lines.any? { |line| line.start_with?("proof-exit ") }
    end
    exit_line = lines.grep(/^proof-exit /)
    audit = outcomes.call(id, lines)
    [took < 15 && exit_line == ["proof-exit success exited 0"] && audit == %w[pending applied],
     format("stopped in %.2f s, %s, audit %s", took, exit_line.inspect, audit.inspect)]
  end
end
