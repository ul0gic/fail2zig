#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a slow worker never blocks the event loop: admin and reload calls get deadline replies while status and stop still answer.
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
  body = ->(bantime) { <<~TOML }
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/fail2zig.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    firewall = "nftables"
    [defaults]
    bantime = #{bantime}
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML
  File.write config, body.call(600)
  on_exit { command "ip", "netns", "delete", netns }
  command "ip", "netns", "add", netns
  command "ip", "-n", netns, "link", "set", "lo", "up"
  start_daemon unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH], network: "NetworkNamespacePath=/run/netns/#{netns}"
  now = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  client = lambda do |*args, seconds: 15|
    began = now.call
    result = command("ip", "netns", "exec", netns, executable, "--socket", socket, "--output", "json", *args, seconds: seconds)
    [result, now.call - began, (JSON.parse(result.output) rescue {})]
  end
  main_pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip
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
    trace = background "strace", "-p", worker, "-qq", "-o", "/dev/null", "-e", "trace=pwrite64", "-e", "inject=pwrite64:delay_enter=6s:when=1"
    sleep 0.5
  end
  id_ok = ->(reply) { reply["request_id"].to_s.match?(/\A\h{64}\z/) }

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
    _, took, reply = ban
    [took.between?(2.8, 4.0) && reply["outcome"] == "pending" && id_ok.call(reply), format("%.2f s, outcome %s", took, reply["outcome"])]
  end

  holds "refused: status waiting on the worker while the ban is outstanding" do
    result, took, = status
    [result.success? && took < 1.0, format("status answered in %.2f s", took)]
  end

  holds "accepted: the ban's late outcome is audited under the same request id" do
    id = ban[2]["request_id"].to_s
    wait_until(15, "the late outcome") { journal(unit).include?("request=#{id} finished after its deadline reply") }
    audit = journal(unit).lines.grep(/audit:.*request=#{id}/).map { |l| l[/outcome=\w+/] }
    [audit == %w[outcome=pending outcome=applied], "audit outcomes #{audit.inspect}"]
  end

  holds "accepted: a reload held by a slow worker replies pending at its 2 s deadline and never claims the old generation" do
    File.write config, body.call(900)
    slow_worker.call
    _, took, reply = client.call("reload")
    text = reply["reasons"].to_a.join(" ")
    @reload_id = reply["request_id"].to_s
    [took.between?(1.8, 3.0) && reply["outcome"] == "pending" && id_ok.call(reply) && !text.match?(/kept|retained/),
     format("%.2f s, outcome %s: %s", took, reply["outcome"], text[0, 90])]
  end

  holds "accepted: the reload's late outcome is audited under the same request id" do
    wait_until(15, "the late reload outcome") { journal(unit).include?("request=#{@reload_id} finished after its deadline reply") }
    audit = journal(unit).lines.grep(/audit:.*request=#{@reload_id}/).map { |l| l[/outcome=\w+/] }
    [audit.first == "outcome=pending" && audit.size == 2 && audit.last != "outcome=pending", "audit outcomes #{audit.inspect}"]
  end

  holds "refused: SIGTERM waiting for a slow worker's request past a prompt stop" do
    slow_worker.call
    Thread.new { client.call("ban", "192.0.2.98", "--jail", "sshd") }
    sleep 1
    began = now.call
    command "systemctl", "stop", unit, seconds: 60
    took = now.call - began
    [took < 15, format("stopped in %.1f s", took)]
  end
end
