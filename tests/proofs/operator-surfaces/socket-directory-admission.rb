# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks denial of daemon service for untrusted socket parents and recovery after restoring them.
# Holds: The socket and both transient identities belong to a scratch fixture.

require "timeout"
require_relative "../proof"

Proof.run "CTL-118" do
  daemon = firewall_fixture("nftables")
  dir = scratch_dir "socket", owner: "fail2zig", mode: 0o750
  path = "#{dir}/control.sock"
  config = daemon.fetch(:config)
  text = File.read(config).sub(/^socket_path = .+$/, %Q(socket_path = "#{path}"))
  File.write config, text.sub("metrics_enabled = false", "metrics_enabled = true")
  health = lambda do
    response = require_success(daemon.fetch(:kernel).call("curl", "--silent", "--show-error", "--max-time", "3", "--write-out", "\n%{http_code}",
                                                         "http://127.0.0.1:9100/api/health"), "query private health endpoint")
    body, _, code = response.rpartition("\n")
    [Integer(code), JSON.parse(body)]
  end
  [
    ["world-open", 0o777, uid("fail2zig")],
    ["foreign-owned", 0o750, uid("nobody")]
  ].each do |name, mode, owner|
    holds "refused: the daemon serves in a #{name} socket directory" do
      File.chown owner, nil, dir
      File.chmod mode, dir
      unit = "#{daemon.fetch(:unit_prefix)}-#{name}.service"
      start = daemon.fetch(:launch).call(unit)
      refused, code = fixture_refused_exit(unit, start)
      outsider = fail2zig "--socket", path, "status", as: "nobody"
      log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read socket refusal journal")
      named = log.lines.any? { |line| line.include?(path) } && log.include?("refusing to start")
      [refused && outsider.status.exitstatus == 3 && !File.socket?(path) && named,
       "daemon exit=#{code}; outsider exit=#{outsider.status.exitstatus}; socket absent and path diagnosed"]
    end
  end
  live = "#{daemon.fetch(:unit_prefix)}-restored.service"
  holds "accepted: after directory restoration the daemon serves again" do
    File.chown uid("fail2zig"), nil, dir
    File.chmod 0o750, dir
    require_success(daemon.fetch(:launch).call(live), "start with safe socket parent")
    reply = proof_json(fail2zig("--socket", path, "--output", "json", "status"), "query restored socket")
    [File.socket?(path) && reply.fetch("storage") == "healthy", "restored socket answers"]
  end

  running_pid = nil
  main_pid = -> { require_success(command("systemctl", "show", live, "--property=MainPID", "--value"), "read socket fixture PID").strip }
  holds "refused: opening a running socket directory leaves new accepts and readiness available" do
    wait_until(12, "healthy socket admission before the mode change") do
      code, payload = health.call
      code == 200 && payload.fetch("ready") == true
    end
    running_pid = main_pid.call
    raise "fixture has no running daemon" unless Integer(running_pid).positive?

    File.chmod 0o777, dir
    # Why: A kernel socket bypasses the client's own directory check and observes the daemon's accept decision.
    refused = begin
      Timeout.timeout(4) { UNIXSocket.open(path) { |socket| socket.read(1).nil? } }
    rescue Errno::ECONNRESET, Errno::ECONNREFUSED
      true
    rescue Timeout::Error
      false
    end
    diagnostic = /ipc: socket path '#{Regexp.escape(path)}' no longer trustworthy \(([^)\n]+)\); refusing new connections$/
    code = ready = admin = reason = nil
    begin
      wait_until(12, "readiness and the journal to report live socket refusal") do
        code, payload = health.call
        ready = payload.fetch("ready")
        admin = payload.fetch("components").fetch("admin")
        logs = require_success(command("journalctl", "-u", live, "--no-pager", "-o", "cat"), "read live socket refusal")
        reason = logs[diagnostic, 1]
        [code == 503, ready == false, admin == "degraded", !reason.nil?].all?
      end
    ensure
      puts "raw accept refused=#{refused}; HTTP #{code.inspect}; ready=#{ready.inspect}; admin=#{admin.inspect}; reason=#{reason.inspect}"
    end
    [refused, "raw accept refused=#{refused}"]
  ensure
    File.chmod 0o750, dir
  end

  holds "accepted: restoring the directory recovers socket admission without restart" do
    wait_until(12, "healthy socket admission after repairing the directory") do
      code, payload = health.call
      code == 200 && payload.fetch("ready") == true
    end
    status = proof_json(fail2zig("--socket", path, "--output", "json", "status"), "query repaired live socket")
    [status.fetch("storage") == "healthy" && main_pid.call == running_pid,
     "HTTP 200 after repair; preserved daemon PID=#{running_pid}"]
  end
end
