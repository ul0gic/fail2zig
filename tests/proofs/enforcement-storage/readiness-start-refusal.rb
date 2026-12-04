# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that state admission failure has the startup refusal exit and never publishes readiness or an admin socket.
# Holds: The notification socket and foreground log-only daemon use fixture paths.

require_relative "../proof"

Proof.run "CTL-066" do
  run = scratch_dir "ready-state", owner: "fail2zig", mode: 0o700
  logs = scratch_dir "logs"
  notify_dir = scratch_dir "notify"
  log = "#{logs}/auth.log"
  config = "#{run}/config.toml"
  socket = "#{run}/control.sock"
  notify = "#{notify_dir}/notify.sock"
  state_dir = "#{run}/state"
  File.write log, ""
  Dir.mkdir state_dir, 0o700
  chown "fail2zig", state_dir
  File.write config, <<~TOML
    [global]
    state_file = "#{state_dir}/db.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML

  receiver = Socket.new(:UNIX, :DGRAM)
  receiver.bind(Socket.sockaddr_un(notify))
  File.chmod 0o666, notify
  on_exit { receiver.close }
  received_ready = lambda do
    while IO.select([receiver], nil, nil, 0)
      return true if receiver.recv(4096).lines.any? { |line| line.chomp == "READY=1" }
    end
    false
  end

  holds "refused: a daemon without writable state exits before serving" do
    File.chmod 0o500, state_dir
    result = command "env", "NOTIFY_SOCKET=#{notify}", executable, "--config", config, as: "fail2zig"
    ready = received_ready.call
    served = File.socket?(socket)
    [result.status.exitstatus == 1 && !ready && !served,
     "exit=#{result.status.exitstatus}; READY=#{ready}; socket=#{served}; #{result.first_line}"]
  ensure
    File.chmod 0o700, state_dir
  end

  holds "accepted: the same fixture serves after state access is restored" do
    unit = "f2z-proof-restored-#{File.basename(File.dirname(run)).delete_prefix('f2z-proof.')}.service"
    require_success(start_daemon(unit, config), "start with writable state")
    status = proof_json(fail2zig("--socket", socket, "--output", "json", "status"), "read restored status")
    [status.fetch("storage") == "healthy" && File.socket?(socket), "storage healthy and socket answers"]
  end
end
