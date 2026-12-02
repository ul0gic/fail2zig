#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the daemon keeps sending READY=1 after a failed first send and stops once a send succeeds.
# Holds: The daemon under test is a log-only transient unit in its own network namespace, so the host's service manager state is untouched.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-091" do
  unit = "f2z-proof-ready-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  notify_dir = scratch_dir "notify"
  logs = scratch_dir "logs"
  notify = "#{notify_dir}/notify.sock"
  received = "#{notify_dir}/received.txt"
  config = "#{run_dir}/config.toml"

  File.write "#{logs}/auth.log", ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{run_dir}/fail2zig.sock"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML

  journal = -> { command("journalctl", "-u", unit, "--no-pager", "-o", "cat").output }

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  # Why: The proof owns NOTIFY_SOCKET, absent at first so the first send fails (sd_notify(3)); systemd itself only accepts its own cgroup.
  accepts "the daemon starts with its notification socket missing" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=exec", "--setenv=NOTIFY_SOCKET=#{notify}",
            "--property=User=fail2zig", "--property=Group=fail2zig", "--property=PrivateNetwork=yes",
            executable, "--config", config
  end

  holds "refused: a failed first READY send is not counted as delivered" do
    wait_until(15, "the failed READY send to be logged") { journal.call.include?("sd_notify READY failed") }
    [true, journal.call.lines.grep(/sd_notify READY failed/).first.to_s.strip]
  end

  background "ruby", "-rsocket", "-e", <<~RUBY, notify, received
    server = Socket.new(:UNIX, :DGRAM)
    server.bind(Socket.sockaddr_un(ARGV[0]))
    File.chmod(0o666, ARGV[0])
    File.open(ARGV[1], "a") do |out|
      loop { out.puts(server.recv(4096).tr("\\n", " ")); out.flush }
    end
  RUBY

  holds "accepted: READY=1 arrives once the notification socket exists" do
    wait_until(15, "READY=1 at the notification socket") { File.exist?(received) && File.read(received).include?("READY=1") }
    [true, File.read(received).lines.grep(/READY=1/).first.to_s.strip[0, 120]]
  end

  holds "accepted: the daemon records the late delivery once and stops resending" do
    sleep 3
    count = File.read(received).scan("READY=1").size
    logged = journal.call.include?("sd_notify READY delivered after an earlier failed send")
    [logged && count == 1, "READY=1 received #{count} time(s); delivery logged=#{logged}"]
  end
end
