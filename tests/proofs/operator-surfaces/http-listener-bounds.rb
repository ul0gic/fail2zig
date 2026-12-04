#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the HTTP listener retires an idle connection without other traffic and keeps serving a held connection through a burst.
# Holds: The listener runs in the daemon's own network namespace and every client is started inside it, so no host port is opened.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-097" do
  unit = "f2z-proof-http-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  work = scratch_dir "work"
  config = "#{run_dir}/config.toml"

  File.write "#{logs}/auth.log", ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{run_dir}/fail2zig.sock"
    metrics_enabled = true
    metrics_bind = "127.0.0.1"
    metrics_port = 9100
    [defaults]
    enforce = false
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log"]
  TOML

  inside = lambda do |*args, seconds: 30|
    pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip
    command "nsenter", "--net=/proc/#{pid}/ns/net", *args, seconds: seconds
  end

  start_daemon unit, config

  accepts "the health route answers inside the daemon's namespace", with: "HTTP/1.1" do
    inside.call "curl", "-s", "-i", "http://127.0.0.1:9100/api/health"
  end

  # Why: The client sends nothing, so only the listener's own deadline timer can close it; the read deadline is 5 s.
  holds "refused: an idle connection kept open past the read deadline with no other traffic" do
    result = inside.call "ruby", "-rsocket", "-e",
                         's = TCPSocket.new("127.0.0.1", 9100); t = Time.now; s.read; printf("%.1f", Time.now - t)'
    seconds = result.output.to_f
    [seconds >= 4.5 && seconds <= 8.0, "closed after #{result.output.strip} s"]
  end

  holds "accepted: a held connection is served after a burst of 40 requests" do
    held = "#{work}/held.txt"
    script = 's = TCPSocket.new("127.0.0.1", 9100); sleep 2; s.write("GET /api/health HTTP/1.1\r\nHost: x\r\n\r\n"); ' \
             'File.write(ARGV[0], s.gets.to_s)'
    pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip
    background "nsenter", "--net=/proc/#{pid}/ns/net", "ruby", "-rsocket", "-e", script, held
    sleep 0.3
    inside.call "bash", "-c", "seq 40 | xargs -P 40 -I{} curl -s -o /dev/null http://127.0.0.1:9100/api/health"
    wait_until(10, "the held connection's answer") { File.exist?(held) && !File.read(held).empty? }
    line = File.read(held).strip
    [line.start_with?("HTTP/1.1 200") || line.start_with?("HTTP/1.1 503"), line]
  end
end
