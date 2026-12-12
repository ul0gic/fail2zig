#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves READY follows admission and recovery with bounded extensions, announced reload and stop, and no READY from a failed start.
# Holds: Every daemon is a log-only transient unit in its own network namespace with a proof-owned notification socket.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-066" do
  token = SecureRandom.hex(4)
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  notify_dir = scratch_dir "notify"
  logs = scratch_dir "logs"
  notify = "#{notify_dir}/notify.sock"
  received = "#{notify_dir}/received.txt"
  socket = "#{run_dir}/fail2zig.sock"
  log = "#{logs}/auth.log"
  File.write log, ""
  File.write received, ""
  body = lambda do |state: "#{run_dir}/state.sqlite", log_level: "info", extra: ""|
    <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{state}"
      socket_path = "#{socket}"
      metrics_enabled = false
      log_level = "#{log_level}"
      [defaults]
      enforce = false
      maxretry = 3
      #{extra}
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{log}"]
    TOML
  end
  config = "#{run_dir}/config.toml"
  File.write config, body.call
  # Why: Under timestamp = "undated" the sshd filter matches the message body alone, so the lines carry no syslog prefix.
  failure = "Failed password for root from 192.0.2.10 port 50022 ssh2\n"

  background "ruby", "-rsocket", "-e", <<~RUBY, notify, received
    server = Socket.new(:UNIX, :DGRAM)
    server.bind(Socket.sockaddr_un(ARGV[0]))
    File.chmod(0o666, ARGV[0])
    File.open(ARGV[1], "a") do |out|
      loop { out.puts(server.recv(4096).tr("\\n", " ")); out.flush }
    end
  RUBY
  wait_until(5, "the notification socket") { File.socket?(notify) }
  messages = -> { File.read(received).lines.map(&:strip) }
  # Why: The proof owns NOTIFY_SOCKET (sd_notify(3)), since systemd accepts notifications only from its own cgroup's main process.
  launch = lambda do |name, path|
    unit = "f2z-proof-notify-#{token}-#{name}.service"
    on_exit { command "systemctl", "stop", unit; command "systemctl", "reset-failed", unit }
    command "systemd-run", "--unit=#{unit}", "--property=Type=exec", "--setenv=NOTIFY_SOCKET=#{notify}",
            "--property=User=fail2zig", "--property=Group=fail2zig", "--property=PrivateNetwork=yes",
            executable, "--config", path
    unit
  end

  holds "refused: a start that fails admission claiming READY" do
    bad = "#{run_dir}/bad.toml"
    File.write bad, body.call(state: "#{run_dir}/missing/state.sqlite")
    File.chmod 0o644, bad
    before = messages.call.size
    unit = launch.call("bad", bad)
    wait_until(10, "the refused start to exit") { journal(unit).match?(/status=\d+\//) }
    sent = messages.call.drop(before)
    [sent.none? { |m| m.include?("READY=1") }, "#{journal(unit).lines.grep(/status=/).first.to_s.strip[0, 100]}; sent #{sent.inspect}"]
  end

  unit = nil
  holds "accepted: READY=1 is sent once admission completes, and status answers at that moment" do
    unit = launch.call("live", config)
    wait_until(15, "READY=1") { messages.call.any? { |m| m.include?("READY=1") } }
    state = status_json(socket)
    [state["state"] == "log-only" && state["storage"] == "healthy", "state #{state["state"]}, storage #{state["storage"]}"]
  end

  restart_sent = []
  holds "accepted: after a restart on a state with 400 decisions, READY=1 comes once with every decision recovered" do
    peers = Array.new(400) { |n| "198.18.#{n / 250}.#{n % 250 + 1}" }
    history = lambda do
      decisions = []
      cursor = nil
      loop do
        args = ["--jail", "sshd", "--limit", "256"]
        args.concat(["--cursor", cursor]) if cursor
        page = proof_json(fail2zig("--socket", socket, "--output", "json", "history", *args), "read sshd history")
        items = page.fetch("items")
        items.each do |row|
          raise "unexpected end #{row.fetch("end").inspect} in log-only history" unless row.fetch("end") == "log_only"

          decisions << [row.fetch("entry").delete_suffix("/32"), row.fetch("id")]
        end
        cursor = page["next_cursor"]
        break unless cursor
        raise "unexpected continuation after #{decisions.size} decisions" if items.empty? || decisions.size >= peers.size
      end
      decisions.sort
    end
    File.write log, peers.map { |peer| "Failed password for root from #{peer} port 50022 ssh2\n" * 3 }.join, mode: "a"
    wait_until(30, "400 decisions") { status_json(socket).fetch("decisions_total", 0) >= 400 }
    stored = history.call
    seeded = stored.map(&:first) == peers.sort && stored.map(&:last).uniq.size == peers.size
    require_success(command("systemctl", "stop", unit, seconds: 20), "stop the seeded daemon")
    before = messages.call.size
    unit = launch.call("restarted", config)
    wait_until(30, "READY=1 after the restart") { messages.call.drop(before).any? { |m| m.include?("READY=1") } }
    recovered = history.call
    restart_sent = messages.call.drop(before)
    ready = restart_sent.count { |m| m.include?("READY=1") }
    [seeded && recovered == stored && ready == 1,
     "sshd history #{stored.size} before stop, #{recovered.size} at READY; expected peers and unique IDs #{seeded}; same records #{recovered == stored}; READY=1 sent #{ready} times"]
  end

  holds "refused: a restart reaches READY without a startup extension and its step, or extends past 30 seconds" do
    first_ready = restart_sent.index { |m| m.include?("READY=1") }.to_i
    extensions = restart_sent.first(first_ready).filter_map { |m| m[/EXTEND_TIMEOUT_USEC=(\d+) STATUS=(\S.*)/] && [$1.to_i, $2] }
    bounded = extensions.all? { |usec, _| usec.between?(1, 30_000_000) }
    [!extensions.empty? && bounded, "extensions before READY #{extensions.inspect[0, 160]}"]
  end

  holds "accepted: a valid reload by SIGHUP is announced with RELOADING=1 then READY=1" do
    File.write config, body.call(log_level: "warn")
    before = messages.call.size
    require_success(command("systemctl", "kill", "--kill-who=main", "--signal=HUP", unit), "send SIGHUP for the valid configuration")
    wait_until(10, "RELOADING then READY") do
      sent = messages.call.drop(before)
      reloading = sent.index { |m| m.include?("RELOADING=1") }
      ready = sent.index { |m| m.include?("READY=1") }
      reloading && ready && reloading < ready
    end
    level = proof_json(fail2zig("--socket", socket, "--output", "json", "config"), "read the reloaded configuration").fetch("global").fetch("log_level")
    [level == "warn", "log_level #{level}; #{messages.call.drop(before).join(" | ")[0, 140]}"]
  end

  holds "refused: an invalid configuration on SIGHUP announcing a reload" do
    File.write config, body.call(log_level: "warn", extra: "proof_unknown_key = 1")
    before = messages.call.size
    generation = status_json(socket).fetch("generation")
    require_success(command("systemctl", "kill", "--kill-who=main", "--signal=HUP", unit), "send SIGHUP for the invalid configuration")
    sleep 2
    sent = messages.call.drop(before)
    same = status_json(socket).fetch("generation") == generation
    File.write config, body.call(log_level: "warn")
    [sent.empty? && same, "sent #{sent.inspect}; generation unchanged #{same}"]
  end

  holds "accepted: SIGTERM sends STOPPING=1, exits 0 and removes the control socket" do
    before = messages.call.size
    command "systemctl", "stop", unit, seconds: 20
    stopping = messages.call.drop(before).any? { |m| m.include?("STOPPING=1") }
    # Why: A transient unit is unloaded once inactive, so its exit is read from the manager's journal lines for the unit.
    clean = journal(unit).include?("Deactivated successfully") && !journal(unit).match?(/status=\d+\//)
    [stopping && clean && !File.exist?(socket), "STOPPING #{stopping}, clean exit #{clean}, socket left #{File.exist?(socket)}"]
  end
end
