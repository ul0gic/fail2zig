#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves start and reload admit the configuration by the same rules, apply a level-only change, and refuse colliding paths.
# Holds: Every daemon under test is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "fileutils"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-095" do
  token = SecureRandom.hex(4)
  unit = "f2z-proof-config-#{token}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  state = "#{run_dir}/state.sqlite"
  File.write "#{logs}/auth.log", ""

  body = lambda do |level: "info", maxretry: nil, log_target: nil, extra_jail: nil|
    text = <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{state}"
      socket_path = "#{socket}"
      metrics_enabled = false
      log_level = "#{level}"
    TOML
    text += %(log_target = "#{log_target}"\n) if log_target
    text += "[defaults]\nenforce = false\n"
    text += "maxretry = #{maxretry}\n" if maxretry
    text += <<~TOML
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{logs}/auth.log"]
    TOML
    text += %([jails.extra]\nfilter = "sshd"\nsource = "file"\ntimestamp = "undated"\nlogpath = ["#{extra_jail}"]\n) if extra_jail
    text
  end
  # Why: The daemon reads its configuration as the fail2zig account, so the shipped root:fail2zig 0640 layout is the default here.
  write_config = lambda do |text, mode: 0o640, group: "fail2zig"|
    File.write config, text
    File.chmod mode, config
    FileUtils.chown "root", group, config
  end
  reload = -> { fail2zig("--socket", socket, "reload").output }
  # Why: A refused start never becomes ready, so the unit's own journal is where the refusal is read.
  refused_start = lambda do |path, text|
    name = "f2z-proof-config-#{token}-#{SecureRandom.hex(2)}.service"
    start_daemon name, path
    sleep 1
    journal(name).include?(text) ? journal(name).lines.grep(/#{Regexp.escape(text)}/).first.to_s.strip : "no '#{text}' in the journal"
  end

  write_config.call body.call
  accepts("the daemon starts on the shipped root:fail2zig 0640 configuration") { start_daemon unit, config }

  holds "refused: world-writable startup config with a named path and repair" do
    open_config = "#{run_dir}/open.toml"
    open_state = "#{run_dir}/open.sqlite"
    open_socket = "#{run_dir}/open.sock"
    File.write open_config, body.call.sub(state, open_state).sub(socket, open_socket)
    File.chmod 0o666, open_config
    other = "f2z-proof-config-#{token}-world.service"
    started = start_daemon other, open_config
    code = Integer(require_success(command("systemctl", "show", other, "--property=ExecMainStatus", "--value"), "read exit class"))
    output = require_success(command("journalctl", "-u", other, "--no-pager", "-o", "cat"), "read configuration refusal")
    diagnostic = output.lines.find { |line| line.include?("config: #{open_config}: world-writable (mode 0666); refusing to start") }
    [!started.success? && code == 2 && diagnostic && diagnostic.include?("chmod 0640") &&
       !File.exist?(open_state) && !File.socket?(open_socket), "exit=#{code}; #{diagnostic&.strip}"]
  end

  holds "refused: a reload while the configuration is writable by a non-root group" do
    FileUtils.chown "root", "fail2zig", config
    File.chmod 0o660, config
    output = reload.call
    write_config.call body.call
    [output.include?("ConfigGroupWritable") || output.include?("non-root group"), output.lines.grep(/rejected|config:/).first.to_s.strip]
  end

  holds "accepted: a reload while the configuration is writable only by the root group" do
    write_config.call body.call, mode: 0o664, group: "root"
    output = reload.call
    write_config.call body.call
    [!output.include?("rejected"), output.lines.first.to_s.strip]
  end

  holds "accepted: a reload that changes only the log level applies it" do
    write_config.call body.call(level: "debug")
    output = reload.call
    shown = fail2zig("--socket", socket, "--output", "plain", "config").output
    [output.include?("applied") && shown.match?(/log_level\s+debug/), output.lines.first.to_s.strip]
  end

  # Why: A committed reload rebuilds storage for a moment; a second reload in that window must wait for it, not be refused.
  holds "accepted: a second reload sent during the first one's storage rebuild applies" do
    maxretry = 4
    write_config.call body.call(level: "info", maxretry: maxretry)
    first = reload.call
    during = status_json(socket).fetch("storage")
    write_config.call body.call(level: "debug", maxretry: maxretry)
    second = reload.call
    after = status_json(socket).fetch("storage")
    shown = proof_json(fail2zig("--socket", socket, "--output", "json", "config"), "read the final configuration")
    applied = first.include?("applied") && second.include?("applied")
    log_level = shown.dig("global", "log_level")
    sshd = shown.fetch("jails").find { |jail| jail.fetch("name") == "sshd" }
    effective_maxretry = sshd&.fetch("maxretry")
    config_matches = log_level == "debug" && effective_maxretry == maxretry
    [applied && during == "recovering" && after == "healthy" && config_matches,
     "first=#{first.lines.first.to_s.strip}; storage before second=#{during}; second=#{second.lines.first.to_s.strip}; " \
     "storage after second=#{after}; observed log_level=#{log_level.inspect}; sshd.maxretry=#{effective_maxretry.inspect}; " \
     "expected log_level=debug and sshd.maxretry=#{maxretry}: #{config_matches}"]
  end

  holds "refused: a reload that adds a watched path equal to the state file" do
    write_config.call body.call(level: "debug", extra_jail: state)
    output = reload.call
    write_config.call body.call(level: "debug")
    [output.include?("are the same file"), output.lines.grep(/same file|rejected/).first.to_s.strip]
  end

  holds "refused: a start whose log target is a watched path" do
    other = "#{run_dir}/collide.toml"
    File.write other, body.call(log_target: "#{logs}/auth.log").sub(state, "#{run_dir}/collide.sqlite").sub(socket, "#{run_dir}/collide.sock")
    File.chmod 0o640, other
    FileUtils.chown "root", "fail2zig", other
    line = refused_start.call(other, "are the same file")
    [line.include?("same file"), line]
  end

  holds "refused: a start through a symbolic link to the configuration" do
    File.symlink config, "#{run_dir}/link.toml"
    line = refused_start.call("#{run_dir}/link.toml", "symbolic link")
    [line.include?("symbolic link"), line]
  end

  holds "refused: a start on a FIFO instead of a configuration file, without blocking" do
    File.mkfifo "#{run_dir}/fifo.toml"
    line = refused_start.call("#{run_dir}/fifo.toml", "not a regular file")
    [line.include?("not a regular file"), line]
  end
end
