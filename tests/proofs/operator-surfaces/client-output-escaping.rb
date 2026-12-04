#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves configured values carrying terminal escapes or newlines reach the operator escaped, and JSON output stays valid.
# Holds: The daemon under test is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-089" do
  unit = "f2z-proof-escape-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  hostile = "#{logs}/a\e[31mb\nc.log"
  plain = "#{logs}/plain.log"

  # Why: The config reader keeps a raw ESC byte and decodes the \n escape in a basic string, so the daemon stores both control bytes.
  hostile_toml = "#{logs}/a\e[31mb\\nc.log"
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.hostile]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{hostile_toml}"]
    [jails.ordinary]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{plain}"]
  TOML

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  accepts "the daemon starts with a configured path holding an escape sequence" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=PrivateNetwork=yes", executable, "--config", config
  end

  plain_output = fail2zig("--socket", socket, "--output", "plain", "config").output

  holds "refused: plain output carries no raw escape byte or embedded newline" do
    line = plain_output.lines.find { |entry| entry.start_with?("jail.hostile.logpath") }.to_s
    [!plain_output.include?("\e") && line.include?("\\x1B[31mb\\nc.log"), line.strip]
  end

  holds "accepted: an ordinary configured path prints unchanged" do
    line = plain_output.lines.find { |entry| entry.start_with?("jail.ordinary.logpath") }.to_s
    [line.strip.end_with?(plain), line.strip]
  end

  holds "accepted: JSON output parses and returns the exact configured bytes" do
    text = fail2zig("--socket", socket, "--output", "json", "config").output
    strings = []
    walk = lambda do |value|
      case value
      when Hash then value.each_value { |inner| walk.call(inner) }
      when Array then value.each { |inner| walk.call(inner) }
      when String then strings << value
      end
    end
    walk.call(JSON.parse(text))
    [strings.any? { |value| value.include?(hostile) } && !text.include?("\e"), "#{text.bytesize} bytes of valid JSON"]
  rescue JSON::ParserError => e
    [false, "invalid JSON: #{e.message[0, 80]}"]
  end
end
