#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the primary configuration is admitted only within its size limit, with a safe mode, valid syntax, known keys, sane values.
# Holds: Validation runs offline and the one start is a log-only transient unit in its own namespace; nothing installed is touched.

require "fileutils"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-073" do
  token = SecureRandom.hex(4)
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  File.write "#{logs}/auth.log", ""
  base = <<~TOML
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
  # Why: The shipped layout is root:fail2zig 0640, so every case starts from it and changes one property.
  write = lambda do |name, text, mode: 0o640|
    path = "#{run_dir}/#{name}.toml"
    File.write path, text
    FileUtils.chown "root", "fail2zig", path
    File.chmod mode, path
    path
  end
  validate = ->(path) { command executable, "--validate-config", "--config", path }
  line_of = ->(result, text) { result.output.lines.grep(/#{Regexp.escape(text)}/).first.to_s.strip[0, 160] }

  holds "accepted: the shipped root:fail2zig 0640 configuration validates" do
    result = validate.call(write.call("ok", base))
    [result.success? && result.output.include?("config: OK"), line_of.call(result, "config:")]
  end

  holds "refused: a start on a world-writable configuration" do
    path = write.call("world", base, mode: 0o666)
    unit = "f2z-proof-parse-#{token}.service"
    start_daemon unit, path
    sleep 1
    line = journal(unit).lines.grep(/world-writable \(mode 0666\)/).first.to_s.strip
    [line.include?("refusing to start"), line.empty? ? "no world-writable refusal in the journal" : line[0, 160]]
  end

  holds "refused: an unknown key, reported at its file, line and column" do
    path = write.call("unknown", base + "proof_unknown_key = 1\n")
    result = validate.call(path)
    expected = "#{path}:#{base.lines.size + 1}:1: UnknownKey (key 'proof_unknown_key'"
    [!result.success? && result.output.include?(expected), line_of.call(result, "UnknownKey")]
  end

  holds "refused: invalid TOML syntax, reported at its location" do
    path = write.call("syntax", base + "maxretry = = 3\n")
    result = validate.call(path)
    [!result.success? && result.output.include?("#{path}:#{base.lines.size + 1}:") && result.output.include?("UnexpectedToken"),
     line_of.call(result, "UnexpectedToken")]
  end

  holds "refused: an out-of-range value" do
    result = validate.call(write.call("range", base.sub("enforce = false\n", "enforce = false\nmaxretry = 0\n")))
    [!result.success? && result.output.include?("maxretry: must be between 1 and 128"), line_of.call(result, "maxretry")]
  end

  holds "refused: a configuration over the 16 MiB size limit, without parsing it" do
    path = write.call("large", base + ("#" * 999 + "\n") * 17_000)
    began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = validate.call(path)
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - began
    [!result.success? && result.output.include?("FileTooLarge"), format("%s after %.2f s", line_of.call(result, "FileTooLarge"), took)]
  end
end
