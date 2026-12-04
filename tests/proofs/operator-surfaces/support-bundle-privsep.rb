#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a root support-bundle run reads only the journal as root and drops to the fail2zig account before any config or state read.
# Holds: The traced bundle reads a log-only transient daemon the proof creates; the trace and bundle are removed when the proof ends.

require "securerandom"
require_relative "../proof"

Proof.run "CTL-098" do
  unit = "f2z-proof-privsep-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  out = scratch_dir "out"
  config = "#{run_dir}/config.toml"
  state = "#{run_dir}/state.sqlite"
  trace = "#{out}/trace.txt"

  File.write "#{logs}/auth.log", ""
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{state}"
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
  start_daemon unit, config

  accepts "a root bundle run completes under a system-call trace" do
    command "strace", "-f", "-qq", "-e", "trace=openat,setgroups,setresgid,setresuid,setuid,clone,clone3,fork,vfork,renameat2",
            "-o", trace, executable, "support-bundle", "--out", "#{out}/bundle.json", "--config", config,
            "--socket", "#{run_dir}/fail2zig.sock", "--log-lines", "20", seconds: 60
  end

  lines = File.exist?(trace) ? File.readlines(trace) : []
  root_pid = lines.first.to_s.split.first
  child_pid = lines.grep(/^#{root_pid} (clone|clone3|fork|vfork)\(/).map { |l| l[/= (\d+)\s*$/, 1] }.compact.find do |pid|
    lines.any? { |l| l.start_with?("#{pid} setresuid(") }
  end
  sensitive = ->(l) { l.include?(config) || l.include?(state) }

  holds "refused: the root process opening the configuration or the state file" do
    root_reads = lines.select { |l| l.start_with?("#{root_pid} openat(") && sensitive.call(l) }
    [!root_pid.nil? && root_reads.empty?, root_reads.empty? ? "root pid #{root_pid} never opened them" : root_reads.first.strip[0, 120]]
  end

  holds "accepted: the child drops groups, gid and uid before its first configuration or state read" do
    mine = lines.select { |l| l.start_with?("#{child_pid} ") }
    order = %w[setgroups( setresgid( setresuid(].map { |call| mine.index { |l| l.include?(" #{call}") } }
    first_read = mine.index { |l| l.include?("openat(") && sensitive.call(l) }
    ok = !child_pid.nil? && order.none?(&:nil?) && order == order.sort && first_read && order.last < first_read
    [ok, "child #{child_pid}: drop calls at #{order.inspect}, first config or state read at #{first_read.inspect}"]
  end

  holds "refused: the child regaining root" do
    attempt = lines.find { |l| l.start_with?("#{child_pid} setuid(0)") }
    [attempt.to_s.include?("EPERM"), attempt.to_s.strip[0, 80]]
  end

  holds "accepted: the root process only writes and renames the bundle after the fork" do
    after = lines.drop_while { |l| !(l.start_with?("#{root_pid} ") && l[/= #{child_pid}\s*$/]) }.select { |l| l.start_with?("#{root_pid} ") }
    opened = after.select { |l| l.include?("openat(") }.map { |l| l[/"([^"]+)"/, 1] }.compact
    renamed = after.any? { |l| l.include?("renameat2(") && l.include?("bundle.json") }
    [renamed && opened.all? { |path| path.start_with?(out) }, "after fork root opened #{opened.inspect}; renamed=#{renamed}"]
  end
end
