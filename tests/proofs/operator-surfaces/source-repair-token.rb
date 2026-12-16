#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves repair-source resumes a paused source once per token, replays the same token without change, and refuses reused tokens.
# Holds: The daemon is a log-only transient unit in its own network namespace, so the host firewall and service are untouched.

require "json"
require "securerandom"
require "shellwords"
require_relative "../proof"

Proof.run "CTL-046" do
  token = SecureRandom.hex(4)
  dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  log = "#{logs}/auth.log"
  other = "#{logs}/other.log"
  [log, other].each { |path| File.write path, "" }
  config = "#{dir}/custom config's.toml"
  socket = "#{dir}/fail2zig.sock"
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    maxretry = 3
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
    [jails.other]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{other}"]
  TOML
  # Why: Under timestamp = "undated" the sshd filter matches the message body alone, so the lines carry no syslog prefix.
  failure = "Failed password for root from 192.0.2.10 port 50022 ssh2\n"
  start_daemon "f2z-proof-repair-#{token}.service", config
  status = -> { status_json(socket) }
  repair = ->(jail, path, tok) { fail2zig("repair-source", "--config", config, "--jail", jail, "--source", path, "--token", tok, "--acknowledge-truncation") }
  first_line = ->(result) { result.output.lines.map(&:strip).reject(&:empty?).first.to_s[0, 140] }

  File.write log, failure * 2, mode: "a"
  File.write other, failure, mode: "a"
  wait_until(10, "the first lines") { status.call.fetch("committed_records", 0) >= 3 }
  File.truncate log, 0
  File.write log, "truncated\n"
  wait_until(10, "the truncated source to pause") { status.call.fetch("paused_sources", 0) == 1 }
  printed = status.call.fetch("sources", []).first.to_h.fetch("repair", "")
  status_text = fail2zig("--socket", socket, "status").output
  raise "text status suggestion differs from JSON status" unless !printed.empty? && status_text.include?(printed)
  printed_args = Shellwords.split(printed)
  raise "status did not print a repair-source command" unless printed_args.shift == "fail2zig"
  token_index = printed_args.index("--token")
  issued = token_index && printed_args[token_index + 1]
  raise "status command omitted its token" unless issued && !issued.empty?
  expected_args = ["repair-source", "--config", config, "--jail", "sshd", "--source", log, "--token", issued, "--acknowledge-truncation"]
  raise "status command arguments do not match this fixture" unless printed_args == expected_args

  holds "accepted: the token printed by status resumes the paused source and later failures count" do
    result = fail2zig(*printed_args)
    immediate = fail2zig(*printed_args)
    File.write log, failure * 3, mode: "a"
    wait_until(10, "a decision after the repair") { status.call.fetch("decisions_total", 0) >= 1 }
    [result.success? && immediate.success? && immediate.output.include?("replayed; nothing changed now") && status.call.fetch("paused_sources", 1).zero?,
     "first #{first_line.call(result)}; immediate #{first_line.call(immediate)}"]
  end

  holds "accepted: the same command again replays the committed outcome and changes nothing" do
    before = status.call
    result = fail2zig(*printed_args)
    after = status.call
    unchanged = after.fetch("committed_records", 0) == before.fetch("committed_records", 0) &&
      after.fetch("mutation_revision", 0) == before.fetch("mutation_revision", 0)
    [result.success? && result.output.include?("replayed; nothing changed now") && unchanged,
     first_line.call(result)]
  end

  holds "refused: a different token after the repair succeeded" do
    result = repair.call("sshd", log, "proof-other-#{token}")
    [!result.success?, first_line.call(result)]
  end

  holds "refused: the used token for another jail's source" do
    result = repair.call("other", other, issued)
    [!result.success? && result.output.include?("different jail or source"), first_line.call(result)]
  end

  # Why: A prefix rewritten at or above the saved offset is not a truncation, so the repair that acknowledges truncation cannot apply.
  holds "refused: status offering a repair command for a source paused on a changed prefix" do
    before = status.call.fetch("committed_records", 0)
    File.write other, failure, mode: "a"
    wait_until(10, "the other jail's line") { status.call.fetch("committed_records", 0) > before }
    command "bash", "-c", "printf X | dd of='#{other}' conv=notrunc bs=1 count=1 status=none"
    File.write other, failure, mode: "a"
    wait_until(10, "the other source to pause") { status.call.fetch("sources", []).any? { |r| r["path"] == other } }
    row = status.call.fetch("sources", []).find { |r| r["path"] == other }.to_h
    text = fail2zig("--socket", socket, "status").output
    [row["loss_reason"] == "prefix_changed" && row["repair"].nil? && !text.include?("--source #{other}"),
     "loss_reason #{row["loss_reason"]}, repair #{row["repair"].inspect}"]
  end
end
