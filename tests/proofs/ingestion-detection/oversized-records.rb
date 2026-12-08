#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves an oversized file or journal record is skipped and counted without matching, and its source keeps detecting.
# Holds: Every daemon is a log-only transient unit with its own scratch state; the journal jail is log-only, so forged entries ban no one.

require "digest"
require "json"
require "securerandom"
require "socket"
require_relative "../proof"

Proof.run "CTL-115" do
  token = SecureRandom.hex(4)
  logs = scratch_dir "logs"
  # Why: Under timestamp = "undated" the sshd filter matches the message body alone, so the lines carry no syslog prefix.
  failure = ->(address) { "Failed password for root from #{address} port 43210 ssh2\n" }

  file_daemon = lambda do |name, prefill: nil|
    dir = scratch_dir name, owner: "fail2zig", mode: 0o750
    log = "#{logs}/#{name}.log"
    other = "#{logs}/#{name}-other.log"
    File.write log, prefill.to_s
    File.write other, ""
    config = "#{dir}/config.toml"
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "#{dir}/fail2zig.sock"
      metrics_enabled = false
      [defaults]
      enforce = false
      maxretry = 1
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
    d = { log: log, other: other, state: "#{dir}/state.sqlite", socket: "#{dir}/fail2zig.sock", unit: "f2z-proof-oversize-#{token}-#{name}", config: config }
    d[:start] = ->(n) { start_daemon "#{d[:unit]}-#{n}.service", config }
    d[:start].call(1)
    d
  end
  status = ->(d) { status_json(d[:socket]) }
  jail_decisions = lambda do |d, jail|
    rows = JSON.parse(fail2zig("--socket", d[:socket], "--output", "json", "jails").output) rescue []
    (rows.find { |r| r["name"] == jail } || {}).fetch("decisions", -1)
  end
  rejections = ->(d) { status.call(d).fetch("sources", []).sum { |row| row["oversized_rejections"].to_i } }

  live = file_daemon.call("live")
  holds "accepted: a 2,048-byte line including its newline is a record, not oversized" do
    File.write live[:log], "#{"y" * 2047}\n", mode: "a"
    wait_until(10, "the boundary record") { status.call(live).fetch("committed_records", 0) >= 1 }
    [rejections.call(live).zero?, "committed #{status.call(live)["committed_records"]}, oversized #{rejections.call(live)}"]
  end

  holds "refused: a failure hidden in a 2,049-byte line being matched" do
    hidden = failure.call("192.0.2.66").chomp
    File.write live[:log], "#{hidden}#{"x" * (2048 - hidden.bytesize)}\n", mode: "a"
    wait_until(10, "the oversized rejection") { rejections.call(live) == 1 }
    [jail_decisions.call(live, "sshd").zero?, "oversized #{rejections.call(live)}, sshd decisions #{jail_decisions.call(live, "sshd")}"]
  end

  holds "accepted: the source keeps reading after an oversized line, with no pause" do
    File.write live[:log], "#{"z" * 3000}\n", mode: "a"
    File.write live[:log], failure.call("192.0.2.80"), mode: "a"
    wait_until(10, "the failure after the oversized lines") { jail_decisions.call(live, "sshd") >= 1 }
    s = status.call(live)
    [rejections.call(live) == 2 && s.fetch("paused_sources", 1).zero? && s.fetch("unhealthy_sources", 1).zero?,
     "oversized #{rejections.call(live)}, paused #{s["paused_sources"]}, unhealthy #{s["unhealthy_sources"]}, sshd decisions #{jail_decisions.call(live, "sshd")}"]
  end

  holds "accepted: another jail decides while this one skips oversized lines" do
    File.write live[:log], "#{"w" * 5000}\n", mode: "a"
    File.write live[:other], failure.call("192.0.2.81"), mode: "a"
    wait_until(10, "the other jail's decision") { jail_decisions.call(live, "other") >= 1 }
    [true, "other decisions #{jail_decisions.call(live, "other")}, oversized #{rejections.call(live)}"]
  end

  partial = failure.call("192.0.2.82")
  attach = file_daemon.call("attach", prefill: "ready\n#{partial[0, 15]}")
  holds "accepted: first attachment to a file ending partway through a line reads that line once when it completes" do
    wait_until(10, "the daemon") { status.call(attach)["storage"] == "healthy" }
    before = jail_decisions.call(attach, "sshd")
    File.write attach[:log], partial[15..], mode: "a"
    wait_until(10, "the completed line's decision") { jail_decisions.call(attach, "sshd") >= 1 }
    [before.zero? && jail_decisions.call(attach, "sshd") == 1, "decisions before #{before}, after #{jail_decisions.call(attach, "sshd")}"]
  end

  holds "refused: a restart reading the completed line a second time" do
    state = attach.fetch(:state)
    log = attach.fetch(:log)
    checkpoint = lambda do
      JSON.parse(fixture_sql(state, <<~SQL))
        SELECT json_object('occurrence', r.occurrence, 'sha256', lower(hex(r.raw_hash)), 'receipt_us', r.receipt_us,
                           'disposition', r.disposition, 'generation', hex(r.source_generation), 'sequence', r.source_sequence,
                           'offset', json_extract(CAST(c.cursor AS TEXT), '$.offset'))
        FROM source_cursors c JOIN records r USING (jail, source, occurrence) WHERE c.jail='sshd';
      SQL
    end
    before = checkpoint.call
    unless before.fetch("sha256") == Digest::SHA256.hexdigest(partial) && before.fetch("offset") == File.size(log)
      raise "expected the completed line's receipt at byte #{File.size(log)}, found #{before.inspect}"
    end

    stopped_fixture(attach, "#{attach.fetch(:unit)}-1.service")
    require_success(attach.fetch(:start).call(2), "restart the file daemon")
    wait_until(10, "healthy file sources after restart") do
      s = status.call(attach)
      s["storage"] == "healthy" && s["unhealthy_sources"] == 0
    end
    resumed = checkpoint.call
    raise "checkpoint changed on restart: #{before.inspect} to #{resumed.inspect}" unless resumed == before

    fresh = failure.call("192.0.2.83")
    File.write log, fresh, mode: "a"
    wait_until(10, "the cursor to reach the appended line's end") { fixture_file_committed?(state, "sshd", log) }
    final = checkpoint.call
    # Why: Cleanup may reclaim the previous receipt after a commit, so new receipts are counted by the source's durable sequence.
    ok = final.fetch("generation") == before.fetch("generation") && final.fetch("sequence") == before.fetch("sequence") + 1 &&
         final.fetch("occurrence") != before.fetch("occurrence") && final.fetch("sha256") == Digest::SHA256.hexdigest(fresh) &&
         final.fetch("offset") == before.fetch("offset") + fresh.bytesize
    [ok, "original receipt preserved; sequence #{before.fetch('sequence')} to #{final.fetch('sequence')}, cursor #{before.fetch('offset')} to #{final.fetch('offset')}"]
  end

  # Why: The native journal protocol (sd_journal_sendv(3)) lets any local user set SYSLOG_IDENTIFIER, which the sshd jail selects on.
  send_journal = lambda do |as_uid, fields|
    payload = fields.map { |k, v| "#{k}=#{v}\n" }.join
    command "setpriv", "--reuid=#{as_uid}", "--regid=#{as_uid}", "--clear-groups", "ruby", "-rsocket", "-e",
            "s = Socket.new(:UNIX, :DGRAM); s.connect(Socket.sockaddr_un('/run/systemd/journal/socket')); s.write(ARGV[0])", payload
  end

  dir = scratch_dir "journal", owner: "fail2zig", mode: 0o750
  jsocket = "#{dir}/fail2zig.sock"
  host_address = command("hostname", "-I").output.split.first.to_s
  # Why: ignoreself is off so the target's own address, the only peer a local ssh attempt can have, is counted.
  File.write "#{dir}/config.toml", <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{dir}/state.sqlite"
    socket_path = "#{jsocket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    ignoreself = false
    maxretry = 2
    [jails.sshd]
    filter = "sshd"
    source = "journald"
    journal_executables = ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"]
  TOML
  start_daemon "f2z-proof-oversize-#{token}-journal.service", "#{dir}/config.toml", extra: ["SupplementaryGroups=systemd-journal"]
  sleep 2
  jdecisions = lambda do
    rows = JSON.parse(fail2zig("--socket", jsocket, "--output", "json", "jails").output) rescue []
    (rows.find { |r| r["name"] == "sshd" } || {}).fetch("decisions", -1)
  end
  jrejections = -> { status_json(jsocket).fetch("sources", []).sum { |row| row["oversized_rejections"].to_i } }

  holds "refused: an unprivileged user's journal entry over 64 KiB pausing the sshd journal jail" do
    nobody = Etc.getpwnam("nobody").uid
    send_journal.call(nobody, { "SYSLOG_IDENTIFIER" => "sshd", "MESSAGE" => failure.call("192.0.2.90").chomp + (" x" * 35_000) })
    wait_until(15, "the oversized journal rejection") { jrejections.call >= 1 }
    s = status_json(jsocket)
    [s.fetch("paused_sources", 1).zero? && jdecisions.call.zero?, "oversized #{jrejections.call}, paused #{s["paused_sources"]}, decisions #{jdecisions.call}"]
  end

  holds "accepted: the journal jail decides genuine sshd failures that follow, with the oversized entry counted once" do
    3.times do
      command "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
              "-o", "PreferredAuthentications=password", "f2z-proof-nouser@#{host_address}", "true", seconds: 15
    end
    wait_until(20, "a decision from the genuine failures") { jdecisions.call >= 1 }
    [status_json(jsocket).fetch("paused_sources", 1).zero? && jrejections.call == 1, "decisions #{jdecisions.call}, oversized #{jrejections.call}"]
  end
end
