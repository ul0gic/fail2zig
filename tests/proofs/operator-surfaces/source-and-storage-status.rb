# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that status names a paused source, matches SQLite's page counts and ban history, and still answers when storage fails.
# Holds: Only a fixture path and scratch database are inspected, locked or altered.

require "fcntl"
require_relative "../proof"

Proof.run "CTL-020" do
  daemon = operator_fixture
  holds "accepted: source status identifies the paused path while another jail progresses" do
    short_log = daemon.fetch(:short)
    seed = "192.0.2.119"
    firewall_failures short_log, [seed]
    wait_until(8, "seed ban before truncation") { firewall_peers(daemon) == [seed] }
    File.truncate short_log, 0
    paused = nil
    wait_until(12, "paused source after verified truncation") do
      paused = firewall_status(daemon).fetch("sources").find do |row|
        row["jail"] == "short" && row["path"] == short_log && row["state"] == "paused" && row["cause"] == "ResumeLost"
      end
    end
    peer = "192.0.2.120"
    firewall_failures daemon.fetch(:live), [peer]
    wait_until(15, "sibling ban") { firewall_peers(daemon).include?(peer) }
    [paused && firewall_status(daemon).fetch("paused_sources") == 1, "paused fixture source identified; sibling ban installed"]
  end

  holds "accepted: allocated and used pages agree with independent SQLite reads" do
    result = command "sqlite3", "-readonly", daemon.fetch(:state), "BEGIN; PRAGMA page_count; PRAGMA freelist_count; COMMIT;"
    allocated, free = require_success(result, "SQLite page snapshot").lines.map { |line| Integer(line) }
    status = firewall_status(daemon)
    used = status.fetch("state_file_used_pages")
    pages = status.fetch("state_file_pages")
    [pages == allocated && used == allocated - free, "allocated=#{pages}; used=#{used}; SQLite allocated=#{allocated}; free=#{free}"]
  end

  state = daemon.fetch(:state)
  client = daemon.fetch(:client)
  history = -> { firewall_status(daemon).fetch("records").values_at("retention_asked_s", "retention_held_s", "records_since_us") }
  oldest = -> { fixture_sql(state, "SELECT placed_us + end_s * 1000000 FROM record ORDER BY seq LIMIT 1;").strip }

  holds "accepted: an empty ban history is reported as empty and a closed ban as the oldest record" do
    raise "the fixture already holds a closed ban" unless oldest.call.empty?

    asked, held, since = history.call
    empty = asked.positive? && held == asked && since.nil?
    require_success client.call("unban", "192.0.2.119", "--jail", "short"), "close the seed's ban"
    wait_until(8, "the closed ban's record in status") { history.call.last }
    now = history.call
    [empty && now == [asked, asked, Integer(oldest.call)],
     "empty: asked=#{asked}, held=#{held}, since=#{since.inspect}; closed: #{now.inspect}; SQLite oldest=#{oldest.call}"]
  end

  # Why: The strict table refuses text, so the marker is dropped from the scratch schema for the one update that stores it.
  shed_mark = lambda do |value|
    strict = ->(from, to) { "PRAGMA writable_schema=ON; UPDATE sqlite_schema SET sql=replace(sql,#{from},#{to}) WHERE name='retention_policy'; PRAGMA writable_schema=RESET;" }
    require_success command("sqlite3", "-batch", "-bail", "-cmd", ".timeout 5000", "-cmd", ".dbconfig defensive off", state,
                            "#{strict.call("') STRICT'", "') '")} UPDATE retention_policy SET shed_through_us=#{value} WHERE id=1; " \
                            "#{strict.call("') '", "') STRICT'")}"), "set the scratch shed mark"
  end

  holds "refused: ban history that cannot be read stops protection or is reported as read" do
    before = history.call
    protection = -> { firewall_status(daemon).values_at("storage", "sqlite_code", "state", "cause", "paused_sources") }
    steady = protection.call
    shed_mark.call("'unreadable'")
    wait_until(8, "unknown ban history") { history.call == [before.first, nil, nil] }
    peer = "192.0.2.121"
    firewall_failures daemon.fetch(:live), [peer]
    wait_until(15, "the ban placed while history is unreadable") { firewall_peers(daemon).include?(peer) }
    sleep 2
    during = protection.call
    unknown = history.call == [before.first, nil, nil]
    logged = journal(daemon.fetch(:unit)).lines.grep(/ban record history cannot be read/).size
    shed_mark.call("NULL")
    wait_until(8, "ban history read again") { history.call == before }
    [steady.first == "healthy" && during == steady && unknown && logged == 1,
     "ban installed; protection #{during.inspect}, before #{steady.inspect}; unknown throughout=#{unknown}; logged #{logged} time(s); then #{before.inspect}"]
  end

  durable = lambda do
    fixture_sql(state, "SELECT id,hex(scope),state FROM placement ORDER BY id; SELECT count(*) FROM record; " \
                       "SELECT mutation_revision FROM admin_revision; SELECT count(*) FROM admin_requests;")
  end
  # Does:  Holds SQLite's shared-memory locks, bytes 120 to 127 of the -shm file, so neither connection of the daemon can read or write.
  blocked = lambda do |&body|
    File.open("#{state}-shm", "r+b") do |file|
      (120..127).each do |byte|
        wait_until(8, "the daemon to release a storage lock") do
          file.fcntl(Fcntl::F_SETLK, [Fcntl::F_WRLCK, IO::SEEK_SET, byte, 1, 0].pack("s!s!x4q!q!i!x4"))
          true
        rescue Errno::EACCES, Errno::EAGAIN
          false
        end
      end
      body.call
    end
  end
  timed = lambda do |*args|
    began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = client.call(*args)
    [result, Process.clock_gettime(Process::CLOCK_MONOTONIC) - began]
  end
  saved = durable.call
  kernel = firewall_peers(daemon)
  bans = firewall_status(daemon).fetch("active_bans")
  known = history.call
  failed = slowest = changes = nil
  blocked.call do
    slowest = 0
    wait_until(20, "the reported storage failure") do
      result, seconds = timed.call("status")
      slowest = [slowest, seconds].max
      failed = proof_json(result, "read status while storage is blocked")
      failed.fetch("storage") != "healthy"
    end
    # Why: The disable reads its recorded outcome before the storage check, so it occupies the worker and has to come last.
    changes = [%w[ban 192.0.2.122 --jail live], %w[unban 192.0.2.120 --jail live], %w[jail pause live], %w[ignore add 192.0.2.123 --jail live],
               %w[jail disable live]].map do |args|
      result, = timed.call(*args)
      reply = JSON.parse(result.output)
      outcome = reply.fetch("outcome")
      if outcome == "pending"
        ending = /request=#{reply.fetch("request_id")} finished after its deadline reply: outcome=(\w+)/
        wait_until(15, "the final outcome of #{args.first(2).join(' ')}") { journal(daemon.fetch(:unit)).match?(ending) }
        outcome = "pending, then #{journal(daemon.fetch(:unit))[ending, 1]}"
      end
      [args.first(2).join(" "), result.status.exitstatus, outcome, Array(reply["reasons"]).first.to_s[0, 60]]
    end
    slowest = [slowest, timed.call("status").last].max
  end

  holds "accepted: status answers during a storage failure with its cause, the published bans and unknown ban history" do
    records = failed.fetch("records").values_at("retention_asked_s", "retention_held_s", "records_since_us")
    [slowest < 2 && failed.fetch("cause") != "none" && failed.fetch("active_bans") == bans && records == [known.first, nil, nil],
     "slowest answer #{slowest.round(2)} s; storage=#{failed['storage']}; cause=#{failed['cause']}; active_bans=#{failed['active_bans']}; records=#{records.inspect}"]
  end

  holds "refused: an administrative change is applied while storage has failed" do
    unchanged = durable.call == saved && firewall_peers(daemon) == kernel
    [changes.none? { |_, code, outcome, _| code.zero? || outcome.end_with?("applied") } && unchanged,
     "#{changes.inspect}; state and kernel unchanged=#{unchanged}"]
  end

  holds "accepted: bans, their history and administrative changes return after a restart with readable storage" do
    stopped_fixture daemon
    unit = "#{daemon.fetch(:unit_prefix)}-second.service"
    require_success daemon.fetch(:launch).call(unit), "restart with readable storage"
    wait_until(12, "ban history after the restart") { history.call == known }
    status = firewall_status(daemon)
    peer = "192.0.2.122"
    placed = client.call("ban", peer, "--jail", "live")
    wait_until(12, "the ban after the restart") { firewall_peers(daemon) == (kernel + [peer]).sort }
    [status.fetch("storage") == "healthy" && placed.success?, "storage=#{status['storage']}; records=#{known.inspect}; kernel=#{firewall_peers(daemon).inspect}"]
  end
end
