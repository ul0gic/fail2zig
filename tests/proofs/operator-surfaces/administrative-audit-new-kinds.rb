# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that each standing and list mutation writes its own audit line and that a load is audited once, by its terminal outcome.
# Holds: Every request goes to the scratch daemon's socket; the audit lines are read from that daemon's own log file.

require_relative "../proof"

Proof.run "CTL-106" do
  daemon = operator_fixture(log: true)
  log_file = daemon.fetch(:log_file)
  outcomes = %w[commit abort failure abandonment]
  audits = -> { File.readlines(log_file).map { |line| JSON.parse(line) }.select { |line| line["scope"] == "audit" } }
  of_request = ->(reply) { audits.call.select { |line| line["request"] == reply.request } }
  of_load = ->(id) { audits.call.select { |line| line["load_id"].to_s == id.to_s } }
  terminal = ->(lines) { lines.select { |line| outcomes.include?(line["load_outcome"]) && line["outcome"] != "pending" } }
  # Why: The audit's command is the request's kind written with spaces, so the underscores of the kind are dropped for the comparison.
  named = ->(line, kind) { line["command"].to_s.delete(" _") == kind.delete("_") }
  one_line = lambda do |kind, reply|
    lines = nil
    wait_until(8, "the audit line of #{kind}") do
      lines = of_request.call(reply)
      !lines.empty?
    end
    allowed = reply.outcome == "pending" ? 1..2 : 1..1
    [allowed.cover?(lines.size) && lines.all? { |line| named.call(line, kind) && line["uid"].to_s == Process.euid.to_s && line["outcome"] },
     "#{kind}: reply #{reply.outcome}, #{lines.size} audit line(s), uid #{lines.map { |line| line['uid'] }.uniq.inspect}, outcome #{lines.map { |line| line['outcome'] }.inspect}"]
  end
  entries = %w[203.0.113.101 2001:db8:10::1 198.51.100.128/27]
  label = Digest::SHA256.hexdigest(entries.join("\n"))
  ids = {}

  holds "accepted: a promotion, a permanent ban and a release each write exactly one audit line with their kind, request and peer" do
    placed = admin_request(daemon, "ban", jail: "live", address: "192.0.2.80", duration_s: 600)
    raise "setup ban: #{placed.code} #{placed.text}" unless placed.code.zero?

    promoted = admin_request(daemon, "promote", address: "192.0.2.80")
    wait_standing(daemon, "192.0.2.80")
    permanent = admin_request(daemon, "ban_permanent", address: "192.0.2.81")
    wait_standing(daemon, "192.0.2.81")
    released = admin_request(daemon, "release", address: "192.0.2.81")
    results = { "promote" => promoted, "ban_permanent" => permanent, "release" => released }.map { |kind, reply| one_line.call(kind, reply) }
    [results.all?(&:first) && [promoted, permanent, released].all? { |reply| reply.code.zero? }, results.map(&:last).join("; ")]
  end

  holds "accepted: a load of three chunks writes no line for a chunk, a begin line with its load and allow_wide, and one commit record" do
    began = load_begin(daemon, "audited", 3, entries: entries)
    id = began.body.fetch("load_id")
    ids[:commit] = id
    wait_until(8, "the begin audit record of load #{id}") { of_load.call(id).any? }
    before = audits.call.size
    sent = entries.each_with_index.map { |entry, index| chunk_request(daemon, id, index, [entry]) }
    committed = load_commit(daemon, id, 3)
    wait_list(daemon, "audited", id)
    wait_until(8, "the terminal audit record of load #{id}") { terminal.call(of_load.call(id)).any? }
    chunk_lines = audits.call.drop(before).count { |line| line["request"] != committed.request }
    lines = of_load.call(id)
    end_lines = terminal.call(lines)
    begin_line = lines.find { |line| line["request"] == began.request }
    record = end_lines.first.to_s
    [sent.all? { |reply| reply.code.zero? } && chunk_lines.zero? && one_line.call("blocklist_load_begin", began).first && lines.size.between?(2, 3) && end_lines.size == 1 &&
       begin_line && begin_line["allow_wide"].to_s == "false" && end_lines.first["load_outcome"] == "commit" && record.include?("audited") && record.include?(label) && end_lines.first["load_uid"].to_s == Process.euid.to_s &&
       one_line.call("blocklist_load_commit", committed).first,
     "chunk lines #{chunk_lines}; lines of load #{id}: #{lines.size}; records with an outcome #{end_lines.size}; commit reply #{committed.outcome}"]
  end

  holds "accepted: an abort writes its own audit line as the load's one record" do
    id = load_begin(daemon, "aborted", 2, entries: entries.first(2)).body.fetch("load_id")
    ids[:abort] = id
    wait_until(8, "the begin audit record of load #{id}") { of_load.call(id).any? }
    before = audits.call.size
    chunk_request(daemon, id, 0, entries.first(1))
    aborted = load_abort(daemon, id)
    wait_until(8, "the terminal audit record of load #{id}") { terminal.call(of_load.call(id)).any? }
    lines = of_load.call(id)
    end_lines = terminal.call(lines)
    [aborted.code.zero? && one_line.call("blocklist_load_abort", aborted).first && lines.size == 2 && end_lines.size == 1 && end_lines.first["load_outcome"] == "abort" &&
       audits.call.size == before + 1,
     "lines of load #{id}: #{lines.size}; records with an outcome #{end_lines.size}; new lines after the chunk and the abort #{audits.call.size - before}"]
  end

  holds "accepted: a refusal that aborts the load is written as its one record, with the refusal word" do
    id = load_begin(daemon, "refusedload", 2, entries: entries.first(2)).body.fetch("load_id")
    ids[:failure] = id
    chunk = chunk_request(daemon, id, 0, ["203.0.113.102", "10.0.0.0/8"])
    wait_until(8, "the failure record") { terminal.call(of_load.call(id)).size == 1 }
    lines = of_load.call(id)
    end_lines = terminal.call(lines)
    record = end_lines.first.to_s
    [chunk.refusal == "too_wide" && lines.size == 2 && end_lines.first["load_outcome"] == "failure" && end_lines.first["cause"] == "too_wide" && record.include?("refusedload"),
     "chunk #{chunk.refusal.inspect}; lines of load #{id}: #{lines.size}; record #{record[0, 120]}"]
  end

  holds "accepted: a removal writes one audit line" do
    removed = admin_request(daemon, "blocklist_remove", name: "audited")
    raise "remove audited: #{removed.code} #{removed.text}" unless removed.pending?

    # Why: The published edition can be gone while removal still occupies the one list change slot.
    wait_until(30, "the removal of audited") do
      row = list_row(daemon, "audited")
      row.nil? || (row.fetch("state") == "none" && row.fetch("load").nil?)
    end
    one_line.call("blocklist_remove", removed)
  end

  restarting = load_begin(daemon, "restarting", 2, entries: entries.first(2))
  raise "begin restarting: #{restarting.code} #{restarting.text}" unless restarting.code.zero?

  restart_id = restarting.body.fetch("load_id")
  ids[:restart] = restart_id
  chunk_request(daemon, restart_id, 0, entries.first(1))
  stopped_fixture(daemon)
  require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-second.service"), "restart the audit fixture")

  holds "accepted: a load that a restart abandons is written as its one record, with the cause, the list and the uid of its begin" do
    wait_until(15, "the abandonment record") { terminal.call(of_load.call(restart_id)).size == 1 }
    lines = of_load.call(restart_id)
    record = terminal.call(lines).first.to_s
    [lines.size == 2 && terminal.call(lines).first.values_at("load_outcome", "cause") == %w[abandonment restart] && record.include?("restarting") && terminal.call(lines).first["load_uid"].to_s == Process.euid.to_s,
     "lines of load #{restart_id}: #{lines.size}; record #{record[0, 120]}"]
  end

  holds "accepted: a load idle for 60 s is written as its one record, with the cause" do
    id = load_begin(daemon, "idling", 2, entries: entries.first(2)).body.fetch("load_id")
    ids[:idle] = id
    chunk_request(daemon, id, 0, entries.first(1))
    wait_until(80, "the idle abandonment record") { terminal.call(of_load.call(id)).size == 1 }
    lines = of_load.call(id)
    record = terminal.call(lines).first.to_s
    [lines.size == 2 && terminal.call(lines).first.values_at("load_outcome", "cause") == %w[abandonment idle] && record.include?("idling"),
     "lines of load #{id}: #{lines.size}; record #{record[0, 120]}"]
  end

  holds "accepted: the four endings are each shown, the commit, the abort, the failure and the abandonment by a restart and by idling" do
    expected = { commit: "commit", abort: "abort", failure: "failure", restart: "abandonment", idle: "abandonment" }
    found = expected.to_h { |name, word| [name, terminal.call(of_load.call(ids.fetch(name))).map(&:to_s).any? { |record| record.include?(word) }] }
    [found.values.all?, "records found #{found.map { |name, seen| "#{name}=#{seen}" }.join(' ')}"]
  end
end
