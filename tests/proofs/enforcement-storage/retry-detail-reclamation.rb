# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that ban records past the retention are reclaimed with their matched text, page after page, while kept rows stay.
# Holds: The past-retention records are written by the fixture generator into a proof-owned state; nothing else is prepared.

require_relative "../proof"

Proof.run "CTL-009" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  run = File.dirname(config)
  dir = "#{run}/records"
  state = "#{dir}/fail2zig.sqlite"
  helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
  # Why: More than two passes of 4,096 rows are needed before the backlog is gone, so reclamation must resume where it stopped.
  backlog = 10_000
  require_success(command(helper, "records", dir, "count=#{backlog}", "age=100d", "match=64", as: "fail2zig", seconds: 120),
                  "prepare closed records older than the retention")
  File.write config, File.read(config).sub("#{run}/state.sqlite", state).sub("[global]\n", "[global]\nhistory_max_matches = 1\n")
  sql = ->(query) { fixture_sql(state, query).strip }
  raise "fixture holds #{sql.call('SELECT count(*) FROM record;')} records, not #{backlog}" unless sql.call("SELECT count(*) FROM record;") == backlog.to_s
  raise "fixture records carry no matched text" unless sql.call("SELECT count(*) FROM cause_detail;") == backlog.to_s

  client = daemon.fetch(:client)
  live = "192.0.2.9"
  young = "192.0.2.10"
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  clock_rate = 10
  started = clock.call
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit), binary: diag_executable, environment: ["F2Z_DIAG_CLOCK_RATE=#{clock_rate}"]),
                  "start on the past-retention records")
  orphans = "SELECT count(*) FROM cause_detail WHERE id NOT IN (SELECT id FROM record) AND id NOT IN (SELECT id FROM placement);"
  young_id = nil

  holds "accepted: every record past the retention is reclaimed with its matched text while new bans are placed" do
    firewall_failures daemon.fetch(:live), [live, young]
    left_at_ban = nil
    wait_until(15, "the two detection bans") do
      left_at_ban = sql.call("SELECT count(*) FROM record;")
      firewall_peers(daemon) == [live, young].sort
    end
    banned = clock.call - started
    require_success(client.call("unban", young, "--jail", "live"), "close the young ban into a record")
    young_id = sql.call("SELECT id FROM record WHERE scope=#{fixture_host_scope(young)};")
    raise "expected one record for #{young}" unless young_id.match?(/\A\d+\z/)

    wait_until(300, "every past-retention record to be reclaimed") { sql.call("SELECT count(*) FROM record;") == "1" }
    reclaimed = clock.call - started
    [sql.call(orphans) == "0",
     format("bans placed %.1f s after start with %s records held; %d records reclaimed %.1f s after start; matched text without a row: %s",
            banned, left_at_ban, backlog, reclaimed, sql.call(orphans))]
  end

  holds "refused: a record inside the retention, its matched text or a live ban is reclaimed" do
    # Why: The 60 s retention interval must elapse after the young record closes.
    sleep 65.0 / clock_rate
    kept = sql.call("SELECT count(*) FROM record WHERE id=#{young_id.to_i};")
    text = sql.call("SELECT count(*) FROM cause_detail WHERE id=#{young_id.to_i};")
    listed = firewall_owners_match?(daemon, [live])
    [kept == "1" && text == "1" && listed && firewall_peers(daemon) == [live] && sql.call(orphans) == "0",
     "young record kept=#{kept}; its matched text kept=#{text}; live ban listed=#{listed} and in the kernel"]
  end
end
