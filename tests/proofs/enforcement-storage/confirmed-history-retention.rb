# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that retention removes old records, rejects their cursors and preserves surviving history.
# Holds: Cursors come from daemon-issued pages over fixture records in a proof-owned state and one unchanged generation.

require_relative "../proof"

Proof.run "CTL-110" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  run = File.dirname(config)
  dir = "#{run}/records"
  state = "#{dir}/fail2zig.sqlite"
  helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
  retention_floor_s = 30 * 24 * 60 * 60
  fixture_count = 1_000
  fixture_step_s = 1
  last_record_margin_s = 165
  fixture_span_s = (fixture_count - 1) * fixture_step_s
  fixture_age_s = retention_floor_s + fixture_span_s - last_record_margin_s
  # Why: The 165-second margin covers the 60-second generator, 20-second service, 50-second setup budget and slack.
  fixture_started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  require_success(command(helper, "records", dir, "count=#{fixture_count}", "age=#{fixture_age_s}s", as: "fail2zig", seconds: 60),
                  "prepare closed records around the retention boundary")
  # Why: Ten seconds is below the 30-day floor, so a young record survives only if the floor is applied.
  File.write config, File.read(config).sub("#{run}/state.sqlite", state).sub("[global]\n", "[global]\nhistory_retention = 10\n")
  client = daemon.fetch(:client)
  live = "192.0.2.111"
  young = "192.0.2.110"
  read_page = lambda do |*args|
    proof_json(client.call("history", *args), "read history page")
  end
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  started = clock.call
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start on the past-retention records")

  holds "accepted: a retention below 30 days is applied as 30 days and reported" do
    warning = "global.history_retention=10 is outside #{retention_floor_s}..31536000; using #{retention_floor_s}"
    logged = journal(daemon.fetch(:unit)).include?(warning)
    [logged, "start journal carries #{warning.inspect}: #{logged}"]
  end

  holds "accepted: records past the retention leave history while a young record and a live ban stay" do
    firewall_failures daemon.fetch(:live), [live]
    require_success(client.call("ban", young, "--jail", "short"), "place the young ban")
    require_success(client.call("unban", young, "--jail", "short"), "close the young ban into a record")
    young_closed = clock.call
    recent = read_page.call("--limit", 1)
    raise "young record was not the newest history row" unless recent.fetch("items").first.fetch("entry") == young
    young_cursor = recent.fetch("next_cursor") || raise("young record did not produce a continuation")
    old = read_page.call("--limit", 1, "--cursor", young_cursor)
    raise "expected an old fixture record after the young record" if old.fetch("items").empty?
    old_sequence = old.fetch("items").first.fetch("seq")
    old_cursor = old.fetch("next_cursor") || raise("old fixture record did not produce a continuation")
    older = read_page.call("--limit", 1, "--cursor", old_cursor)
    older_sequence = older.fetch("items").first.fetch("seq")
    raise "old cursor did not continue to an older record" unless older_sequence < old_sequence
    mature_at = [young_closed + 65, fixture_started + last_record_margin_s].max
    sleep [mature_at - clock.call, 0].max
    page = nil
    wait_until(300, "expired records to leave history") do
      page = read_page.call("--limit", 16).fetch("items").map { |item| item.fetch("entry") }
      page == [young] && firewall_peers(daemon) == [live]
    end
    expired = client.call("history", "--limit", "1", "--cursor", old_cursor)
    expired_body = JSON.parse(expired.output)
    expired_cursor = expired.status.exitstatus == 1 && expired_body.dig("error", "code") == 409 &&
      expired_body.dig("error", "message").include?("restart pagination without a cursor")
    surviving = read_page.call("--limit", 1, "--cursor", young_cursor)
    valid_empty = surviving.fetch("items").empty? && surviving.fetch("next_cursor").nil?
    fresh = read_page.call("--limit", 1)
    owners = firewall_owners(daemon)
    [owners == [live] && expired_cursor && valid_empty && fresh.fetch("items").first.fetch("entry") == young,
     format("expired cursor 409=%s; surviving cursor empty=%s; fresh=%s; live owner=%s; %.1f s",
            expired_cursor, valid_empty, fresh.fetch("items").first.fetch("entry"), owners == [live], clock.call - started)]
  end

  holds "refused: a record younger than 30 days is removed under a retention asked below the floor" do
    available = read_page.call("--limit", 16).fetch("items").map { |item| item.fetch("entry") }
    first = read_page.call("--limit", 1).fetch("items").map { |item| item.fetch("entry") }
    peers = firewall_peers(daemon)
    [available == [young] && first == [young] && peers == [live],
     "retained items=#{available.inspect}; first page=#{first.inspect}; kernel peers=#{peers.inspect}"]
  end
end
