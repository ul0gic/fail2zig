# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that source status names the affected path and reports independent SQLite page counts.
# Holds: Only a fixture path and scratch database are inspected.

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
end
