# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Observes the candidate Store's shedding order with a removable retry detail and an already consumed history event.
# Holds: The source confirms a native decision in the proof-owned store; the helper advances one shedding step at a time.

require_relative "../proof"

Proof.run "CTL-025" do
  holds "accepted: pressure counts the released retry detail before shedding eligible consumed history" do
    dir = scratch_dir "order", owner: "fail2zig", mode: 0o700
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    require_success(command(helper, "retry-detail-shedding", dir, as: "fail2zig", seconds: 30), "observe shedding in the candidate Store")
    rows = File.readlines("#{dir}/result.jsonl").map { |line| JSON.parse(line) }
    before = rows.fetch(0)
    detail = rows.index { |row| row.fetch("event") == "retry_details" }
    history = rows.index { |row| row.fetch("event") == "history_prefix" }
    raise "missing detail or consumed history step: #{rows.inspect}" unless detail && history
    first = rows.fetch(detail)
    last = rows.fetch(history)
    checks = [before.values_at("history", "legacy", "checkpoint") == [1, 1, 1], detail < history,
              first.values_at("history", "legacy") == [1, 0], first.fetch("counts").values_at("detail_rows", "consumed_events") == [1, 0],
              last.values_at("history", "legacy") == [0, 0], last.fetch("counts").values_at("detail_rows", "consumed_events") == [1, 1]]
    [checks.all?, "detail step=#{first.inspect}; consumed history step=#{last.inspect}"]
  end
end
