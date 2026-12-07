# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks pause and resume, disable and enable, and history reset through their outcomes and their effect on detection.
# Holds: A paused or disabled jail is shown to make no decision while its input is read, and pause is shown to survive a restart.

require_relative "../contract"

Contract.run do
  attack = ->(address) { Array.new(3) { |n| "Failed password for root from #{address} port #{n + 1} ssh2" } }
  # Why: A log-only jail writes a closed record ending log_only and no ban, so the decision is in history and never in list.
  recorded = lambda do |fixture, address|
    fixture.query("history").json.fetch("items").any? { |item| item["entry"] == address && item["end"] == "log_only" }
  end
  jail = ->(fixture) { fixture.query("jails").json.find { |entry| entry["name"] == "sshd" } }
  read_all = lambda do |fixture, before|
    fixture.wait_for("the three appended lines to be committed") { fixture.status.fetch("committed_records") >= before + 3 }
  end
  outcome = lambda do |fixture, *args|
    result = fixture.query(*args, timeout_ms: 5_000)
    document = result.exit_code == 0 ? result.json : {}
    [result.exit_code, document["kind"], document["outcome"]]
  end

  test "a paused jail reads its input without deciding, stays paused across a restart and decides again after resume" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3"))
    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    paused = outcome.call(fixture, "jail", "pause", "sshd")
    before = fixture.status.fetch("committed_records")
    fixture.append(*attack.call("192.0.2.42"))
    read_all.call(fixture, before)
    quiet = fixture.status.fetch("decisions_total").zero? && !recorded.call(fixture, "192.0.2.42")
    fixture.stop
    fixture.start
    still_paused = jail.call(fixture)["paused"] == true
    resumed = outcome.call(fixture, "jail", "resume", "sshd")
    fixture.append(*attack.call("198.51.100.9"))
    decided = fixture.wait_for("the decision after resume") { recorded.call(fixture, "198.51.100.9") }
    ok = paused == [0, "group_pause", "applied"] && quiet && still_paused &&
         resumed == [0, "group_resume", "applied"] && decided
    [ok, "pause=#{paused.inspect} quiet=#{quiet} paused after restart=#{still_paused} resume=#{resumed.inspect}"]
  end

  test "a disabled jail makes no decision from its input and enable restores it" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3"))
    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    disabled = outcome.call(fixture, "jail", "disable", "sshd")
    off = jail.call(fixture)["enabled"] == false
    before = fixture.status.fetch("committed_records")
    fixture.append(*attack.call("192.0.2.42"))
    read_all.call(fixture, before)
    quiet = !recorded.call(fixture, "192.0.2.42")
    enabled = outcome.call(fixture, "jail", "enable", "sshd")
    on = jail.call(fixture)["enabled"] == true
    ok = disabled == [0, "group_disable", "applied"] && off && quiet && enabled == [0, "group_enable", "applied"] && on
    [ok, "disable=#{disabled.inspect} enabled=false:#{off} quiet=#{quiet} enable=#{enabled.inspect} enabled=true:#{on}"]
  end

  test "history reset for an address answers applied" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3"))
    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    fixture.append(*attack.call("192.0.2.42"))
    fixture.wait_for("the decision from three failures") { recorded.call(fixture, "192.0.2.42") }
    reset = outcome.call(fixture, "history", "reset", "192.0.2.42", "--jail", "sshd")
    [reset == [0, "history_reset", "applied"], "reset=#{reset.inspect}"]
  end
end
