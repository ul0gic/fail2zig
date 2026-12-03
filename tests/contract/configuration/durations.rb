# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the accepted duration syntax and that a running daemon reports durations as whole seconds in configuration JSON.
# Holds: The running fixture uses private state, an explicit scratch socket and log-only enforcement.

require_relative "../contract"

Contract.run do
  test "duration strings validate in defaults and jail overrides" do |fixture|
    fixture.configure(jails: fixture.file_jail('bantime = "2h"'), defaults: <<~TOML)
      bantime = "1h30m"
      findtime = "5mm"
      bantime_increment_max_bantime = "1mo"
      bantime_increment_jitter = "0s"
    TOML
    result = fixture.validate
    ok = result.exit_code == 0 && result.stdout.lines.any? { |line| line.chomp == "config: OK (1 jail(s) configured)" }
    [ok, ok ? "exit 0; one jail" : result.describe]
  end

  test "a rootless log-only daemon with durations reports its durations in seconds in configuration JSON" do |fixture|
    fixture.configure(jails: fixture.file_jail('bantime = "1h30m"'), defaults: <<~TOML)
      bantime = "1h"
      findtime = "2mm"
      bantime_increment_max_bantime = "1d"
      bantime_increment_jitter = "0s"
    TOML
    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    projection = fixture.query("config").json
    jails = projection.fetch("jails")
    jail = jails.first || {}
    ok = jails.length == 1 && jail["name"] == "sshd" && jail["bantime"] == 5400 &&
         jail["findtime"] == 120 && jail["bantime_permanent"] == false
    observed = jail.slice("name", "bantime", "findtime", "bantime_permanent")
    [ok, ok ? "sshd bantime 5400 s, findtime 120 s, not permanent" : "jails=#{jails.length}; #{observed.inspect}"]
  end
end
