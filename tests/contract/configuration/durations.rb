# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the accepted duration syntax, whole-second durations in configuration JSON and the warnings for ignored ban-length keys.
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

  test "a rootless log-only daemon reports findtime in seconds in configuration JSON and warns that the ban-length keys are ignored" do |fixture|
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
    note = "ban length is set by the strike system"
    # Why: Each ban-length key is accepted and ignored with one warning at start naming its section and key.
    warned = [
      ["defaults.bantime", "#{note} (1h, 1d, 7d, then permanent)"],
      ["jails.sshd.bantime", "#{note} (1h, 1d, 7d, then permanent)"],
      ["defaults.bantime_increment_max_bantime", note],
      ["defaults.bantime_increment_jitter", note]
    ].map { |key, text| fixture.daemon_log.lines.count { |line| line.include?("config: #{key} is ignored: #{text}") } }
    ok = jails.length == 1 && jail["name"] == "sshd" && jail["findtime"] == 120 && jail["bantime_permanent"] == false &&
         warned == [1, 1, 1, 1]
    observed = jail.slice("name", "findtime", "bantime_permanent")
    [ok, ok ? "sshd findtime 120 s, not permanent; four ignored-key warnings" : "jails=#{jails.length}; #{observed.inspect}; warnings=#{warned.inspect}"]
  end
end
