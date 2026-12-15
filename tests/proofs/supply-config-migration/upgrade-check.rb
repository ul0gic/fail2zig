# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that upgrade-check classifies schema-29 state offline, refuses unreadable state and leaves it untouched.
# Holds: Every database and config is a disposable copy staged from FAIL2ZIG_UPGRADE_FIXTURES.

require "digest"
require_relative "../proof"
require_relative "upgrade-fixtures"

Proof.run "CTL-130" do
  require_installed_candidate!
  good = upgrade_fixture("small-0414")
  unreadable = upgrade_fixture("unreadable")
  command_check = lambda do |fixture|
    fail2zig "upgrade-check", "--config", fixture.fetch(:config), "--output", "json"
  end

  holds "accepted: JSON preview reports the schema-29 classification and proceed verdict" do
    before = Digest::SHA256.file(good.fetch(:state)).hexdigest
    result = command_check.call(good)
    document = upgrade_json(result)
    after = Digest::SHA256.file(good.fetch(:state)).hexdigest
    counts = document.fetch("counts")
    active = document.fetch("active")
    [result.status.exitstatus.zero? && document.fetch("verdict") == "proceed" &&
       document.dig("state", "schema_version") == 29 && counts.values_at("permanent_to_standing", "cut_to_7_days", "unchanged") == [5, 5, 10] &&
       active.fetch("temporary") == 15 && before == after && !File.exist?(good.fetch(:socket)) && !upgrade_backup?(good),
     "exit=#{result.status.exitstatus}; verdict=#{document['verdict']}; counts=#{counts.inspect}; active=#{active.inspect}; state unchanged=#{before == after}; socket absent=#{!File.exist?(good.fetch(:socket))}; backup absent=#{!upgrade_backup?(good)}"]
  end

  holds "refused: an incompatible page size leaves the old state untouched" do
    fixture = upgrade_fixture("small-0414")
    state = fixture.fetch(:state)
    fixture_write(state, "PRAGMA journal_mode=DELETE; PRAGMA page_size=8192; VACUUM;")
    raise "fixture did not change page size" unless Integer(fixture_sql(state, "PRAGMA page_size;")) == 8192
    before = Digest::SHA256.file(state).hexdigest
    result = command_check.call(fixture)
    document = upgrade_json(result)
    unchanged = before == Digest::SHA256.file(state).hexdigest
    [result.status.exitstatus == 1 && document.fetch("verdict") == "refuse" &&
       document.fetch("refusals") == ["unsupported_page_layout"] && unchanged && !upgrade_backup?(fixture) && !File.exist?(fixture.fetch(:socket)),
     "exit=#{result.status.exitstatus}, refusals=#{document['refusals'].inspect}, state unchanged=#{unchanged}"]
  end

  holds "refused: unreadable state returns unknown and does not report proceed" do
    before = Digest::SHA256.file(unreadable.fetch(:state)).hexdigest
    result = command_check.call(unreadable)
    document = upgrade_json(result)
    after = Digest::SHA256.file(unreadable.fetch(:state)).hexdigest
    [result.status.exitstatus == 1 && document.fetch("verdict") == "unknown" &&
       document.fetch("refusals").include?("state_unreadable") && before == after && !File.exist?(unreadable.fetch(:socket)),
     "exit=#{result.status.exitstatus}; verdict=#{document['verdict']}; refusals=#{document['refusals'].inspect}; state unchanged=#{before == after}; socket absent=#{!File.exist?(unreadable.fetch(:socket))}"]
  end

  holds "accepted: running the offline check creates no backup and opens no admin socket" do
    before = Digest::SHA256.file(good.fetch(:state)).hexdigest
    result = command_check.call(good)
    after = Digest::SHA256.file(good.fetch(:state)).hexdigest
    [result.status.exitstatus.zero? && before == after && !File.exist?(good.fetch(:socket)) && !upgrade_backup?(good),
     "exit=#{result.status.exitstatus}; state unchanged=#{before == after}; socket absent=#{!File.exist?(good.fetch(:socket))}; backup absent=#{!upgrade_backup?(good)}"]
  end

  holds "refused: installer check failure stops before checking or changing the running service" do
    config_dir = scratch_dir "installer-config"
    FileUtils.cp(unreadable.fetch(:config), File.join(config_dir, "config.toml"))
    target = scratch_dir "installer-target"
    install = local_installer(config_dir, target, dry_run: false)
    pid_before = command("systemctl", "show", "fail2zig.service", "--property=MainPID", "--value").output.strip
    raise "the installed daemon must be running for the ordering check" unless pid_before.to_i.positive?
    result = install.call
    pid_after = command("systemctl", "show", "fail2zig.service", "--property=MainPID", "--value").output.strip
    check_error = result.output.match?(/cannot read the state file|Result: unknown/i)
    [!result.success? && check_error && pid_before == pid_after && Dir.empty?(target) && !result.output.include?("stop it before installing"),
     "installer exit=#{result.status.exitstatus}; check error=#{check_error}; MainPID #{pid_before} -> #{pid_after}; reached check_stopped=#{result.output.include?("stop it before installing")}"]
  end
end
