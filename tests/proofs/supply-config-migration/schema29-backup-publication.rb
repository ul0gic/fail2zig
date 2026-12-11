# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks schema-29 backup publication, stale partial cleanup and collision preservation.
# Holds: Each prepared fixture, backup and transient daemon belongs to this proof run.

require "digest"
require_relative "../proof"
require_relative "upgrade-fixtures"

Proof.run "CTL-026" do
  start = lambda do |fixture, suffix|
    unit = "f2z-proof-backup-#{Process.pid}-#{suffix}.service"
    on_exit do
      command "systemctl", "stop", unit
      command "systemctl", "reset-failed", unit
    end
    result = start_daemon(unit, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"])
    [unit, result]
  end

  holds "accepted: stale partial is discarded and a coherent private schema-29 backup survives restart" do
    fixture = upgrade_fixture("small-0414")
    state = fixture.fetch(:state)
    backup = "#{state}.pre30-backup"
    partial = "#{backup}.partial"
    source_snapshot = fixture_sql(state, ".dump")
    File.write(partial, "interrupted copy\n", mode: "wb", perm: 0o600)
    unit, result = start.call(fixture, "partial")
    require_success(result, "upgrade with stale partial backup")
    require_success(command("systemctl", "stop", unit), "stop upgraded fixture")
    first_hash = Digest::SHA256.file(backup).hexdigest
    backup_snapshot = fixture_sql(backup, ".dump")
    backup_schema = fixture_sql(backup, "PRAGMA user_version;").strip
    backup_check = fixture_sql(backup, "PRAGMA quick_check;").strip
    backup_mode = File.stat(backup).mode & 0o777
    version = fixture_sql(state, "PRAGMA user_version;").strip
    second, second_result = start.call(fixture, "restart")
    require_success(second_result, "restart upgraded fixture")
    require_success(command("systemctl", "stop", second), "stop restarted fixture")
    [!File.exist?(partial) && backup_schema == "29" && backup_check == "ok" && backup_snapshot == source_snapshot && backup_mode == 0o600 &&
       version == "30" && Digest::SHA256.file(backup).hexdigest == first_hash,
     "partial removed=#{!File.exist?(partial)}; backup schema=#{backup_schema}; quick_check=#{backup_check}; logical snapshot preserved=#{backup_snapshot == source_snapshot}; mode=%04o; upgraded schema=#{version}; backup stable across restart=%s" % [backup_mode, Digest::SHA256.file(backup).hexdigest == first_hash]]
  end

  holds "refused: a preexisting final backup is preserved across repeated start attempts" do
    source = upgrade_fixture("small-0414")
    source_unit, source_result = start.call(source, "make-complete")
    require_success(source_result, "create a verified complete schema-29 backup")
    require_success(command("systemctl", "stop", source_unit), "stop backup source fixture")
    verified_backup = "#{source.fetch(:state)}.pre30-backup"
    raise "source backup is not a verified schema-29 database" unless
      fixture_sql(verified_backup, "PRAGMA user_version;").strip == "29" &&
      fixture_sql(verified_backup, "PRAGMA quick_check;").strip == "ok"

    fixture = upgrade_fixture("small-0414")
    backup = "#{fixture.fetch(:state)}.pre30-backup"
    FileUtils.cp(verified_backup, backup, preserve: true)
    FileUtils.chown("fail2zig", "fail2zig", backup)
    expected = Digest::SHA256.file(backup).hexdigest
    inode = File.stat(backup).ino
    attempts = 2.times.map do |index|
      unit, result = start.call(fixture, "collision-#{index}")
      state = command("systemctl", "show", unit, "--property=ActiveState", "--value").output.strip
      command "systemctl", "reset-failed", unit
      [!result.success? && state == "failed" && Digest::SHA256.file(backup).hexdigest == expected && File.stat(backup).ino == inode &&
         fixture_sql(fixture.fetch(:state), "PRAGMA user_version;").strip == "29",
       "attempt #{index + 1}: refused=#{!result.success?}; state=#{state}; backup digest and inode preserved=#{Digest::SHA256.file(backup).hexdigest == expected && File.stat(backup).ino == inode}; schema=29"]
    end
    [attempts.all?(&:first), attempts.map(&:last).join("; ")]
  end
end
