# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks an owner-only read-only snapshot and refuses a non-private stage.
# Holds: Only committed rows in an isolated synthetic source database are used.

require "digest"
require_relative "../proof"

Proof.run "CTL-077" do
  source = "#{scratch_dir('source')}/source.sqlite"
  stage = scratch_dir "staging", mode: 0o700
  migration_source_database(source, "sshd")
  snapshot = -> { fail2zig "migrate", "snapshot", "--source-db", source, "--staging-dir", stage }
  checksum = Digest::SHA256.file(source).hexdigest
  holds "accepted: snapshot preserves committed source rows and restricts output mode" do
    require_success(snapshot.call, "capture private SQLite snapshot")
    file = Dir.children(stage).fetch(0)
    path = "#{stage}/#{file}"
    stat = File.stat(path)
    rows = fixture_sql(path, "PRAGMA integrity_check; SELECT name,enabled FROM jails;").lines.map(&:strip)
    [stat.file? && stat.uid == Process.euid && (stat.mode & 0o777) == 0o600 && rows == ["ok", "sshd|1"] &&
       Digest::SHA256.file(source).hexdigest == checksum, "mode 0600; known row and source checksum preserved"]
  end
  holds "refused: snapshot accepts a staging directory open to its group" do
    before = Dir.children(stage).sort
    File.chmod 0o750, stage
    result = snapshot.call
    [result.status.exitstatus == 1 && Dir.children(stage).sort == before && Digest::SHA256.file(source).hexdigest == checksum,
     "exit=#{result.status.exitstatus}; source and staging inventory preserved"]
  ensure
    File.chmod 0o700, stage
  end
  holds "accepted: snapshot includes committed rows still in the source WAL" do
    Open3.popen3("timeout", "20", "sqlite3", "-batch", "-bail", source) do |input, output, errors, child|
      input.puts "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; INSERT INTO jails VALUES('wal-jail',1); SELECT 'ready';"
      input.flush
      loop do
        raise "WAL fixture writer did not start" unless IO.select([output], nil, nil, 5)
        line = output.gets
        raise "WAL fixture writer exited" unless line
        break if line.strip == "ready"
      end
      wal = "#{source}-wal"
      raise "fixture has no WAL to snapshot" unless File.size(wal).positive?

      before_files = Dir.children(stage)
      before_wal = Digest::SHA256.file(wal).hexdigest
      before_db = Digest::SHA256.file(source).hexdigest
      require_success(snapshot.call, "snapshot uncheckpointed committed WAL")
      added = Dir.children(stage) - before_files
      raise "expected one new snapshot" unless added.size == 1

      snap = "#{stage}/#{added.first}"
      contents = fixture_sql(snap, "SELECT name FROM jails ORDER BY name;").lines.map(&:strip)
      unchanged = Digest::SHA256.file(source).hexdigest == before_db && Digest::SHA256.file(wal).hexdigest == before_wal
      input.puts ".quit"
      input.close
      raise "fixture writer failed: #{errors.read}" unless child.value.success?

      [contents == %w[sshd wal-jail] && unchanged && (File.stat(snap).mode & 0o777) == 0o600,
       "committed WAL row captured; live source database and WAL unchanged"]
    end
  end

  holds "refused: snapshot publishes an image of an unsupported source schema" do
    older = File.join(File.dirname(source), "unsupported.sqlite")
    migration_source_database(older, "sshd")
    fixture_sql(older, "UPDATE fail2banDb SET version = 3;", readonly: false)
    checksum = Digest::SHA256.file(older).hexdigest
    before = Dir.children(stage).sort
    result = fail2zig "migrate", "snapshot", "--source-db", older, "--staging-dir", stage
    [result.status.exitstatus == 1 && Dir.children(stage).sort == before && Digest::SHA256.file(older).hexdigest == checksum,
     "unsupported snapshot exit=#{result.status.exitstatus}; input and staging contents preserved"]
  end
end
