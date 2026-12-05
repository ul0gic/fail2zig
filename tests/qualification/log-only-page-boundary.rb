# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks every position in a mixed-family log-only list after real input or a prepared full-pool restart.
# Holds: Preparation changes only the stopped private fixture and keeps the genuine seed's policy, lease and clock.

require "digest"
require "ipaddr"
require_relative "../proofs/proof"

abort "usage: log-only-page-boundary.rb [--ceiling]" unless [[], ["--ceiling"]].include?(ARGV)
ceiling = ARGV == ["--ceiling"]
count = ceiling ? 65_536 : 257
v4 = (1..(count + 1) / 2).map { |i| "198.18.#{i / 256}.#{i % 256}" }
v6 = (1..count / 2).map { |i| "2001:db8::#{i.to_s(16)}" }
expected = (v4 + v6).map { |ip| IPAddr.new(ip).hton }

Proof.run "log-only publication at #{count} rows" do
  daemon = firewall_fixture("nftables", name: "boundary")
  config = daemon.fetch(:config)
  File.write config, File.read(config)
    .sub(/\[jails\.live\].*?(?=\[jails\.short\])/m, "")
    .sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
    .sub(%(bantime = "#{daemon.fetch(:short_seconds)}s"), 'bantime = "permanent"')
  state = File.join(File.dirname(config), "state.sqlite")
  socket = File.join(File.dirname(config), "fail2zig.sock")
  unit = daemon.fetch(:unit)
  require_success(daemon.fetch(:launch).call(unit), "start private seed daemon")
  log = daemon.fetch(:short)
  peers = ceiling ? v4.take(1) : v4.reverse.zip(v6.reverse).flatten.compact
  firewall_failures(log, peers)
  wait_until(45, "all #{peers.size} native decision rows and the last file offset") do
    fixture_sql(state, <<~SQL).strip == "#{peers.size}|#{File.size(log)}"
      SELECT count(*),(SELECT json_extract(CAST(cursor AS TEXT),'$.offset') FROM source_cursors WHERE jail='short')
      FROM retry_decisions WHERE jail='short' AND enforce=0 AND ordinal=1 AND lease_kind=2;
    SQL
  end
  marker = "would-ban: jail='short'"
  wait_until(8, "a notice for a genuine seed decision") { journal(unit).include?(marker) }
  stopped_fixture(daemon)

  if ceiling
    # Why: One transaction on a stopped fixture creates a known 65,536-row restore without attributing synthetic rows to ingestion.
    path = File.join(File.dirname(config), "prepare.sql")
    File.open(path, "w") do |sql|
      sql.puts "PRAGMA foreign_keys=ON;", "BEGIN;", "CREATE TEMP TABLE subjects(family INTEGER,subject BLOB);"
      expected.drop(1).each_slice(256) do |keys|
        values = keys.map { |key| "(#{key.bytesize == 4 ? 4 : 6},X'#{key.unpack1('H*')}')" }
        sql.puts "INSERT INTO subjects VALUES #{values.join(',')};"
      end
      sql.puts <<~SQL
        INSERT INTO retry_states(jail,family,subject,last_processed_us,lease_kind,deadline_us,decisions,attempts)
        SELECT seed.jail,s.family,s.subject,seed.last_processed_us,seed.lease_kind,seed.deadline_us,seed.decisions,seed.attempts
        FROM retry_states seed CROSS JOIN subjects s WHERE seed.jail='short' AND seed.family=4 AND seed.subject=X'#{expected.first.unpack1('H*')}';
        COMMIT;
      SQL
    end
    chown("fail2zig", path)
    require_success(command("sqlite3", "-bail", state, ".read #{path}", as: "fail2zig", seconds: 45), "prepare full-pool membership")
  end
  rows = fixture_sql(state, "SELECT count(*) FROM retry_states WHERE jail='short' AND lease_kind=2 AND decisions=1;").strip
  raise "unverified: prepared #{rows} permanent ordinal-one rows; expected #{count}" unless rows == count.to_s
  # Why: A full restore may use systemd's READY timeout extensions beyond the seed helper's short command deadline.
  reopened = "#{daemon.fetch(:unit_prefix)}-restore.service"
  on_exit do
    command("systemctl", "stop", reopened)
    command("systemctl", "reset-failed", reopened)
  end
  require_success(command("systemd-run", "--no-block", "--unit=#{reopened}", "-p", "Type=notify", "-p", "NotifyAccess=main",
                          "-p", "User=fail2zig", "-p", "Group=fail2zig", "-p", "TimeoutStartSec=90",
                          "-p", "NetworkNamespacePath=/run/netns/#{daemon.fetch(:unit_prefix)}", executable, "--config", config),
                  "start the prepared daemon")
  wait_until(120, "READY after restoring #{count} decisions") do
    phase = command("systemctl", "show", reopened, "--property=ActiveState", "--value").output.strip
    raise "restore failed: #{journal(reopened).lines.last(6).join.strip}" if phase == "failed"
    phase == "active"
  end
  holds "the ordinary list returns all #{count} permanent unconfirmed decisions exactly once in packed-address order" do
    result = command(executable, "--socket", socket, "--timeout", "10000", "--output", "json", "list", "--jail", "short", seconds: 120)
    listed = proof_json(result, "walk every public list page")
    actual = listed.map { |row| IPAddr.new(row.fetch("ip")).hton }
    fields = listed.all? do |row|
      row.fetch("jail") == "short" && row.fetch("origin") == "detection" && row.fetch("ban_count") == 1 &&
        row.fetch("permanent") && row.fetch("expiry_us").nil? && !row.fetch("confirmed") && !row.fetch("expired")
    end
    first_diff = (0...[expected.size, actual.size].max).find { |i| expected[i] != actual[i] }
    repeated = journal(reopened).lines.count { |line| line.include?(marker) }
    [actual == expected && fields && repeated.zero?, "input=#{peers.size} stored=#{rows} listed=#{actual.size} fields=#{fields} restart_notices=#{repeated} " \
     "first_different_index=#{first_diff.inspect} expected_sha256=#{Digest::SHA256.hexdigest(expected.join)} " \
     "actual_sha256=#{Digest::SHA256.hexdigest(actual.join)}"]
  end
end
