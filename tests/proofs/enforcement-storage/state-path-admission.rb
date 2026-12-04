# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks private state-file creation, state-path admission and writer exclusivity.
# Holds: Only a scratch daemon and its isolated state paths are used.

require "digest"
require_relative "../proof"

Proof.run "CTL-059" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  dir = File.dirname(state)
  holds "accepted: a new state file is owned by the service with mode 0600" do
    stat = File.stat(state)
    [stat.file? && stat.uid == uid("fail2zig") && (stat.mode & 0o777) == 0o600,
     format("mode=%04o; owner=%d", stat.mode & 0o777, stat.uid)]
  end

  holds "refused: a writer in another namespace opens the same state" do
    config = File.read(daemon.fetch(:config))
    second_config = "#{scratch_dir('second')}/config.toml"
    File.write second_config, config.sub(/^socket_path = .+$/, %Q(socket_path = "#{dir}/second.sock"))
    unit = "#{daemon.fetch(:unit_prefix)}-contender.service"
    result = start_daemon(unit, second_config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW])
    refused, code = fixture_refused_exit(unit, result)
    running = firewall_status(daemon).fetch("storage") == "healthy"
    [refused && running && !File.socket?("#{dir}/second.sock"), "contender exit=#{code}; original remains healthy=#{running}"]
  end

  stopped_fixture daemon
  { "group-accessible state file" => [state, 0o640], "group-writable state parent" => [dir, 0o770] }.each_with_index do |(name, (path, mode)), index|
    holds "refused: startup accepts a #{name}" do
      old = File.stat(path).mode & 0o777
      digest = Digest::SHA256.file(state).hexdigest
      File.chmod mode, path
      refused, code = assert_fixture_start_refused(daemon, "unsafe-#{index}")
      unchanged = Digest::SHA256.file(state).hexdigest == digest
      [refused && unchanged, "daemon exit=#{code}; state bytes preserved=#{unchanged}"]
    ensure
      File.chmod old, path if old
    end
  end

  holds "refused: an unrelated account owns the state file" do
    owner = File.stat(state).uid
    digest = Digest::SHA256.file(state).hexdigest
    File.chown uid("nobody"), nil, state
    refused, code = assert_fixture_start_refused(daemon, "wrong-owner")
    [refused && File.stat(state).uid == uid("nobody") && Digest::SHA256.file(state).hexdigest == digest,
     "daemon exit=#{code}; named state preserved"]
  ensure
    File.chown owner, nil, state if owner
  end

  holds "accepted: restored private state reopens" do
    reopened = "#{daemon.fetch(:unit_prefix)}-reopen.service"
    result = daemon.fetch(:launch).call(reopened)
    require_success(result, "reopen restored state")
    healthy = firewall_status(daemon).fetch("storage") == "healthy"
    stopped_fixture daemon, reopened
    [healthy, "restored state healthy"]
  end

  config = daemon.fetch(:config)
  original = File.read(config).sub("[defaults]\n", "[defaults]\nenforce = false\n")
  fixture_dir = scratch_dir "formats", owner: "fail2zig", mode: 0o700
  fixtures = {
    "legacy" => "NativeStateMigrationRequired", "foreign" => "ForeignDatabase", "newer" => "UnsupportedSchema"
  }
  fixtures.each do |label, diagnostic|
    holds "refused: startup replaces the #{label} state file" do
      path = "#{fixture_dir}/#{label}.db"
      case label
      when "legacy"
        File.binwrite path, "F2ZS\x04retained fixture bytes"
        File.write "#{path}.tmp", "sidecar sentinel"
      when "foreign"
        fixture_sql(path, "CREATE TABLE foreign_fixture(value TEXT); INSERT INTO foreign_fixture VALUES('retained');", readonly: false)
      when "newer"
        FileUtils.cp state, path
        fixture_sql(path, "PRAGMA user_version = 2147483647;", readonly: false)
      end
      chown "fail2zig", path
      File.chmod 0o600, path
      checked = "#{dir}/#{label}.toml"
      socket = "#{dir}/#{label}.sock"
      File.write checked, original.sub(/^state_file = .+$/, %Q(state_file = "#{path}")).sub(/^socket_path = .+$/, %Q(socket_path = "#{socket}"))
      before = File.stat(path)
      served = "#{daemon.fetch(:unit_prefix)}-#{label}.service"
      started = start_daemon(served, checked)
      refused, code = fixture_refused_exit(served, started)
      logs = require_success(command("journalctl", "-u", served, "--no-pager", "-o", "cat"), "read state-format refusal")
      after = File.stat(path)
      retained = case label
                 when "legacy" then File.binread(path, 4) == "F2ZS" && File.file?("#{path}.tmp")
                 when "foreign" then fixture_sql(path, "SELECT value FROM foreign_fixture;").strip == "retained"
                 when "newer" then fixture_sql(path, "PRAGMA user_version;").strip == "2147483647"
                 end
      [refused && logs.match?(/\b#{Regexp.escape(diagnostic)}\b/) && !File.socket?(socket) &&
        [before.dev, before.ino] == [after.dev, after.ino] && retained,
       "exit=#{code}; #{diagnostic} reported=#{logs.include?(diagnostic)}; database identity and format retained=#{retained}"]
    end
  end
end
