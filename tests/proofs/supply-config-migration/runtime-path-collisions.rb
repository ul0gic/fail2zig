# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks startup path and inode collisions before runtime files are opened.
# Holds: All colliding names and writable state are confined to the scratch fixture.

require "digest"
require_relative "../proof"

Proof.run "CTL-076" do
  daemon = operator_fixture
  path = daemon.fetch(:config)
  base = File.read(path)
  state = daemon.fetch(:state)
  holds "accepted: distinct paths start with healthy storage" do
    [firewall_status(daemon).fetch("storage") == "healthy", "distinct paths accepted"]
  end
  stopped_fixture daemon
  alias_path = "#{File.dirname(state)}/existing-state-alias"
  File.link(state, alias_path)
  [
    ["socket equals state", state],
    ["socket equals state sidecar", "#{state}-wal"],
    ["watched path aliases the state inode", alias_path]
  ].each_with_index do |(name, destination), index|
    holds "refused: #{name}" do
      before = Digest::SHA256.file(state).hexdigest
      candidate = if index < 2
                    base.sub(/^socket_path = .+$/, %Q(socket_path = "#{destination}"))
                  else
                    base.sub(daemon.fetch(:live), destination)
                  end
      File.write(path, candidate)
      refused, code = assert_fixture_start_refused(daemon, "collision-#{index}")
      [refused && Digest::SHA256.file(state).hexdigest == before && !File.socket?(destination),
       "daemon exit=#{code}; state checksum preserved"]
    end
  end

  [
    ["state and socket", "socket_path", state],
    ["sidecar and socket", "socket_path", "#{state}-wal"],
    ["state and log target", "log_target", state],
    ["sidecar and log target", "log_target", "#{state}-wal"],
    ["socket and log target", "log_target", daemon.fetch(:socket)]
  ].each_with_index do |(name, key, destination), index|
    holds "refused: a symlink aliases #{name}" do
      spare = "#{File.dirname(state)}/collision-symlink-#{index}"
      File.write(destination, "proof placeholder\n") unless File.exist?(destination)
      File.symlink destination, spare
      candidate = if key == "socket_path"
                    base.sub(/^socket_path = .+$/, %Q(socket_path = "#{spare}"))
                  else
                    base.sub("[global]\n", %Q([global]\nlog_target = "#{spare}"\n))
                  end
      File.write path, candidate
      before = Digest::SHA256.file(destination).hexdigest
      unit = "#{daemon.fetch(:unit_prefix)}-symlink-#{index}.service"
      start = daemon.fetch(:launch).call(unit)
      log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read symlink collision diagnostic")
      collision = log.lines.find { |line| line.include?("are the same file; refusing to start") }
      named = collision && collision.include?(spare) && collision.include?(destination)
      intact = File.file?(destination) && Digest::SHA256.file(destination).hexdigest == before && File.symlink?(spare)
      checks = [!start.success?, named, intact]
      [checks.all?, "start exit=#{start.status.exitstatus}; diagnostic=#{collision&.strip.inspect}; target and alias preserved=#{intact}"]
    end
  end
end
