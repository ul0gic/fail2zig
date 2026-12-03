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
end
