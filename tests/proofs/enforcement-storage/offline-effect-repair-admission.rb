# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks no-op effect repair and the documented offline admission refusals.
# Holds: Every repair invocation targets the service-owned scratch database.

require "digest"
require_relative "../proof"

Proof.run "CTL-030" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  config = daemon.fetch(:config)
  base = "#{state}.effect-evidence-*.backup"
  repair = ->(mode) { fail2zig "repair-effect-evidence", "--config", config, mode, as: "fail2zig" }

  holds "refused: effect repair runs alongside the live writer" do
    before = firewall_status(daemon).fetch("generation")
    result = repair.call("--apply")
    [result.status.exitstatus == 1 && Dir.glob(base).empty? &&
       firewall_status(daemon).fetch("generation") == before && firewall_peers(daemon).empty?,
     "exit=#{result.status.exitstatus}; no backup or firewall change"]
  end
  stopped_fixture daemon
  holds "accepted: a healthy offline check and apply leave state and backups alone" do
    before = Digest::SHA256.file(state).hexdigest
    require_success(repair.call("--check"), "check healthy offline state")
    require_success(repair.call("--apply"), "apply healthy offline state")
    [Digest::SHA256.file(state).hexdigest == before && Dir.glob(base).empty?, "state checksum unchanged; no backup"]
  end
  holds "refused: effect repair upgrades or changes an unsupported schema" do
    fixture_sql state, "PRAGMA user_version=999;", readonly: false
    before = Digest::SHA256.file(state).hexdigest
    result = repair.call("--apply")
    version = Integer(fixture_sql(state, "PRAGMA user_version;"))
    [result.status.exitstatus == 1 && version == 999 && Digest::SHA256.file(state).hexdigest == before && Dir.glob(base).empty?,
     "exit=#{result.status.exitstatus}; schema=#{version}; no backup"]
  end
end
