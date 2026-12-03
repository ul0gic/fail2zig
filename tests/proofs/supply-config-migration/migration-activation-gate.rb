# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that offline migration stages owners and only a resumed daemon activation installs protection.
# Holds: The source, destination and kernel namespace belong solely to the fixture.

require_relative "../proof"

Proof.run "CTL-079" do
  fixture = migration_run_fixture
  daemon = fixture.fetch(:daemon)
  invoke = fixture.fetch(:invoke)
  run = nil
  holds "refused: offline staging installs effects without an authorized destination" do
    result = invoke.call("cutover")
    document = result.output.lines.find { |line| line.start_with?("{") }
    raise "cutover report missing: #{result.first_line}" unless document

    run = JSON.parse(document).fetch("run_id")
    [result.status.exitstatus == 3 && run.match?(/\A[0-9a-f]{64}\z/) && firewall_peers(daemon).empty?,
     "exit=#{result.status.exitstatus}; staged run recorded with empty kernel inventory"]
  end
  holds "accepted: resuming the staged run activates the fixture owners" do
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start staged destination")
    raise "staged owners installed before activation" unless firewall_peers(daemon).empty?

    require_success(invoke.call("cutover", "--run-id", run), "resume authorized cutover")
    expected = [fixture.fetch(:peer), fixture.fetch(:protected_peer)].sort
    wait_until(15, "migrated kernel members") { firewall_peers(daemon) == expected && firewall_owners_match?(daemon, expected) }
    [true, "activated two fixture owners and verified both in the kernel"]
  end
end
