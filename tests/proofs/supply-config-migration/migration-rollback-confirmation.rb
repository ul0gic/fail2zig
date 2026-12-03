# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that rollback preserves destination protection until the source is restored and verified.
# Holds: No installed source service or non-fixture firewall objects are used.

require_relative "../proof"

Proof.run "CTL-080" do
  fixture = migration_run_fixture
  daemon = fixture.fetch(:daemon)
  invoke = fixture.fetch(:invoke)
  staged = invoke.call("cutover")
  raise "fixture should stage without destination socket: #{staged.first_line}" unless staged.status.exitstatus == 3

  run = JSON.parse(staged.output.lines.find { |line| line.start_with?("{") }).fetch("run_id")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start destination for cutover")
  require_success(invoke.call("cutover", "--run-id", run), "activate disposable migrated owners")
  expected = [fixture.fetch(:peer), fixture.fetch(:protected_peer)].sort
  wait_until(15, "initial migrated effects") { firewall_peers(daemon) == expected }
  stopped_fixture daemon
  holds "accepted: offline source restoration leaves destination effects installed" do
    result = invoke.call("rollback", "--run-id", run)
    raise "offline restore exit #{result.status.exitstatus}: #{result.output.lines.grep(/migrate rollback:/).last(3).join}" \
      unless result.status.exitstatus == 3
    restored = fixture_sql(fixture.fetch(:source), "SELECT ip FROM bans ORDER BY ip;").lines.map(&:strip)
    [restored == expected && firewall_peers(daemon) == expected,
     "exit=#{result.status.exitstatus}; source rows restored and destination effects remain"]
  end
  holds "refused: release proceeds without verified live source protection" do
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-rollback.service"), "reopen destination after source restore")
    unverified = invoke.call("rollback", "--run-id", run)
    absent_source = invoke.call("rollback", "--run-id", run, "--source-verified")
    [unverified.status.exitstatus == 3 && absent_source.status.exitstatus == 3 &&
       firewall_peers(daemon) == expected && firewall_owners_match?(daemon, expected),
     "unverified=#{unverified.status.exitstatus}; absent source=#{absent_source.status.exitstatus}; owners preserved"]
  end
end
