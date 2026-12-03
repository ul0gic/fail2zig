# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that rollback releases only verified migration owners and that iptables changes settle by kernel evidence.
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

  iptables = nil
  iptables_unit = nil
  native_peer = nil
  holds "accepted: verified iptables rollback preserves a superseding manual owner" do
    verified = migration_run_fixture(backend: "iptables", name: "verified-iptables")
    iptables = verified.fetch(:daemon)
    migrate = verified.fetch(:invoke)
    first = migrate.call("cutover")
    run_id = JSON.parse(first.output.lines.find { |line| line.start_with?("{") }).fetch("run_id")
    raise "first cutover did not stage offline" unless first.status.exitstatus == 3 && firewall_peers(iptables).empty?

    require_success(iptables.fetch(:launch).call(iptables.fetch(:unit)), "start iptables destination for activation")
    require_success(migrate.call("cutover", "--run-id", run_id), "activate the staged iptables run")
    native_peer = verified.fetch(:protected_peer)
    migrated_only = verified.fetch(:peer)
    expected = [native_peer, migrated_only].sort
    wait_until(15, "both initial iptables owners installed") { firewall_peers(iptables) == expected }
    client = iptables.fetch(:client)
    manual = proof_json(client.call("ban", native_peer, "--jail", "live", "--duration", "10m", "--force"), "supersede migrated owner")
    raise "superseding request did not apply" unless manual.fetch("outcome") == "applied"

    stopped_fixture iptables
    kept_at_stop = firewall_peers(iptables) == expected
    restored = migrate.call("rollback", "--run-id", run_id)
    raise "source restoration did not wait for verification: #{restored.first_line}" unless restored.status.exitstatus == 3

    iptables_unit = "#{iptables.fetch(:unit_prefix)}-verify.service"
    require_success(iptables.fetch(:launch).call(iptables_unit), "restart the iptables destination")
    listen verified.fetch(:runtime), as: "fail2zig"
    witness = File.join(verified.fetch(:paths), "fail2ban-server")
    FileUtils.cp "/usr/bin/sleep", witness
    pid = background witness, "60"
    wait_until(5, "the scratch source process to start") { File.read("/proc/#{pid}/comm").strip == "fail2ban-server" }
    result = migrate.call("rollback", "--run-id", run_id, "--source-verified")
    wait_until(15, "only the superseding manual iptables owner to remain") do
      firewall_peers(iptables) == [native_peer] && firewall_owners_match?(iptables, [native_peer])
    end
    [kept_at_stop && result.status.exitstatus == 0, "verified release exit=#{result.status.exitstatus}; clean stop retained both; rollback kept only the native owner"]
  end

  holds "accepted: iptables ban, reload, unban and disable retain their confirmed kernel meaning" do
    raise "verified iptables fixture is missing" unless iptables && iptables_unit && native_peer

    client = iptables.fetch(:client)
    peer = "192.0.2.81"
    ban = client.call("ban", peer, "--jail", "live", "--duration", "5m", "--force")
    installed = firewall_peers(iptables)
    config = iptables.fetch(:config)
    File.write config, File.read(config).sub('bantime = "10m"', 'bantime = "11m"')
    reload = client.call("reload")
    retained = firewall_peers(iptables)
    wait_until(12, "healthy iptables storage after reload") { firewall_status(iptables).fetch("storage") == "healthy" }
    unban = client.call("unban", peer, "--jail", "live")
    released = firewall_peers(iptables)
    disable = client.call("jail", "disable", "live")
    final_peers = firewall_peers(iptables)
    final_owners = firewall_owners(iptables)

    exits = [ban, reload, unban, disable].map { |result| result.status.exitstatus }
    outcomes = [ban, reload, unban, disable].map { |result| JSON.parse(result.output)["outcome"] }
    original = [native_peer, peer].sort
    checks = [exits == [0, 0, 0, 0], outcomes == %w[applied applied applied applied],
              installed == original, retained == original, released == [native_peer], final_peers.empty?, final_owners.empty?]
    [checks.all?, "ban/reload/unban/disable exits=#{exits.inspect}; outcomes=#{outcomes.inspect}\n" \
                  "kernel after ban=#{installed.inspect}; after reload=#{retained.inspect}; after unban=#{released.inspect}\n" \
                  "kernel after disable=#{final_peers.inspect}; owners after disable=#{final_owners.inspect}"]
  end
end
