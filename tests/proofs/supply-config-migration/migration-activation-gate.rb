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

  holds "refused: a running log-only destination activates staged owners" do
    disabled = migration_run_fixture(name: "log-only-destination", log_only: true)
    target = disabled.fetch(:daemon)
    invoke_log_only = disabled.fetch(:invoke)
    staged = invoke_log_only.call("cutover")
    document = staged.output.lines.find { |line| line.start_with?("{") }
    run_id = JSON.parse(document).fetch("run_id")
    raise "log-only fixture did not stage offline" unless staged.status.exitstatus == 3 && firewall_peers(target).empty?

    require_success(target.fetch(:launch).call(target.fetch(:unit)), "start log-only destination")
    wait_until(12, "healthy log-only destination with a live socket") { firewall_status(target).fetch("protection") == "log-only" }
    result = invoke_log_only.call("cutover", "--run-id", run_id)
    [result.status.exitstatus == 1 && firewall_peers(target).empty? && firewall_owners(target).empty?,
     "activation exit=#{result.status.exitstatus}; log-only destination has no listed owner or installed rule"]
  end

  holds "accepted: an imported permanent owner activates as a confirmed standing placement" do
    permanent = migration_run_fixture(name: "permanent-import", permanent: true)
    target = permanent.fetch(:daemon)
    migrate = permanent.fetch(:invoke)
    staged = migrate.call("cutover")
    report_line = staged.output.lines.find { |line| line.start_with?("{") }
    raise "permanent import did not stage: #{staged.first_line}" unless staged.status.exitstatus == 3 && report_line
    run_id = JSON.parse(report_line).fetch("run_id")
    require_success(target.fetch(:launch).call(target.fetch(:unit)), "start destination for permanent import")
    require_success(migrate.call("cutover", "--run-id", run_id), "activate permanent import")
    wait_standing(target, permanent.fetch(:peer), 30)
    rows = standing_lookup(target, permanent.fetch(:peer)).fetch("placements")
    imported = rows.select { |row| row.values_at("origin", "state") == ["import", "standing"] }
    [imported.size == 1 && imported.first.dig("set", "confirmed") &&
       standing_kernel(target).values.flatten.include?(permanent.fetch(:peer)) && firewall_peers(target).include?(permanent.fetch(:protected_peer)),
     "imported permanent rows=#{imported.size}; standing confirmed=#{imported.first&.dig('set', 'confirmed')}; finite peer still active=#{firewall_peers(target).include?(permanent.fetch(:protected_peer))}"]
  end

  holds "refused: a permanent import over the destination ceiling is rejected whole and the same staged run succeeds after room is made" do
    full = migration_run_fixture(name: "ceiling-import", permanent_count: 2)
    target = full.fetch(:daemon)
    config = target.fetch(:config)
    File.write(config, File.read(config).sub("[global]\n", "[global]\nstanding_ceiling = 1\n"))
    staged = full.fetch(:invoke).call("cutover")
    run_id = JSON.parse(staged.output.lines.find { |line| line.start_with?("{") }).fetch("run_id")
    require_success(target.fetch(:launch).call(target.fetch(:unit)), "start ceiling-limited migration destination")
    refused = full.fetch(:invoke).call("cutover", "--run-id", run_id)
    imports = fixture_sql(full.fetch(:destination), "SELECT count(*) FROM placement WHERE origin=5;").strip
    activations = fixture_sql(full.fetch(:destination), "SELECT count(*) FROM migration_activations WHERE run_id=x'#{run_id}';").strip
    unchanged = refused.status.exitstatus == 1 && imports == "0" && activations == "0" && firewall_peers(target).empty? &&
                standing_kernel(target).values.flatten.empty?

    File.write(config, File.read(config).sub("standing_ceiling = 1", "standing_ceiling = 2"))
    reloaded = target.fetch(:client).call("reload")
    resumed = full.fetch(:invoke).call("cutover", "--run-id", run_id)
    wait_standing(target, full.fetch(:peer), 30)
    wait_standing(target, full.fetch(:protected_peer), 30)
    [unchanged && reloaded.success? && resumed.success? &&
       standing_kernel(target).values.flatten.sort == [full.fetch(:peer), full.fetch(:protected_peer)].sort,
     "first activation exit=#{refused.status.exitstatus}, imported placements=#{imports}, activation rows=#{activations}; " \
     "reload exit=#{reloaded.status.exitstatus}, same run exit=#{resumed.status.exitstatus}, both standing owners confirmed"]
  end
end
