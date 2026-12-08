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

  holds "refused: a disabled destination jail keeps the same run retryable while another jail enforces" do
    disabled = migration_run_fixture(name: "disabled-destination-jail")
    target = disabled.fetch(:daemon)
    migrate = disabled.fetch(:invoke)
    staged = migrate.call("cutover")
    report_line = staged.output.lines.find { |line| line.start_with?("{") }
    raise "disabled-jail fixture did not stage: #{staged.first_line}" unless staged.status.exitstatus == 3 && report_line
    run_id = JSON.parse(report_line).fetch("run_id")

    require_success(target.fetch(:launch).call(target.fetch(:unit)), "start disabled-jail migration destination")
    require_success(target.fetch(:client).call("jail", "disable", "live"), "disable the imported destination jail")
    File.write(target.fetch(:short), "Failed password for guard from 192.0.2.181 port 43210 ssh2\n", mode: "a")
    wait_until(12, "the remaining short jail to enforce its guard owner") do
      firewall_status(target).fetch("protection") == "active" && firewall_peers(target) == ["192.0.2.181"]
    end

    refused = migrate.call("cutover", "--run-id", run_id)
    reported = migrate.call("status", "--run-id", run_id)
    status = JSON.parse(reported.output)
    staged_retryable = reported.status.exitstatus == 1 && status.values_at("run_id", "state", "outcome") == [run_id, "staged", "incompatible"] &&
                       status.fetch("steps").last.values_at("step", "outcome") == ["activate_owners", "incompatible"]
    no_import = firewall_peers(target) == ["192.0.2.181"] && firewall_owners(target) == ["192.0.2.181"]

    require_success(target.fetch(:client).call("jail", "enable", "live"), "enable the imported destination jail")
    resumed = migrate.call("cutover", "--run-id", run_id)
    expected = [disabled.fetch(:peer), disabled.fetch(:protected_peer), "192.0.2.181"].sort
    wait_until(15, "same migration run to activate owners after jail enable") do
      firewall_peers(target) == expected && firewall_owners_match?(target, expected)
    end
    [refused.status.exitstatus == 1 && staged_retryable && no_import && resumed.success?,
     "first activation exit=#{refused.status.exitstatus}, state=#{status.fetch('state')}, step=#{status.fetch('steps').last.values_at('step', 'outcome').join('/')}; " \
     "other jail protection remained active; same run resumed with all owners confirmed"]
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
    wait_until(15, "the standing sets to confirm before activation") do
      firewall_status(target).fetch("standing").fetch("sets").all? { |set| set.fetch("confirmed") }
    end
    before = standing_kernel(target)
    refused = full.fetch(:invoke).call("cutover", "--run-id", run_id)
    imports = fixture_sql(full.fetch(:destination), "SELECT count(*) FROM placement WHERE origin=5;").strip
    activations = fixture_sql(full.fetch(:destination), "SELECT count(*) FROM migration_activations WHERE run_id=x'#{run_id}';").strip
    unchanged = refused.status.exitstatus == 1 && imports == "0" && activations == "0" && firewall_peers(target).empty? && before.fetch("hosts4").empty? &&
                standing_kernel(target) == before

    File.write(config, File.read(config).sub("standing_ceiling = 1", "standing_ceiling = 2"))
    reloaded = target.fetch(:client).call("reload")
    resumed = full.fetch(:invoke).call("cutover", "--run-id", run_id)
    wait_standing(target, full.fetch(:peer), 30)
    wait_standing(target, full.fetch(:protected_peer), 30)
    [unchanged && reloaded.success? && resumed.success? &&
       standing_kernel(target).except("marker") == before.except("marker").merge("hosts4" => [full.fetch(:peer), full.fetch(:protected_peer)].sort),
     "first activation exit=#{refused.status.exitstatus}, imported placements=#{imports}, activation rows=#{activations}; " \
     "reload exit=#{reloaded.status.exitstatus}, same run exit=#{resumed.status.exitstatus}, both standing owners confirmed"]
  end
end
