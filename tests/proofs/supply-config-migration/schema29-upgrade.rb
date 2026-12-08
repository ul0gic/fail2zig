# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that schema-29 upgrade preserves owners, deadlines and admin receipts across restart and retires the old history consumer.
# Holds: Each source state, daemon unit and private network belongs only to this proof run.

require "digest"
require_relative "../proof"
require_relative "upgrade-fixtures"

Proof.run "CTL-129" do
  diag = diag_executable
  sequence = 0
  start_stopped_at_page = lambda do |fixture, occurrence|
    sequence += 1
    unit = "f2z-proof-upgrade-#{Process.pid}-#{sequence}.service"
    on_exit do
      command "systemctl", "stop", unit
      command "systemctl", "reset-failed", unit
    end
    result = command "systemd-run", "--no-block", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
                    "--property=TimeoutStartSec=120", "--property=User=fail2zig", "--property=Group=fail2zig", "--property=PrivateNetwork=yes",
                    "--property=AmbientCapabilities=CAP_NET_ADMIN", "--property=CapabilityBoundingSet=CAP_NET_ADMIN",
                    "--property=Environment=F2Z_DIAG_STOP_AT=upgrade_page", "--property=Environment=F2Z_DIAG_STOP_AFTER=#{occurrence}",
                    diag, "--config", fixture.fetch(:config), seconds: 20
    require_success(result, "launch diagnostic schema-29 upgrade")
    wait_until(120, "upgrade stop point #{occurrence}") do
      unit_state = command("systemctl", "show", unit, "--property=ActiveState", "--value").output.strip
      if unit_state == "failed"
        raise "upgrade exited before stop point #{occurrence}: #{journal(unit).lines.last(6).join.strip}"
      end
      pid = command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip.to_i
      pid.positive? && File.read("/proc/#{pid}/stat").rpartition(")").last.split.first == "T"
    end
    [unit, result]
  end
  restart = lambda do |fixture, suffix|
    sequence += 1
    unit = "f2z-proof-upgrade-#{Process.pid}-#{suffix}-#{sequence}.service"
    result = start_daemon unit, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"]
    warn journal(unit).lines.last(6).join unless result.success?
    require_success(result, "resume schema-29 upgrade")
    unit
  end

  original_owners = <<~SQL
    SELECT hex(substr(n.canonical_scope,17,4)),CASE WHEN o.lease_kind=2 AND o.origin=2 THEN '' ELSE o.jail END,o.lease_kind
    FROM effect_owners o JOIN native_effects n USING(scope_key) WHERE o.lease_kind IN(1,2) ORDER BY 1,2,3;
  SQL
  carried_owners = <<~SQL
    SELECT hex(substr(p.scope,2,4)),coalesce(c.name,''),CASE p.state WHEN 1 THEN 1 ELSE 2 END
    FROM placement p LEFT JOIN placer c ON c.id=p.placer WHERE p.state IN(1,3) ORDER BY 1,2,3;
  SQL
  proofs = (1..7).map { |occurrence| ["small-0414", occurrence, nil] } +
           [1, 2].map { |occurrence| ["paged-0414", occurrence, occurrence * 256] }
  proofs.each do |name, occurrence, owner_cursor|
    label = owner_cursor ? "owner page at cursor #{owner_cursor}" : "upgrade_page occurrence #{occurrence}"
    holds "accepted: kill after #{label} resumes with every owner once" do
      fixture = upgrade_fixture(name)
      state = fixture.fetch(:state)
      expected = fixture_sql(state, original_owners).lines
      raise "missing or duplicate legacy owner fixtures" if expected.empty? || expected.uniq != expected
      stopped_unit, = start_stopped_at_page.call(fixture, occurrence)
      before_kill = fixture_sql(state, "SELECT phase || ':' || cursor || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
      raise "upgrade stop point #{occurrence} did not leave durable progress: #{before_kill.inspect}" if before_kill.empty?
      if owner_cursor && !before_kill.start_with?("1:#{owner_cursor}:")
        raise "expected an intermediate owner cursor, observed #{before_kill}"
      end
      require_success(command("systemctl", "kill", "--signal=SIGKILL", stopped_unit), "kill upgrade stopped at page #{occurrence}")
      wait_until(15, "stopped upgrade unit #{stopped_unit} to exit") { !command("systemctl", "is-active", "--quiet", stopped_unit).success? }
      unit = restart.call(fixture, "resume")
      version = fixture_sql(fixture.fetch(:state), "PRAGMA user_version;").strip
      owners = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement;").strip
      cut_deadlines = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE cut_from_us IS NOT NULL AND deadline_us=(SELECT instant_us+604800000000 FROM upgrade_state WHERE id=1);").strip
      progress = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || cursor || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
      instant = progress.split(":").last.to_i
      actual = fixture_sql(state, carried_owners).lines
      complete = version == "30" && owners.to_i == expected.size && expected == actual && progress.start_with?("0:") &&
                 (owner_cursor || cut_deadlines == "5") &&
                 instant.positive? && instant == before_kill.split(":").last.to_i &&
                 File.file?("#{fixture.fetch(:state)}.pre30-backup") && File.socket?(fixture.fetch(:socket))
      require_success(command("systemctl", "stop", unit), "stop resumed upgrade daemon")
      [complete, "progress #{before_kill} -> #{progress}; schema=#{version}; exact owners=#{expected == actual}; placements=#{owners}"]
    end
  end

  holds "accepted: a complete schema-29 upgrade carries every owner once and writes one cut instant" do
    fixture = upgrade_fixture("small-0414")
    unit = restart.call(fixture, "clean")
    progress = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    owners = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement;").strip
    cuts = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE cut_from_us IS NOT NULL AND deadline_us=(SELECT instant_us+604800000000 FROM upgrade_state WHERE id=1);").strip
    require_success(command("systemctl", "stop", unit), "stop cleanly upgraded daemon")
    [progress.start_with?("0:") && progress.split(":").last.to_i.positive? && owners == "20" && cuts == "5",
     "phase/instant=#{progress}; placements=#{owners}; cuts from recorded instant=#{cuts}"]
  end

  holds "accepted: a second start leaves the completed upgrade and cut instant unchanged" do
    fixture = upgrade_fixture("small-0414")
    first = restart.call(fixture, "complete")
    before = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    bytes = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
    require_success(command("systemctl", "stop", first), "stop first completed upgrade start")
    second = restart.call(fixture, "second")
    after = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    final_bytes = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
    placements = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement;").strip
    cut_deadlines = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE cut_from_us IS NOT NULL AND deadline_us=(SELECT instant_us+604800000000 FROM upgrade_state WHERE id=1);").strip
    require_success(command("systemctl", "stop", second), "stop second completed upgrade start")
    [before == after && bytes == final_bytes && placements == "20" && cut_deadlines == "5", "progress #{before} -> #{after}; placements=#{placements}; cut deadlines=#{cut_deadlines}; state bytes unchanged=#{bytes == final_bytes}"]
  end

  holds "accepted: restart after the first receipt page preserves all 4,096 receipts and retires the legacy history consumer" do
    fixture = upgrade_fixture("small-0414")
    state = fixture.fetch(:state)
    fixture_write(state, <<~SQL)
      WITH RECURSIVE slots(n) AS (
        SELECT 1 UNION ALL SELECT n+1 FROM slots WHERE n < 4096-(SELECT count(*) FROM admin_requests)
      ), template AS MATERIALIZED (SELECT * FROM admin_requests ORDER BY request_id LIMIT 1)
      INSERT INTO admin_requests(request_id,kind,subject,outcome,generation,mutation_revision,committed_us,detail,admission_revision)
      SELECT CAST(printf('upgrade-receipt-%016d',n) AS BLOB),kind,subject,outcome,generation,mutation_revision,committed_us,detail,admission_revision
      FROM slots CROSS JOIN template;
    SQL
    receipts = <<~SQL
      SELECT hex(request_id),kind,hex(subject),outcome,hex(generation),mutation_revision,committed_us,hex(detail),admission_revision
      FROM admin_requests ORDER BY request_id;
    SQL
    legacy_consumer = <<~SQL
      SELECT (SELECT count(*) FROM consumer_manifests WHERE jail='@history'),
             (SELECT count(*) FROM consumer_checkpoints WHERE kind=5);
    SQL
    expected = fixture_sql(state, receipts).lines
    before = fixture_sql(state, legacy_consumer).strip
    raise "expected 4,096 legacy receipts and one history consumer and checkpoint" unless expected.size == 4096 && before == "1|1"

    # Why: The small fixture commits one owner, tracking and history page each before the first receipt page.
    stopped_unit, = start_stopped_at_page.call(fixture, 4)
    progress = fixture_sql(state, "SELECT phase,cursor FROM upgrade_state WHERE id=1;").strip
    first_page = fixture_sql(state, receipts).lines
    raise "expected durable receipt cursor 256, observed #{progress}" unless progress == "4|256"
    require_success(command("systemctl", "kill", "--signal=SIGKILL", stopped_unit), "kill after the first receipt page")
    wait_until(15, "receipt page unit to exit") { !command("systemctl", "is-active", "--quiet", stopped_unit).success? }

    unit = restart.call(fixture, "receipts")
    after = fixture_sql(state, legacy_consumer).strip
    actual = fixture_sql(state, receipts).lines
    backup = fixture_sql("#{state}.pre30-backup", receipts).lines
    require_success(command("systemctl", "stop", unit), "stop the resumed receipt upgrade")
    [first_page == expected.first(256) && actual == expected && backup == expected && after == "0|0",
     "committed receipts=#{first_page.size}; carried=#{actual.size}; exact rows=#{actual == expected}; backup=#{backup == expected}; consumer/checkpoints #{before} -> #{after}"]
  end

  holds "accepted: an ended owner whose removal was owed becomes retiring and is removed on the resumed start" do
    fixture = upgrade_fixture("owed-removal")
    stopped_unit, = start_stopped_at_page.call(fixture, 1)
    require_success(command("systemctl", "kill", "--signal=SIGKILL", stopped_unit), "kill owed-removal upgrade at its page")
    wait_until(15, "owed-removal upgrade unit to exit") { !command("systemctl", "is-active", "--quiet", stopped_unit).success? }
    unit = restart.call(fixture, "owed")
    retiring = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE state=5 AND end_reason=12;").strip
    owed_evidence = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM active_evidence WHERE scope IN(SELECT scope FROM placement WHERE state=5 AND end_reason=12);").strip
    require_success(command("systemctl", "stop", unit), "stop owed-removal fixture")
    [retiring == "1" && owed_evidence == "0", "retiring before-upgrade placements=#{retiring}; active evidence remaining=#{owed_evidence}"]
  end

  holds "accepted: a carried permanent ban and another jail's finite claim for the same address both remain in force" do
    fixture = upgrade_fixture("permanent-overlap")
    unit = restart.call(fixture, "overlap")
    scope = fixture_host_scope("192.0.2.51")
    states = fixture_sql(fixture.fetch(:state), "SELECT group_concat(state, ',') FROM (SELECT state FROM placement WHERE scope=#{scope} ORDER BY state);").strip
    pid = Integer(command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip)
    rules = command("nsenter", "-t", pid.to_s, "-n", "nft", "list", "ruleset").output
    require_success(command("systemctl", "stop", unit), "stop overlapping-claim upgrade daemon")
    [states == "1,3" && rules.include?("192.0.2.51"), "placements states=#{states}; nftables contains 192.0.2.51=#{rules.include?("192.0.2.51")}"]
  end

  holds "accepted: a carried permanent CIDR is present in the standing kernel set after upgrade" do
    fixture = upgrade_fixture("permanent-range")
    unit = restart.call(fixture, "range")
    range = "198.51.100.0/24"
    states = fixture_sql(fixture.fetch(:state), "SELECT group_concat(state, ',') FROM placement;").strip
    pid = Integer(command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip)
    rules = command("nsenter", "-t", pid.to_s, "-n", "nft", "list", "ruleset").output
    require_success(command("systemctl", "stop", unit), "stop permanent-range upgrade daemon")
    [states == "3" && rules.include?(range), "placements states=#{states}; nftables contains #{range}=#{rules.include?(range)}"]
  end

  holds "accepted: a full-prefix rule installed by 0.4.14 is inspected after upgrade and released" do
    old_binary = ENV.fetch("FAIL2ZIG_OLD_BIN")
    prepared = upgrade_fixture("small-0414")
    daemon = firewall_fixture("nftables", name: "legacy-full-prefix")
    state = File.join(File.dirname(daemon.fetch(:config)), "state.sqlite")
    FileUtils.cp(prepared.fetch(:state), state, preserve: true)
    FileUtils.chown("fail2zig", "fail2zig", state)
    config = daemon.fetch(:config)
    File.write(config, File.read(config).sub("[jails.live]", "[jails.sshd]"))
    old_unit = "#{daemon.fetch(:unit_prefix)}-old.service"
    require_success(daemon.fetch(:launch).call(old_unit, config, binary: old_binary), "start 0.4.14 on schema-29 state")
    old_ban = command(old_binary, "--socket", File.join(File.dirname(config), "fail2zig.sock"), "ban", "198.18.0.230",
                      "--scope", "net", "198.18.0.230/32", "--jail", "sshd", "--duration", "3600", as: "fail2zig")
    require_success(old_ban, "install full-prefix rule with 0.4.14")
    old_kernel = firewall_peers(daemon).include?("198.18.0.230")
    stopped_fixture daemon, old_unit
    new_unit = "#{daemon.fetch(:unit_prefix)}-candidate.service"
    require_success(daemon.fetch(:launch).call(new_unit, config), "upgrade and start candidate on schema-29 state")
    view = proof_json(daemon.fetch(:client).call("lookup", "198.18.0.230/32"), "inspect upgraded full-prefix owner")
    listed = view.fetch("state") == "active" && firewall_peers(daemon).include?("198.18.0.230")
    released = daemon.fetch(:client).call("unban", "198.18.0.230/32", "--scope", "net", "--jail", "sshd")
    wait_until(15, "the legacy full-prefix rule to leave the kernel") { !firewall_peers(daemon).include?("198.18.0.230") }
    [old_kernel && listed && released.success?, "0.4.14 installed=#{old_kernel}; candidate lookup=#{view.fetch('state')}; unban exit=#{released.status.exitstatus}; rule removed"]
  end

  holds "refused: a state below schema 29 is not changed or backed up" do
    fixture = upgrade_fixture("below-29")
    before = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
    sequence += 1
    unit = "f2z-proof-upgrade-#{Process.pid}-old-#{sequence}.service"
    launched = start_daemon unit, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"]
    refused, code = fixture_refused_exit(unit, launched)
    log = command("journalctl", "-u", unit, "--no-pager", "-o", "cat").output
    [refused && code != 0 && log.include?("Upgrade to 0.4.14 first") && before == Digest::SHA256.file(fixture.fetch(:state)).hexdigest &&
       !upgrade_backup?(fixture) && !File.exist?(fixture.fetch(:socket)),
     "start exit=#{code}; state unchanged; backup absent=#{!upgrade_backup?(fixture)}; refusal=#{log.lines.grep(/Upgrade to 0.4.14/).last.to_s.strip}"]
  end
end
