# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks schema-29 owners, deadlines, tracking and receipts across upgrade and restart, including history consumer retirement.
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
  kill_stopped = lambda do |unit|
    require_success(command("systemctl", "kill", "--signal=SIGKILL", unit), "kill stopped upgrade #{unit}")
    # Why: A daemon stopped before readiness is still activating, so an inactive check alone cannot establish exit.
    wait_until(15, "stopped upgrade unit #{unit} to exit") do
      command("systemctl", "show", unit, "--property=MainPID", "--value").output.strip == "0"
    end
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
      kill_stopped.call(stopped_unit)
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

  holds "accepted: resumed tracking keeps a row exactly at findtime and drops one a microsecond older" do
    fixture = upgrade_fixture("small-0414")
    state = fixture.fetch(:state)
    unit, = start_stopped_at_page.call(fixture, 1)
    instant = Integer(fixture_sql(state, "SELECT instant_us FROM upgrade_state WHERE id=1 AND phase=2 AND cursor=0;"))
    kill_stopped.call(unit)

    # Why: The fixture uses the 600-second default, and an attempt can be older than its row's processing time.
    cutoff = instant - 600_000_000
    rows = [cutoff - 1, cutoff, cutoff + 1].map.with_index(1) do |processed, index|
      attempt = [processed - 1].pack("q<").unpack1("H*") + Digest::SHA256.hexdigest(processed.to_s)
      "('sshd',4,x'C000020#{index}',#{processed},0,NULL,0,x'#{attempt}')"
    end
    fixture_write(state, <<~SQL)
      INSERT INTO retry_states(jail,family,subject,last_processed_us,lease_kind,deadline_us,decisions,attempts)
      VALUES #{rows.join(",")};
    SQL

    # Why: Live retirement can remove the boundary rows as soon as the upgrade finishes.
    resumed, = start_stopped_at_page.call(fixture, 1)
    carried = fixture_sql(state, "SELECT hex(subject) FROM detection_evidence ORDER BY subject;").lines(chomp: true)
    saved = fixture_sql(state, "SELECT instant_us FROM upgrade_state WHERE id=1 AND phase=3;").strip
    kill_stopped.call(resumed)
    [saved == instant.to_s && carried == %w[C0000202 C0000203], "cut #{instant} -> #{saved}, carried #{carried.inspect}"]
  end

  holds "accepted: a complete schema-29 upgrade carries every owner once and writes one cut instant" do
    fixture = upgrade_fixture("small-0414")
    unit = restart.call(fixture, "clean")
    progress = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    owners = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement;").strip
    cuts = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE cut_from_us IS NOT NULL AND deadline_us=(SELECT instant_us+604800000000 FROM upgrade_state WHERE id=1);").strip
    require_success(command("systemctl", "stop", unit), "stop cleanly upgraded daemon")
    assert_capacity_layout(fixture.fetch(:state))
    [progress.start_with?("0:") && progress.split(":").last.to_i.positive? && owners == "20" && cuts == "5",
     "phase/instant=#{progress}; placements=#{owners}; cuts from recorded instant=#{cuts}"]
  end

  holds "accepted: a second start leaves the completed upgrade and cut instant unchanged" do
    fixture = upgrade_fixture("small-0414")
    state = fixture.fetch(:state)
    state_files = lambda do
      Dir.glob("#{state}*").select { |path| File.file?(path) }.sort.to_h do |path|
        [File.basename(path), Digest::SHA256.file(path).hexdigest]
      end
    end
    migration_tables = %w[placement placer membership record cause_detail records source_cursors pending_receipts admin_requests upgrade_state]
    tables = lambda do
      migration_tables.to_h do |table|
        info = fixture_sql(state, "PRAGMA table_info('#{table}');").lines.map { |line| line.split('|') }
        columns = info.map { |column| column.fetch(1) }
        present = !columns.empty?
        order = info.filter_map { |column| [column.fetch(5).to_i, column.fetch(1)] if column.fetch(5).to_i.positive? }.sort.map(&:last)
        values = columns.map { |column| "quote(\"#{column}\")" }.join(',')
        ordering = order.empty? ? '' : " ORDER BY #{order.map { |column| "\"#{column}\"" }.join(',')}"
        rows = if present
                 fixture_sql(state, "SELECT json_array(#{values}) FROM \"#{table}\"#{ordering};").lines.map { |line| JSON.parse(line) }
               else
                 []
               end
        [table, { present: present, columns: columns, rows: rows }]
      end
    end

    files_before_check = state_files.call
    preview = fail2zig "upgrade-check", "--config", fixture.fetch(:config), "--output", "json"
    preview_document = upgrade_json(preview)
    files_after_check = state_files.call
    check_unchanged = preview.status.exitstatus.zero? && preview_document.fetch("verdict") == "proceed" &&
                      preview_document.dig("state", "schema_version") == 29 && files_before_check == files_after_check &&
                      !File.exist?(fixture.fetch(:socket)) && !upgrade_backup?(fixture)

    first = restart.call(fixture, "complete")
    require_success(command("systemctl", "stop", first), "stop first completed upgrade start")
    before = tables.call
    before_has_migration_tables = migration_tables.all? { |table| before.fetch(table).fetch(:present) }
    progress = fixture_sql(state, "SELECT phase || ':' || cursor || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    backup = "#{state}.pre30-backup"
    backup_hash = File.file?(backup) ? Digest::SHA256.file(backup).hexdigest : nil
    second = restart.call(fixture, "second")
    require_success(command("systemctl", "stop", second), "stop second completed upgrade start")
    after = tables.call
    after_has_migration_tables = migration_tables.all? { |table| after.fetch(table).fetch(:present) }
    final_progress = fixture_sql(state, "SELECT phase || ':' || cursor || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    final_backup_hash = File.file?(backup) ? Digest::SHA256.file(backup).hexdigest : nil
    placements = fixture_sql(state, "SELECT count(*) FROM placement;").strip
    cut_deadlines = fixture_sql(state, "SELECT count(*) FROM placement WHERE cut_from_us IS NOT NULL AND deadline_us=(SELECT instant_us+604800000000 FROM upgrade_state WHERE id=1);").strip
    changed_tables = migration_tables.select { |table| before.fetch(table) != after.fetch(table) }
    migration_unchanged = changed_tables.empty?
    [check_unchanged && before_has_migration_tables && after_has_migration_tables && migration_unchanged &&
       progress == final_progress && backup_hash && backup_hash == final_backup_hash &&
       placements == "20" && cut_deadlines == "5",
     "offline check unchanged=#{files_before_check == files_after_check}; migration tables present=#{before_has_migration_tables}/#{after_has_migration_tables}; changed migration tables=#{changed_tables.empty? ? 'none' : changed_tables.join(',')}; upgrade_state #{progress} -> #{final_progress}; backup SHA unchanged=#{backup_hash && backup_hash == final_backup_hash}; placements=#{placements}; cut deadlines=#{cut_deadlines}"]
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
    kill_stopped.call(stopped_unit)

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
    scope = fixture_host_scope("192.0.2.54")
    source_owed = fixture_sql(fixture.fetch(:state), <<~SQL).strip
      SELECT count(*) FROM effect_owners o JOIN native_effects n USING(scope_key)
      JOIN effect_intents i ON i.intent_id=n.intent_id
      WHERE o.lease_kind=0 AND n.lease_kind=0 AND i.status IN(1,2);
    SQL
    stopped_unit, = start_stopped_at_page.call(fixture, 1)
    progress_before_kill = fixture_sql(fixture.fetch(:state), "SELECT phase || ':' || cursor || ':' || instant_us FROM upgrade_state WHERE id=1;").strip
    retiring_before = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE scope=#{scope} AND state=5 AND end_reason=12;").strip
    evidence_before = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM active_evidence WHERE scope=#{scope};").strip
    raise "owed-removal source or carried row mismatch: source=#{source_owed}, progress=#{progress_before_kill}, retiring=#{retiring_before}, evidence=#{evidence_before}" unless
      source_owed == "1" && progress_before_kill.start_with?("2:0:") && retiring_before == "1" && evidence_before == "1"
    kill_stopped.call(stopped_unit)
    unit = restart.call(fixture, "owed")
    retiring_after = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM placement WHERE scope=#{scope} AND state=5 AND end_reason=12;").strip
    evidence_after = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM active_evidence WHERE scope=#{scope};").strip
    closed = fixture_sql(fixture.fetch(:state), "SELECT count(*) FROM record WHERE scope=#{scope} AND end_reason=12;").strip
    require_success(command("systemctl", "stop", unit), "stop owed-removal fixture")
    [retiring_after == "0" && evidence_after == "0" && closed == "1",
     "source owed=#{source_owed}; carried before kill progress=#{progress_before_kill}, retiring=#{retiring_before}, evidence=#{evidence_before}; " \
     "after resumed start retiring=#{retiring_after}, active evidence=#{evidence_after}, before-upgrade records=#{closed}"]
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
    daemon = firewall_fixture("nftables", name: "legacy-full-prefix")
    config = daemon.fetch(:config)
    File.write(config, File.read(config).sub("[jails.live]", "[jails.sshd]"))
    old_unit = "#{daemon.fetch(:unit_prefix)}-old.service"
    address = "198.18.0.230"
    table = nil
    old_drop_rule = lambda do
      document = JSON.parse(firewall_kernel(daemon, "nft", "-j", "list", "chain", "inet", table, "input"))
      document.fetch("nftables").any? do |item|
        rule = item["rule"]
        next false unless rule && rule.values_at("family", "table", "chain") == ["inet", table, "input"]

        expressions = rule.fetch("expr")
        source_match = expressions.any? do |expression|
          match = expression["match"]
          match && match.values_at("op", "right") == ["==", address] &&
            match.dig("left", "payload").values_at("protocol", "field") == ["ip", "saddr"]
        end
        source_match && expressions.any? { |expression| expression.key?("drop") }
      end
    end
    require_success(daemon.fetch(:launch).call(old_unit, config, binary: old_binary), "start 0.4.14 on schema-29 state")
    table = nft_table(daemon)
    old_ban = command(old_binary, "--socket", File.join(File.dirname(config), "fail2zig.sock"), "ban", address,
                      "--scope", "net", "#{address}/32", "--jail", "sshd", "--duration", "3600", as: "fail2zig")
    require_success(old_ban, "install full-prefix rule with 0.4.14")
    wait_until(10, "0.4.14's full-prefix drop rule in the owned input chain") { old_drop_rule.call }
    old_kernel = old_drop_rule.call
    stopped_fixture daemon, old_unit
    new_unit = "#{daemon.fetch(:unit_prefix)}-candidate.service"
    require_success(daemon.fetch(:launch).call(new_unit, config), "upgrade and start candidate on schema-29 state")
    view = nil
    legacy_after_upgrade = nil
    wait_until(15, "the upgraded host owner to replace the legacy prefix rule") do
      view = proof_json(daemon.fetch(:client).call("lookup", address), "inspect upgraded full-prefix owner")
      legacy_after_upgrade = old_drop_rule.call
      view.fetch("state") == "active" && firewall_peers(daemon).include?(address) && !legacy_after_upgrade
    end
    host_before_release = firewall_peers(daemon).include?(address)
    released = daemon.fetch(:client).call("unban", address, "--jail", "sshd")
    wait_until(15, "the released full-prefix owner to leave both kernel forms") do
      !firewall_peers(daemon).include?(address) && !old_drop_rule.call
    end
    host_after_release = firewall_peers(daemon).include?(address)
    [old_kernel && view.fetch("state") == "active" && host_before_release && !legacy_after_upgrade &&
       released.success? && !host_after_release && !old_drop_rule.call,
     "0.4.14 input-chain /32 drop=#{old_kernel}; candidate lookup=#{view.fetch('state')}; host active=" \
     "before release=#{host_before_release}, after=#{host_after_release}; legacy rule remained=#{legacy_after_upgrade}; unban exit=#{released.status.exitstatus}; both kernel forms removed"]
  end

  holds "refused: a state below schema 29 is not changed or backed up" do
    fixture = upgrade_fixture("below-29")
    before = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
    sequence += 1
    unit = "f2z-proof-upgrade-#{Process.pid}-old-#{sequence}.service"
    launched = start_daemon unit, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"]
    refused, code = fixture_refused_exit(unit, launched)
    log = command("journalctl", "-u", unit, "--no-pager", "-o", "cat").output
    guidance = log.lines.find { |line| line.include?("upgrade to 0.4.14 first, then to 0.5.5 before installing this release") }
    [refused && code != 0 && guidance && before == Digest::SHA256.file(fixture.fetch(:state)).hexdigest &&
       !upgrade_backup?(fixture) && !File.exist?(fixture.fetch(:socket)),
     "start exit=#{code}; state unchanged; backup absent=#{!upgrade_backup?(fixture)}; refusal=#{guidance.to_s.strip}"]
  end
end
