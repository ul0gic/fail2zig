# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks creation, holds and last release of retry detail in a private daemon, and observes SQLite work on its candidate Store.
# Holds: The only prepared rows and diagnostic triggers are in proof-owned databases.

require_relative "../proof"

Proof.run "CTL-009" do
  daemon = firewall_fixture("nftables")
  cfg = daemon.fetch(:config)
  state = "#{File.dirname(cfg)}/state.sqlite"
  File.write cfg, File.read(cfg).sub("[global]\n", "[global]\nhistory_max_matches = 0\n")
                                .sub("[jails.short]\n", "[jails.short]\nenforce = false\n")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start private retry-detail daemon")
  sql = ->(query) { fixture_sql(state, query).strip }
  write = lambda do |query|
    require_success(command("sqlite3", "-batch", "-bail", "-cmd", ".timeout 5000", state, query, as: "fail2zig"), "prepare private fixture")
  end
  seed = "192.0.2.9"
  client = daemon.fetch(:client)
  write.call(<<~SQL)
    CREATE TABLE proof_creations(jail,occurrence);
    CREATE TRIGGER proof_created AFTER INSERT ON retry_decision_details BEGIN
      INSERT INTO proof_creations VALUES(NEW.jail,NEW.occurrence);
    END;
  SQL

  holds "accepted: log-only source progress and a text-disabled confirmation keep their durable facts" do
    firewall_failures daemon.fetch(:short), ["192.0.2.10"]
    firewall_failures daemon.fetch(:live), [seed]
    wait_until(20, "both source decisions and the enforcing subject's confirmation") do
      sql.call(<<~SQL) == "1|1"
        SELECT EXISTS(SELECT 1 FROM retry_decisions d JOIN source_cursors c USING(jail,source,occurrence)
                       WHERE d.jail='short' AND d.subject=x'C000020A' AND d.enforce=0),
               EXISTS(SELECT 1 FROM confirmed_policy_summaries WHERE jail='live' AND subject=x'C0000209' AND confirmed_count=1);
      SQL
    end
    observed = sql.call(<<~SQL)
      SELECT (SELECT count(*) FROM proof_creations WHERE jail='short'),
             (SELECT count(*) FROM pending_receipts WHERE jail='short'),
             (SELECT count(*) FROM retry_decision_details d JOIN effect_owners o ON o.decision_id=d.effect_decision_id AND o.jail=d.jail
                WHERE d.subject=x'C0000209' AND d.ordinal=1 AND d.evidence IS NULL),
             (SELECT count(*) FROM confirmed_event_details);
    SQL
    [observed == "0|0|1|0" && firewall_peers(daemon) == [seed], "log-only inserts/receipts and enforcing detail/history text: #{observed}"]
  end

  holds "refused: an eligible legacy row or a surviving owner, event or unsettled target is mistaken for the other" do
    original = sql.call("SELECT hex(effect_decision_id) FROM retry_decision_details WHERE jail='live' AND subject=x'C0000209';")
    raise "missing native decision" unless original.match?(/\A[0-9A-F]{64}\z/)
    require_success(client.call("unban", seed, "--jail", "live"), "release original owner")
    require_success(client.call("ban", seed, "--jail", "live"), "install successor owner")
    # Why: A retained event is the old decision's sole reference once a different owner holds the same scope.
    holds_for_original = sql.call(<<~SQL)
      SELECT (SELECT count(*) FROM effect_owners WHERE decision_id=x'#{original}'),
             (SELECT count(*) FROM confirmed_effect_events WHERE decision_id=x'#{original}'),
             (SELECT count(*) FROM action_targets WHERE action_id=x'#{original}' AND status IN(1,2,5));
    SQL
    raise "event-only fixture had holders #{holds_for_original}" unless holds_for_original == "0|1|0"
    # Why: The 36 historical actions have real scope keys and distinct IDs. Each has exactly one unsettled target.
    write.call(<<~SQL)
      BEGIN IMMEDIATE;
      WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<36)
      INSERT INTO retry_decision_details(jail,source,occurrence,family,subject,ordinal,decided_us,effect_decision_id)
        SELECT 'short','proof-hold',printf('target-%02d',i),4,x'C0000209',1,1,randomblob(32) FROM n;
      WITH rows AS (
        SELECT d.effect_decision_id,o.scope_key,CAST(substr(d.occurrence,8) AS INTEGER)-1 AS n
          FROM retry_decision_details d JOIN effect_owners o ON o.jail='live' AND o.lease_kind<>0 WHERE d.source='proof-hold'
      ), targets AS (SELECT *,1+n%2 AS kind,CASE (n/2)%3 WHEN 0 THEN 1 WHEN 1 THEN 2 ELSE 5 END AS status FROM rows)
      INSERT INTO action_targets(action_id,kind,scope_key,jail,required,restored,status,intent_us,dispatch_us,settled_us)
        SELECT effect_decision_id,kind,scope_key,'short',kind=1,0,status,1,CASE WHEN status<>1 THEN 2 END,CASE WHEN status=5 THEN 3 END FROM targets;
      INSERT INTO retry_decision_details(jail,source,occurrence,family,subject,ordinal,decided_us,effect_decision_id)
        VALUES('short','proof-hold','owner',4,x'C0000209',2,1,randomblob(32));
      INSERT INTO effect_owners(scope_key,jail,generation,decision_id,revision,lease_kind,decided_us)
        SELECT o.scope_key,'short',p.generation,d.effect_decision_id,1,0,1 FROM effect_owners o,retry_policies p,retry_decision_details d
        WHERE o.jail='live' AND o.lease_kind<>0 AND p.jail='short' AND d.source='proof-hold' AND d.occurrence='owner';
      INSERT INTO retry_decision_details(jail,source,occurrence,family,subject,ordinal,decided_us)
        VALUES('short','proof-hold','tail',4,x'C0000209',1,1);
      COMMIT;
    SQL
    wait_until(30, "the eligible row beyond the first 32 held actions to drain") do
      sql.call("SELECT count(*) FROM retry_decision_details WHERE source='proof-hold' AND occurrence='tail';") == "0"
    end
    facts = sql.call(<<~SQL)
      SELECT (SELECT count(*) FROM retry_decision_details WHERE source='proof-hold'),
        (SELECT count(*) FROM retry_decision_details WHERE effect_decision_id=x'#{original}' AND evidence IS NULL),
        (SELECT count(*) FROM retry_decision_details d JOIN effect_owners o ON o.decision_id=d.effect_decision_id
           WHERE d.source='proof-hold' AND d.occurrence='owner' AND o.lease_kind=0),
        (SELECT count(DISTINCT a.kind*10+a.status) FROM retry_decision_details d JOIN action_targets a ON a.action_id=d.effect_decision_id
           WHERE d.source='proof-hold' AND a.status IN(1,2,5));
    SQL
    raise "remaining detail/event-only/absent owner/target cases: #{facts}" unless facts == "37|1|1|6"
    # Why: This independent writer releases a row behind the cursor. The same running daemon must revisit it.
    write.call(<<~SQL)
      DELETE FROM action_targets WHERE action_id=(SELECT effect_decision_id FROM retry_decision_details WHERE source='proof-hold' AND occurrence='target-01');
    SQL
    wait_until(30, "the old row to drain after its sole target releases") do
      sql.call("SELECT count(*) FROM retry_decision_details WHERE source='proof-hold' AND occurrence='target-01';") == "0"
    end
    [sql.call("SELECT count(*) FROM retry_decision_details WHERE source='proof-hold';") == "36" && firewall_peers(daemon) == [seed],
     "event-only and absent-lease owner survived, both target kinds survived all three statuses, the tail and then the released row drained"]
  end

  holds "accepted: indexed pages revisit a rolled-back deletion and yield CPU work while a source record commits" do
    dir = scratch_dir "detail-page", owner: "fail2zig", mode: 0o700
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    require_success(command(helper, "retry-detail-proof", dir, as: "fail2zig", seconds: 30), "observe candidate Store on one open connection")
    events = File.readlines("#{dir}/retry-detail-proof.jsonl").map { |line| JSON.parse(line) }.group_by { |e| e.fetch("event") }
    observed = ->(name) { events.fetch(name).fetch(0) }
    plans = events.fetch("plan").map { |e| e.fetch("detail") }
    indexed = %w[d o e a].all? { |table| plans.any? { |p| p.match?(/\bSEARCH #{table}\b/) } }
    first = observed.call("first")
    rollback = observed.call("rollback")
    retried = observed.call("retried")
    yield_at = observed.call("budget")
    resumed = observed.call("resumed")
    idle = observed.call("idle")
    query = observed.call("selection")
    checks = [indexed, query.fetch("calls") == 1, query.fetch("vm_steps").positive?, query.fetch("fullscan").zero?,
              first.values_at("removed", "visited", "next") == [32, 32, 33],
              rollback.values_at("outcome", "next", "autocommit") == ["InjectedFailure", 33, 1],
              retried.values_at("removed", "next") == [32, 65], yield_at.values_at("before", "after", "removed", "pending", "autocommit") == [97, 97, 0, true, 1],
              yield_at.fetch("window").between?(1, 31), resumed.fetch("records") == 1, resumed.fetch("removed").positive?,
              resumed.fetch("next") == 97 + resumed.fetch("removed"), idle.values_at("detail_queries", "pending") == [0, false]]
    [checks.all?, "plan=#{plans.join(', ')}; selection=#{query.slice('calls', 'vm_steps', 'fullscan')}; first=#{first}; rollback=#{rollback}; retry=#{retried}; yield=#{yield_at}; resume=#{resumed}"]
  end

  holds "accepted: at the detail cap log-only and kept owners advance, replacements reuse slots and only a fully held pass refuses" do
    dir = scratch_dir "detail-capacity", owner: "fail2zig", mode: 0o700
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    require_success(command(helper, "retry-detail-capacity", dir, as: "fail2zig", seconds: 180), "exercise the candidate Store at the detail cap")
    rows = File.readlines("#{dir}/result.jsonl").map { |line| JSON.parse(line) }.to_h { |row| [row.fetch("event"), row] }
    created, replaced, capacity = rows.fetch_values("creation", "replacement", "capacity")
    ceiling = 262_144
    checks = [created.values_at("before", "after", "same_id", "saved", "pending") == [ceiling, ceiling, true, 2, 0],
              created.fetch("old_ordinal") > 1 && created.fetch("old_ordinal") == created.fetch("ordinal"),
              replaced.values_at("split", "prefix", "restored", "prefix_count", "after", "committed") == ["ReserveBackpressure", 24, 16, ceiling, ceiling, 40],
              capacity.values_at("first", "full", "wait", "freed", "final", "after") ==
                ["ReserveBackpressure", "HistoryCapacity", "ReserveBackpressure", 1, "committed", ceiling],
              capacity.fetch("held_pages") > 1 && capacity.fetch("tail_pages") > 1]
    [checks.all?, "creation=#{created.inspect}; replacement=#{replaced.inspect}; capacity=#{capacity.inspect}"]
  end
end
