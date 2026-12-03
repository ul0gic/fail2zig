# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that completed file records can be pruned while a current checkpoint and live decision anchor survive.
# Holds: The proof observes records and checkpoints only in its service-owned scratch state.

require_relative "../proof"

Proof.run "CTL-021" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  log = daemon.fetch(:live)
  peer = "192.0.2.21"
  next_peer = "192.0.2.22"
  records = -> { fixture_sql(state, "SELECT occurrence FROM records WHERE jail='live' ORDER BY occurrence;").lines.map(&:strip) }
  anchors = lambda do
    fixture_sql(state, "SELECT r.occurrence FROM records r JOIN retry_decisions d USING (jail,source,occurrence) WHERE r.jail='live';")
      .lines.map(&:strip)
  end
  cursor = -> { fixture_sql(state, "SELECT hex(payload) FROM checkpoints WHERE jail='live';").strip }
  anchor = nil
  holds "accepted: a confirmed file decision has a retained record anchor" do
    firewall_failures log, [peer]
    wait_until(12, "the fixture peer to be confirmed") do
      firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer])
    end
    anchor = anchors.call
    [anchor.size == 1 && (anchor - records.call).empty?, "one record retained for the live decision"]
  end

  final_checkpoint = nil
  holds "refused: pruning removes a live anchor or leaves the checkpoint at an old group" do
    File.write log, "fixture miss for the previous group\n", mode: "a"
    previous_unpinned = nil
    wait_until(12, "the first miss retained as latest") do
      candidates = records.call - anchor
      previous_unpinned = candidates.fetch(0) if candidates.size == 1
    end
    previous_checkpoint = cursor.call
    raise "first checkpoint missing" if previous_checkpoint.empty?

    File.write log, "fixture miss for the current group\n", mode: "a"
    final_records = nil
    wait_until(12, "replacement checkpoint and eligible old record pruned") do
      final_checkpoint = cursor.call
      final_records = records.call
      final_checkpoint != previous_checkpoint && !final_records.include?(previous_unpinned) && (final_records - anchor).size == 1
    end
    [!final_checkpoint.empty? && anchors.call == anchor && (anchor - final_records).empty?,
     "earlier unpinned record pruned; live anchor and newer checkpoint retained"]
  end

  holds "accepted: restart keeps the new checkpoint and resumes subsequent detection" do
    stopped_fixture daemon
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-restart.service"), "resume after cleanup")
    saved = cursor.call
    File.write log, "Failed password for root from #{next_peer} port 43210 ssh2\n", mode: "a"
    wait_until(12, "post-cleanup detection") do
      firewall_peers(daemon) == [peer, next_peer] && firewall_status(daemon).fetch("total_bans") >= 2
    end
    [saved == final_checkpoint && (anchor - anchors.call).empty? && firewall_status(daemon).fetch("total_bans") == 2,
     "saved checkpoint reused; old and new owner each confirmed once"]
  end
end
