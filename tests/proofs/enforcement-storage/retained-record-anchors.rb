# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that file record pruning keeps the current source checkpoint and its group, and that restart resumes from it.
# Holds: The proof observes records and checkpoints only in its service-owned scratch state.

require_relative "../proof"

Proof.run "CTL-021" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  log = daemon.fetch(:live)
  peer = "192.0.2.21"
  next_peer = "192.0.2.22"
  records = -> { fixture_sql(state, "SELECT occurrence FROM records WHERE jail='live' ORDER BY occurrence;").lines.map(&:strip) }
  cursor = -> { fixture_sql(state, "SELECT hex(payload) FROM checkpoints WHERE jail='live';").strip }
  firewall_failures log, [peer]
  wait_until(12, "the fixture peer to be confirmed") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }

  final_checkpoint = nil
  holds "refused: pruning removes the current group or leaves the checkpoint at an old group" do
    File.write log, "fixture miss for the previous group\n", mode: "a"
    previous = nil
    wait_until(12, "the first miss retained as latest") do
      current = records.call
      previous = current.fetch(0) if current.size == 1
    end
    previous_checkpoint = cursor.call
    raise "first checkpoint missing" if previous_checkpoint.empty?

    File.write log, "fixture miss for the current group\n", mode: "a"
    final_records = nil
    wait_until(12, "replacement checkpoint and the previous group pruned") do
      final_checkpoint = cursor.call
      final_records = records.call
      final_checkpoint != previous_checkpoint && !final_records.include?(previous) && final_records.size == 1
    end
    [!final_checkpoint.empty? && firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]),
     "earlier group pruned; one current group #{final_records.inspect} and a newer checkpoint; live ban still enforced"]
  end

  holds "accepted: restart keeps the new checkpoint and resumes subsequent detection" do
    stopped_fixture daemon
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-restart.service"), "resume after cleanup")
    saved = cursor.call
    File.write log, "Failed password for root from #{next_peer} port 43210 ssh2\n", mode: "a"
    wait_until(12, "post-cleanup detection") do
      firewall_peers(daemon) == [peer, next_peer] && firewall_status(daemon).fetch("total_bans") >= 2
    end
    [saved == final_checkpoint && firewall_status(daemon).fetch("total_bans") == 2,
     "saved checkpoint reused; old and new bans each confirmed once"]
  end
end
