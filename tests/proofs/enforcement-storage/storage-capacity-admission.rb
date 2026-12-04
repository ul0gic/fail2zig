# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a state at the documented used-page threshold refuses intake while allowing unban.
# Holds: Ballast is written only to a stopped scratch database and is removed with its fixture.

require_relative "../proof"

Proof.run "CTL-024" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  client = daemon.fetch(:client)
  peer = "192.0.2.24"
  refused_peer = "192.0.2.25"
  require_success(client.call("ban", peer, "--jail", "live"), "seed retained ban below capacity")
  stopped_fixture daemon

  used_pages = lambda do
    allocated, free = fixture_sql(state, "PRAGMA page_count; PRAGMA freelist_count;").lines.map { |line| Integer(line) }
    allocated - free
  end
  holds "accepted: a private database at capacity starts with existing protection" do
    available = require_success(command("df", "--output=avail", "-B1", File.dirname(state)), "verify fixture disk space").lines.last
    raise "fixture needs two GiB of free space" if Integer(available) < 2 * 1024**3

    initial = used_pages.call
    raise "fixture expects 4 KiB pages" unless Integer(fixture_sql(state, "PRAGMA page_size;")) == 4096
    ballast = <<~SQL
      PRAGMA journal_mode=DELETE;
      PRAGMA synchronous=OFF;
      CREATE TABLE proof_ballast(padding BLOB);
      WITH RECURSIVE fill(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM fill WHERE n<1025)
        INSERT INTO proof_ballast SELECT zeroblob(1048576) FROM fill;
    SQL
    require_success(command("sqlite3", "-batch", "-bail", state, ballast, seconds: 150), "prepare used-page ballast")
    used = used_pages.call
    raise "fixture page budget outside target band: #{used}" unless used.between?(262_144, 278_527)

    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-capacity.service"), "start at capacity")
    [firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]),
     "used pages #{initial} -> #{used}; prior owner present"]
  end
  holds "refused: new intake uses reserved settlement headroom" do
    result = client.call("ban", refused_peer, "--jail", "live")
    reply = JSON.parse(result.output)
    rejected = result.status.exitstatus == 1 && reply.fetch("outcome") == "rejected" &&
               reply.fetch("reasons").any? { |reason| reason.include?("StorageCapacity") }
    [rejected && firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]),
     "exit=#{result.status.exitstatus}; storage admission rejection=#{rejected}; prior owner preserved"]
  end
  holds "accepted: unban remains available at the intake ceiling" do
    require_success(client.call("unban", peer, "--jail", "live"), "unban at storage ceiling")
    [firewall_peers(daemon).empty? && firewall_owners_match?(daemon, []) && used_pages.call >= 262_144,
     "old owner removed while used pages remain above the intake ceiling"]
  end
end
