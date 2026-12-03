# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that an invalid stored canonical scope is refused before kernel reconstruction.
# Holds: Only an offline scratch database's known scope field is changed.

require_relative "../proof"

Proof.run "CTL-061" do
  daemon = operator_fixture
  state = daemon.fetch(:state)
  peer = "192.0.2.161"
  client = daemon.fetch(:client)
  require_success(client.call("ban", peer, "--jail", "live"), "create stored owner")
  set = firewall_nft_peer_set(daemon, peer)
  running = daemon.fetch(:unit)
  holds "accepted: valid stored scope reconstructs an absent kernel element" do
    stopped_fixture daemon, running
    firewall_kernel daemon, "nft", "delete", "element", *set, "{ #{peer} }"
    raise "fixture peer still present" unless firewall_peers(daemon).empty?
    running = "#{daemon.fetch(:unit_prefix)}-reopen.service"
    require_success(daemon.fetch(:launch).call(running), "reopen valid scope")
    wait_until(15, "kernel protection after reopen") { firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer]) }
    [true, "stored owner restored after independent deletion"]
  end
  holds "refused: malformed canonical scope reconstructs kernel protection" do
    stopped_fixture daemon, running
    firewall_kernel daemon, "nft", "delete", "element", *set, "{ #{peer} }"
    before = fixture_sql(state, "SELECT hex(canonical_scope) FROM native_effects;").strip
    raise "expected one nonempty fixture scope" unless before.match?(/\A[0-9A-F]+\z/) && before.match?(/[1-9A-F]/)
    trigger = fixture_sql(state, "SELECT sql FROM sqlite_schema WHERE name='native_effect_scope_v2_update';").strip
    raise "failed to capture scratch scope trigger" unless trigger.start_with?("CREATE TRIGGER ")

    changed = fixture_sql(state, <<~SQL, readonly: false).strip
      BEGIN;
      DROP TRIGGER native_effect_scope_v2_update;
      UPDATE native_effects SET canonical_scope=zeroblob(length(canonical_scope));
      SELECT changes();
      #{trigger};
      COMMIT;
    SQL
    raise "expected exactly one changed scope" unless Integer(changed) == 1
    malformed = fixture_sql(state, "SELECT hex(canonical_scope) FROM native_effects;").strip
    refused, code = assert_fixture_start_refused(daemon, "invalid")
    unchanged = fixture_sql(state, "SELECT hex(canonical_scope) FROM native_effects;").strip == malformed
    [refused && unchanged && firewall_peers(daemon).empty?, "daemon exit=#{code}; invalid fixture preserved=#{unchanged}; kernel empty"]
  end
end
