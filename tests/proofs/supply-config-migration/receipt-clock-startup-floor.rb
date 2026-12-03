# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that startup refuses wall time below its durable receipt floor.
# Holds: Only the offline scratch receipt floor changes; host wall time is untouched.

require_relative "../proof"

Proof.run "CTL-064" do
  daemon = operator_fixture
  peer = "192.0.2.64"
  holds "accepted: current wall time admits a file receipt" do
    firewall_failures daemon.fetch(:live), [peer]
    wait_until(15, "confirmed receipt effect") { firewall_peers(daemon) == [peer] }
    [firewall_status(daemon).fetch("committed_records").positive?, "receipt committed and confirmed"]
  end
  holds "refused: startup accepts wall time below the saved receipt floor" do
    stopped_fixture daemon
    floor = (Time.now.to_i + 3600) * 1_000_000
    state = daemon.fetch(:state)
    fixture_sql state, "UPDATE receipt_clock SET floor_us=#{floor} WHERE id=1;", readonly: false
    refused, code = assert_fixture_start_refused(daemon, "clock-floor")
    remains = Integer(fixture_sql(state, "SELECT floor_us FROM receipt_clock WHERE id=1;"))
    [refused && remains == floor && !File.socket?(daemon.fetch(:socket)) && firewall_peers(daemon) == [peer],
     "daemon exit=#{code}; future fixture floor and previous kernel effect preserved"]
  end
end
