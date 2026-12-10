# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks committed failures and confirmed decisions across clean and killed daemon restarts.
# Holds: The transient daemon and all its file records stay in the fixture namespace.

require_relative "../proof"

Proof.run "CTL-060" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  File.write config, File.read(config).sub("maxretry = 1", "maxretry = 2")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start receipt fixture")
  log = daemon.fetch(:live)
  peer = "192.0.2.60"
  marker = "192.0.2.61"
  unit = daemon.fetch(:unit)
  launch = lambda do |suffix|
    unit = "#{daemon.fetch(:unit_prefix)}-#{suffix}.service"
    require_success(daemon.fetch(:launch).call(unit), "start #{suffix} receipt fixture")
  end
  kill = lambda do
    require_success(command("systemctl", "kill", "--kill-who=main", "--signal=KILL", unit), "kill fixture daemon")
    wait_until(8, "the fixture to exit after SIGKILL") do
      require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read main PID").strip == "0"
    end
  end
  # Why: History pages closed records only, so a live decision is read from the active list with the id that names it for its life.
  bans = lambda do
    proof_json(daemon.fetch(:client).call("list"), "read active bans").map { |row| row.values_at("id", "ip", "expiry_us", "confirmed") }.sort_by(&:first)
  end
  owner_deadline = lambda do |address|
    rows = proof_json(daemon.fetch(:client).call("list"), "read confirmed deadline")
    rows.find { |row| row.fetch("ip") == address }&.fetch("expiry_us")
  end
  holds "accepted: one committed failure stays below threshold" do
    firewall_failures log, [peer]
    wait_until(12, "the one retry slot") { firewall_status(daemon).fetch("pool_tracked") == 1 }
    [firewall_peers(daemon).empty?, "one pending failure and no kernel ban"]
  end
  holds "refused: restart replays the committed failure as a new occurrence" do
    stopped_fixture daemon
    launch.call("reopen")
    firewall_failures log, [marker, marker]
    wait_until(15, "the post-restart marker confirmation") do
      firewall_peers(daemon).include?(marker) && firewall_status(daemon).fetch("total_bans").positive?
    end
    peers = firewall_peers(daemon)
    [peers == [marker] && firewall_status(daemon).fetch("total_bans") == 1, "only the post-restart marker was confirmed"]
  end
  holds "accepted: one fresh occurrence completes the original peer threshold" do
    firewall_failures log, [peer]
    wait_until(15, "the original peer confirmation") do
      firewall_peers(daemon).include?(peer) && firewall_status(daemon).fetch("total_bans") >= 2
    end
    [firewall_peers(daemon) == [peer, marker] && firewall_status(daemon).fetch("total_bans") == 2,
     "exactly one confirmation per peer"]
  end

  holds "refused: a confirmed decision repeats or disappears on restart" do
    expected = [peer, marker].sort
    before = bans.call
    raise "expected one confirmed ban per fixture peer" unless before.map { |row| row[1] }.sort == expected && before.all?(&:last)

    stopped_fixture daemon, unit
    launch.call("confirmed")
    wait_until(15, "the confirmed decisions and owner view after restart") do
      firewall_peers(daemon) == expected && firewall_owners_match?(daemon, expected)
    end
    after = bans.call
    active = firewall_status(daemon).fetch("active_bans")
    [after == before && active == firewall_peers(daemon).size,
     "bans=#{after.inspect}; active_bans=#{active}; independent kernel count=#{firewall_peers(daemon).size}"]
  end

  holds "refused: a SIGKILL restart gives a confirmed decision a new deadline" do
    short = "192.0.2.62"
    issued = Time.now.to_r
    require_success(daemon.fetch(:client).call("ban", short, "--jail", "short", "--duration", "#{daemon.fetch(:short_seconds)}s"),
                    "place the short decision")
    deadline = nil
    wait_until(8, "the short decision to be confirmed and listed") do
      firewall_peers(daemon).include?(short) && (deadline = owner_deadline.call(short))
    end
    original = bans.call
    latest = Time.now.to_r + daemon.fetch(:short_seconds)
    due = Rational(deadline, 1_000_000)
    raise "deadline outside the configured lease" unless due.between?(issued + daemon.fetch(:short_seconds) - 1, latest)

    kill.call
    launch.call("killed")
    recovered = nil
    wait_until(8, "the same short owner after SIGKILL") do
      firewall_peers(daemon).include?(short) && (recovered = owner_deadline.call(short))
    end
    persisted = bans.call == original
    wait_until(20, "expiry at the original deadline") { !firewall_peers(daemon).include?(short) }
    expired = Time.now.to_r
    [recovered == deadline && persisted && expired.between?(due - 1, due + 3),
     format("deadline=%d after restart=%d; active bans preserved=%s; expiry observed %.2fs from the deadline",
            deadline, recovered, persisted, expired - due)]
  end
end
