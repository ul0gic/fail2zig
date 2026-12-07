# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that closed records past the retention leave history while young records and live bans stay, under a floored retention.
# Holds: The past-retention records are written by the fixture generator into a proof-owned state; ages are read from the record times.

require_relative "../proof"

Proof.run "CTL-110" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  run = File.dirname(config)
  dir = "#{run}/records"
  state = "#{dir}/fail2zig.sqlite"
  helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
  require_success(command(helper, "records", dir, "count=1000", "age=100d", as: "fail2zig", seconds: 60),
                  "prepare closed records older than the retention")
  # Why: Ten seconds is below the 30-day floor, so a young record survives only if the floor is applied.
  File.write config, File.read(config).sub("#{run}/state.sqlite", state).sub("[global]\n", "[global]\nhistory_retention = 10\n")
  client = daemon.fetch(:client)
  live = "192.0.2.111"
  young = "192.0.2.110"
  entries = lambda do |limit|
    proof_json(client.call("history", "--limit", limit.to_s), "read closed records").fetch("items").map { |item| item.fetch("entry") }
  end
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  started = clock.call
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start on the past-retention records")

  holds "accepted: a retention below 30 days is applied as 30 days and reported" do
    warning = "global.history_retention=10 is outside 2592000..31536000; using 2592000"
    logged = journal(daemon.fetch(:unit)).include?(warning)
    [logged, "start journal carries #{warning.inspect}: #{logged}"]
  end

  holds "accepted: records past the retention leave history while a young record and a live ban stay" do
    firewall_failures daemon.fetch(:live), [live]
    require_success(client.call("ban", young, "--jail", "short"), "place the young ban")
    require_success(client.call("unban", young, "--jail", "short"), "close the young ban into a record")
    page = nil
    wait_until(300, "every past-retention record to leave history") do
      page = entries.call(16)
      page == [young] && firewall_peers(daemon) == [live]
    end
    [firewall_owners(daemon) == [live], format("history %s and live ban %s %.1f s after start", page.inspect, live, clock.call - started)]
  end

  holds "refused: a record younger than 30 days is removed under a retention asked below the floor" do
    # Why: The retention pass runs at start and every 60 s, so 65 s lets at least one pass see the young record.
    sleep 65
    available = entries.call(16)
    first = entries.call(1)
    [available == [young] && first == [young] && firewall_peers(daemon) == [live],
     "retained items=#{available.inspect}; first page=#{first.inspect}; kernel peers=#{firewall_peers(daemon).inspect}"]
  end
end
