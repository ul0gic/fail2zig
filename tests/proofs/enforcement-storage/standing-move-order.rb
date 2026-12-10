# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a move from active to standing keeps the address dropped and, killed after any step, ends as one standing entry.
# Holds: Stop points and kills reach only the proof's own diag daemon units; every probe comes from a peer namespace address.

require_relative "../proof"

Proof.run "CTL-124" do
  diag = diag_executable
  daemon = firewall_fixture("nftables", name: "move")
  socket = "#{File.dirname(daemon.fetch(:config))}/fail2zig.sock"
  client = daemon.fetch(:client)
  host = "192.0.2.1"
  addresses = %w[192.0.2.170 192.0.2.171 192.0.2.172 192.0.2.173]
  network = traffic_peer(daemon, hosts: ["#{host}/24"], peers: addresses.map { |address| "#{address}/24" })
  launches = 0
  current = nil
  launch = lambda do |stop = nil|
    launches += 1
    current = "#{daemon.fetch(:unit_prefix)}-move-#{launches}.service"
    environment = stop ? ["F2Z_DIAG_STOP_AT=#{stop}"] : []
    require_success(daemon.fetch(:launch).call(current, binary: stop ? diag : executable, environment: environment), "start #{current}")
  end
  stopped = lambda do
    pid = Integer(require_success(command("systemctl", "show", current, "--property=MainPID", "--value"), "read the daemon PID"))
    pid.positive? && File.read("/proc/#{pid}/stat").rpartition(")").last.split.first == "T"
  end
  active = ->(address) { proof_json(client.call("list"), "read active bans").select { |row| row.fetch("ip") == address } }
  detected = lambda do |address|
    firewall_failures daemon.fetch(:live), [address]
    wait_until(15, "the detection ban of #{address}") do
      rows = active.call(address)
      rows.size == 1 && rows.first.fetch("confirmed") && rows.first.fetch("strike") == 1
    end
  end
  # Why: The move is settled only once the active entry has left the kernel, the last of its four steps.
  settled = lambda do |address, series|
    wait_standing(daemon, address, 30)
    wait_until(15, "the active entry of #{address} to leave the kernel and active list") do
      !firewall_peers(daemon).include?(address) && active.call(address).empty?
    end
    outcomes = series.call
    found = standing_lookup(daemon, address)
    rows = found.fetch("placements").map { |row| row.values_at("state", "origin", "strike") }
    listed = proof_json(client.call("standing", "--origin", "detection"), "read standing entries").fetch("items").count { |row| row.fetch("entry") == address }
    blocked = outcomes.count("blocked")
    checks = [rows == [["standing", "detection", 1]], found.dig("strike", "count") == 1, listed == 1,
              outcomes.any? && blocked == outcomes.size]
    [checks.all?, "placements #{rows.inspect}; strike #{found.dig('strike', 'count')}; standing rows #{listed}; " \
                  "#{blocked} of #{outcomes.size} probes at 100 ms blocked"]
  end

  launch.call
  holds "accepted: a promotion keeps the address dropped and ends as one standing entry with its strike" do
    address = addresses.first
    detected.call(address)
    series = probe_series(network, address, host)
    result = client.call("promote", address, "--force")
    raise "promote #{address}: exit #{result.status.exitstatus}: #{result.first_line}" unless [0, 4].include?(result.status.exitstatus)

    settled.call(address, series)
  end

  holds "refused: a repeated promotion records the address a second time" do
    address = addresses.first
    reply = proof_json(client.call("promote", address, "--force"), "promote #{address} again")
    rows = standing_lookup(daemon, address).fetch("placements").size
    [reply.values_at("outcome", "changed") == ["applied", false] && rows == 1, "#{reply.values_at('outcome', 'changed').inspect}; placements #{rows}"]
  end

  %w[promote_claimed promote_published promote_settled].zip(addresses.drop(1)).each do |point, address|
    holds "refused: a kill after #{point} leaves #{address} reachable, recorded twice or with another strike" do
      require_success(command("systemctl", "stop", current), "stop #{current}")
      launch.call(point)
      detected.call(address)
      series = probe_series(network, address, host)
      # Why: The daemon stops itself before replying, so the client is left waiting and ends when the daemon is killed or the proof ends.
      background "ip", "netns", "exec", daemon.fetch(:unit_prefix), executable, "--socket", socket, "promote", address, "--force",
                 out: File::NULL, err: File::NULL
      wait_until(10, "the daemon to stop at #{point}") { stopped.call }
      require_success(command("systemctl", "kill", "--signal=SIGKILL", current), "kill the daemon stopped at #{point}")
      wait_until(10, "#{current} to end") { !command("systemctl", "is-active", "--quiet", current).success? }
      launch.call
      settled.call(address, series)
    end
  end
end
