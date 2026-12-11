# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that an older confirmed active revision stays insufficient while a newer owner is committed and applied.
# Holds: A diagnostic pause follows kernel apply but precedes confirmation; state and kernel come from this isolated fixture.

require_relative "../proof"

Proof.run "CTL-027" do
  diag = diag_executable
  daemon = firewall_fixture("nftables", name: "current-revision")
  client = daemon.fetch(:client)
  state = "#{File.dirname(daemon.fetch(:config))}/state.sqlite"
  socket = "#{File.dirname(daemon.fetch(:config))}/fail2zig.sock"
  peer = "192.0.2.127"
  diag_unit = "#{daemon.fetch(:unit_prefix)}-diag.service"
  evidence = lambda do
    row = fixture_sql(state, "SELECT wanted_rev,confirmed_rev,confirmed_present FROM active_evidence WHERE scope=#{fixture_host_scope(peer)};").strip
    row.split("|").map(&:to_i)
  end
  deadlines = lambda do
    fixture_sql(state, "SELECT p.deadline_us FROM placement p JOIN membership m ON m.placement=p.id WHERE m.scope=#{fixture_host_scope(peer)} AND p.state=1 ORDER BY p.deadline_us;").lines.map { |line| Integer(line) }
  end
  kernel_seconds = lambda do
    objects = JSON.parse(firewall_kernel(daemon, "nft", "-j", "list", "ruleset")).fetch("nftables")
    objects.filter_map { |object| object["set"] }.flat_map { |set| Array(set["elem"]) }.filter_map do |entry|
      element = entry.is_a?(Hash) ? entry["elem"] : nil
      next unless element.is_a?(Hash) && element["val"] == peer

      Integer(element.fetch("expires"))
    end.first
  end
  stopped = lambda do
    pid = Integer(require_success(command("systemctl", "show", diag_unit, "--property=MainPID", "--value"), "read paused daemon PID").strip)
    pid.positive? && File.read("/proc/#{pid}/stat").rpartition(")").last.split.first == "T"
  end

  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start current-revision fixture")

  holds "accepted: a committed newer owner waits for current revision confirmation" do
    firewall_failures daemon.fetch(:short), [peer]
    first = nil
    wait_until(15, "the first owner and its kernel confirmation") do
      rows = proof_json(client.call("list"), "read first active owner")
      first = rows.find { |row| row.fetch("ip") == peer && row.fetch("jail") == "short" }
      current = evidence.call
      first && first.fetch("origin") == "detection" && first.fetch("confirmed") && current.size == 3 && current[0] == current[1] && current[2] == 1 &&
        firewall_peers(daemon) == [peer] && firewall_owners_match?(daemon, [peer])
    end
    first = proof_json(client.call("list"), "read confirmed first owner").find { |row| row.fetch("ip") == peer && row.fetch("jail") == "short" }
    previous = evidence.call
    old_deadline = first.fetch("expiry_us")
    require_success(command("systemctl", "stop", daemon.fetch(:unit)), "stop normal candidate before diagnostic restart")
    require_success(daemon.fetch(:launch).call(diag_unit, binary: diag, environment: ["F2Z_DIAG_STOP_AT=ban_applied"]), "start diagnostic candidate")
    operator = Thread.new do
      command("ip", "netns", "exec", daemon.fetch(:unit_prefix), executable, "--socket", socket,
              "--output", "json", "ban", peer, "--jail", "live", "--duration", "2h", seconds: 60)
    end
    begin
      wait_until(15, "the diagnostic candidate to stop after kernel apply and before confirmation") { stopped.call }

      while_paused = evidence.call
      owned_deadlines = deadlines.call
      held_kernel = kernel_seconds.call
      expected_old_left = (old_deadline - Time.now.to_i * 1_000_000).div(1_000_000)
      newer_deadline = owned_deadlines.max
      two_current_claims = owned_deadlines.size == 2 && owned_deadlines.min == old_deadline && newer_deadline > old_deadline
      applied_latest = held_kernel && (held_kernel - (newer_deadline - Time.now.to_i * 1_000_000).div(1_000_000)).abs <= 5
      observation = [while_paused.size == 3 && while_paused[0] > previous[0] && while_paused[1] == previous[1] &&
                       while_paused[2] == 1 && two_current_claims && applied_latest,
                     "before wanted=#{previous[0]}, confirmed=#{previous[1]}; paused wanted=#{while_paused[0]}, confirmed=#{while_paused[1]}, present=#{while_paused[2]}; " \
                       "detection deadline=#{owned_deadlines.min}, newer owner deadline=#{newer_deadline}; kernel timeout=#{held_kernel.inspect}s (expected about #{(newer_deadline - Time.now.to_i * 1_000_000).div(1_000_000)}s); prior confirmed deadline had about #{expected_old_left}s left"]
    ensure
      require_success(command("systemctl", "kill", "--signal=SIGCONT", diag_unit), "resume diagnostic candidate after paused readback")
    end
    require_success(operator.value, "place the overlapping longer finite owner")
    observation
  end

  holds "accepted: recovery confirms the newer deadline in the kernel" do
    current = nil
    wait_until(20, "the newer revision and owner deadline to confirm") do
      current = evidence.call
      rows = proof_json(client.call("list"), "read owners after current revision recovery")
      detected = rows.find { |row| row.fetch("ip") == peer && row.fetch("jail") == "short" }
      manual = rows.find { |row| row.fetch("ip") == peer && row.fetch("jail") == "live" }
      current.size == 3 && current[0] == current[1] && current[2] == 1 && detected && detected.fetch("confirmed") && manual &&
        manual.fetch("confirmed") && rows.select { |row| row.fetch("ip") == peer }.map { |row| row.fetch("jail") }.sort == %w[live short] &&
        firewall_peers(daemon) == [peer]
    end
    rows = proof_json(client.call("list"), "read confirmed owners")
    detection = rows.find { |row| row.fetch("ip") == peer && row.fetch("jail") == "short" }
    manual = rows.find { |row| row.fetch("ip") == peer && row.fetch("jail") == "live" }
    latest_kernel = kernel_seconds.call
    expected_new_left = (manual.fetch("expiry_us") - Time.now.to_i * 1_000_000).div(1_000_000)
    confirmed = evidence.call
    [detection.fetch("expiry_us") < manual.fetch("expiry_us") &&
       confirmed[0] == confirmed[1] && confirmed[2] == 1 && latest_kernel && latest_kernel > 1_800 &&
       (latest_kernel - expected_new_left).abs <= 5,
     "wanted=#{confirmed[0]}, confirmed=#{confirmed[1]}, present=#{confirmed[2]}; detection deadline=#{detection.fetch('expiry_us')}, owner deadline=#{manual.fetch('expiry_us')}; " \
       "kernel timeout=#{latest_kernel.inspect}s (expected about #{expected_new_left}s); owners=#{firewall_owners(daemon).inspect}"]
  end
end
