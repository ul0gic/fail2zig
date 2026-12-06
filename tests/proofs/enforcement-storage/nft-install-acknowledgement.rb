# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a single nftables install is confirmed and that a kernel-rejected install leaves no new confirmation.
# Holds: The capacity limit and syscall observation apply only to the private fixture.

require_relative "../proof"

Proof.run "CTL-001" do
  daemon = operator_fixture
  unit = daemon.fetch(:unit)
  state = daemon.fetch(:state)
  first = "192.0.2.101"
  second = "192.0.2.102"
  stats = -> { proof_json(daemon.fetch(:client).call("stats"), "read published firewall counters") }
  confirmations = -> { fixture_sql(state, "SELECT hex(event_id) FROM confirmed_effect_events WHERE jail='live' ORDER BY event_id;").lines }

  holds "accepted: one host is acknowledged and confirmed without another full readback" do
    before = after = nil
    wait_until(15, "a fresh empty kernel inventory") do
      before = stats.call
      before["knowledge"] == "fresh" && before["view_ready"] && before["last_observed_installed"] == 0
    end
    firewall_failures daemon.fetch(:live), [first]
    wait_until(15, "the published single owner") do
      after = stats.call
      after["view_ready"] && after["last_observed_installed"] == 1 && firewall_owners_match?(daemon, [first])
    end
    acks = after.fetch("acknowledged_batches") - before.fetch("acknowledged_batches")
    reads = after.fetch("accepted_readbacks") - before.fetch("accepted_readbacks")
    events = confirmations.call.size
    [acks == 1 && reads.zero? && events == 1 && firewall_peers(daemon) == [first],
     "kernel acknowledgements=#{acks}, full readbacks=#{reads}, durable confirmations=#{events}"]
  end

  holds "refused: an element rejected by a full kernel set gets a durable confirmation" do
    placement = firewall_nft_peer_set(daemon, first)
    firewall_kernel daemon, "nft", "add", "set", *placement, "{ type ipv4_addr; flags timeout; size 1; }"
    listing = JSON.parse(firewall_kernel(daemon, "nft", "-j", "list", "set", *placement)).fetch("nftables")
    raise "fixture set is not limited to one element" unless listing.filter_map { |item| item["set"] }.one? { |set| set["size"] == 1 }

    original = confirmations.call
    raise "expected a single existing confirmation" unless original.size == 1
    before = stats.call.fetch("acknowledged_batches")
    trace = "#{scratch_dir('trace')}/kernel-replies"
    pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read private daemon PID"))
    raise "fixture has no running daemon" unless pid.positive?
    tracer = background "strace", "-f", "-qq", "-yy", "-e", "trace=recvmsg", "-o", trace, "-p", pid.to_s
    wait_until(5, "the kernel reply observer to attach") do
      tasks = Dir.glob("/proc/#{pid}/task/*/status")
      !tasks.empty? && tasks.all? { |task| File.read(task)[/^TracerPid:\s+(\d+)/, 1] == tracer.to_s }
    end

    firewall_failures daemon.fetch(:live), [second]
    wait_until(15, "the kernel to reject the daemon's element at the set limit") do
      File.foreach(trace).any? { |line| line.include?("NLMSG_ERROR") && line.include?("-ENFILE") }
    end
    wait_until(15, "the daemon to handle the rejected install") do
      firewall_status(daemon)["effect_stage"] == "effect_dispatch" || confirmations.call != original
    end
    acks = stats.call.fetch("acknowledged_batches") - before
    peers = firewall_peers(daemon)
    [acks.zero? && peers == [first] && confirmations.call == original,
     "kernel rejected the second host at capacity, new acknowledgements=#{acks}, kernel members=#{peers.join(',')}"]
  end
end
