# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a load waiting between chunks holds no write transaction and that an operator's ban never waits behind its chunks.
# Holds: The load, the bans and the state file are the proof's own, inside a private namespace; every ban is an administrator's frame.

require_relative "../proof"

Proof.run "CTL-128" do
  daemon = firewall_fixture("nftables", name: "worker-order")
  config = daemon.fetch(:config)
  state = "#{File.dirname(config)}/state.sqlite"
  socket = fixture_socket(daemon)
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the worker-order fixture")
  # Why: BEGIN IMMEDIATE with no busy timeout fails at once while another connection holds the write lock, and the ROLLBACK writes nothing.
  probe = -> { command("sqlite3", "-batch", state, ".timeout 0", "BEGIN IMMEDIATE;", "ROLLBACK;", as: "fail2zig") }
  ban = lambda do |address|
    status = firewall_status(daemon)
    body = { schema_version: 1, kind: "ban", jail: "live", address: address, duration_s: 600,
             expected_generation: status.fetch("generation"), expected_mutation_revision: status.fetch("mutation_revision") }
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    reply = socket_frame(socket, 8, body, id: SecureRandom.random_bytes(32))
    [reply, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started]
  end

  holds "accepted: while a load waits for its next chunk no write transaction is open, and an operator's ban commits and reaches the kernel" do
    entries = %w[203.0.113.70 203.0.113.71]
    id = load_begin(daemon, "waiting", 2, entries: entries).body.fetch("load_id")
    chunk = chunk_request(daemon, id, 0, entries.first(1))
    sleep 3
    lock = probe.call
    reply, seconds = ban.call("192.0.2.128")
    kernel = firewall_peers(daemon)
    second = chunk_request(daemon, id, 1, entries.last(1))
    committed = load_commit(daemon, id, 2)
    wait_list(daemon, "waiting", id)
    [chunk.code.zero? && lock.status.exitstatus.zero? && !lock.output.include?("locked") && reply.code.zero? && reply.outcome == "applied" && seconds < 2 &&
       kernel == ["192.0.2.128"] && second.code.zero? && committed.pending? && list_entries(daemon, "waiting") == list_order(entries),
     "write lock free after 3 s of waiting: exit #{lock.status.exitstatus} #{lock.first_line}; ban #{reply.outcome} in #{(seconds * 1000).round} ms; kernel #{kernel.inspect}; the load went on to #{list_row(daemon, 'waiting')&.fetch('entries').inspect} entries"]
  end

  holds "accepted: five operator bans spread through a 100,000-entry load are each applied inside the 2 s the daemon waits for the kernel" do
    first = IPAddr.new("100.64.0.0").to_i
    entries = Array.new(100_000) { |i| IPAddr.new(first + i, Socket::AF_INET).to_s }
    id = load_begin(daemon, "stream", entries.size, entries: entries).body.fetch("load_id")
    sender = Thread.new do
      entries.each_slice(512).with_index.map { |slice, index| chunk_request(daemon, id, index, slice).code }
    end
    timings = [10, 30, 50, 70, 90].each_with_index.map do |percent, index|
      wait_until(120, "the load to reach #{percent}%") do
        row = list_row(daemon, "stream")
        !sender.alive? || row&.dig("load", "percent").to_i >= percent
      end
      address = "192.0.2.#{140 + index}"
      reply, seconds = ban.call(address)
      [address, reply.code, reply.outcome, seconds, list_row(daemon, "stream")&.dig("load", "percent")]
    end
    codes = sender.value
    committed = load_commit(daemon, id, entries.size)
    wait_list(daemon, "stream", id, 180)
    kernel = firewall_peers(daemon)
    placed = timings.map(&:first).sort
    worst = timings.map { |row| row[3] }.max
    [codes.all?(&:zero?) && committed.pending? && timings.all? { |row| row[1].zero? && row[2] == "applied" && row[3] < 2 } && placed.all? { |a| kernel.include?(a) } &&
       list_row(daemon, "stream").fetch("entries") == entries.size && standing_lookup(daemon, entries.last).fetch("state") == "standing",
     "bans at load percent #{timings.map { |row| row[4].inspect }.join(', ')} answered #{timings.map { |row| "#{(row[3] * 1000).round} ms" }.join(', ')} (target 0.5 s, accepted 2 s; worst #{(worst * 1000).round} ms); " \
     "all in the kernel=#{placed.all? { |a| kernel.include?(a) }}; #{list_row(daemon, 'stream').fetch('entries')} entries in force"]
  end
end
