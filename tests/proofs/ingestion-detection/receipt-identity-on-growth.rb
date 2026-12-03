# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that file growth during a retryable write refusal leaves one effective failure per record.
# Holds: The write lock is taken only on the scratch database and released without changing database contents.

require_relative "../proof"

Proof.run "CTL-019" do
  log = "#{scratch_dir('logs')}/auth.log"
  File.write log, ""
  socket, state, unit = isolated_file_daemon(<<~TOML, maxretry: 2)
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML
  failure = ->(peer) { "Failed password for root from #{peer} port 43210 ssh2\n" }
  status = -> { proof_json(fail2zig("--socket", socket, "status", "--output", "json"), "read storage and tracking status") }
  inventory = -> { isolated_nft_addresses(unit) }
  peer = "192.0.2.19"
  marker = "192.0.2.20"

  holds "accepted: one file record counts once below threshold" do
    File.write log, failure.call("192.0.2.18"), mode: "a"
    wait_until(12, "the seed retry slot") { status.call.fetch("pool_tracked") == 1 }
    [inventory.call.empty?, "one tracked peer and kernel peers=#{inventory.call.inspect}"]
  end

  holds "refused: file growth turns a retried record into a second failure" do
    Open3.popen3("timeout", "25", "sqlite3", "-batch", "-bail", state) do |input, output, errors, child|
      input.puts "BEGIN IMMEDIATE;\nSELECT 'locked';"
      input.flush
      ready = IO.select([output], nil, nil, 5)
      raise "fixture failed to lock the scratch database" unless ready && output.gets&.strip == "locked"

      File.write log, failure.call(peer), mode: "a"
      wait_until(12, "the write to pause with SQLITE_BUSY") do
        row = status.call
        row.fetch("storage") == "paused" && [5, 6].include?(row.fetch("sqlite_code"))
      end
      refused = status.call
      unchanged = refused.fetch("pool_tracked") == 1 && inventory.call.empty?
      File.write log, failure.call(marker) * 2, mode: "a"
      input.puts "ROLLBACK;\n.quit"
      input.close
      raise "fixture failed to release writer lock: #{errors.read}" unless child.value.success?

      wait_until(20, "recovery followed by the later marker's ban") do
        row = status.call
        row.fetch("storage") == "healthy" && row.fetch("total_bans").positive? && inventory.call.include?(marker)
      end
      after = status.call
      peers = inventory.call
      [unchanged && peers == [marker] && after.fetch("total_bans") == 1,
       "sqlite_code=#{refused.fetch('sqlite_code')}; unchanged while refused=#{unchanged}; confirmations=#{after.fetch('total_bans')}; peers=#{peers.inspect}"]
    end
  end

  holds "accepted: exactly one new failure completes the retried peer's threshold" do
    previous = status.call.fetch("total_bans")
    File.write log, failure.call(peer), mode: "a"
    wait_until(12, "the retried peer's confirmation") do
      status.call.fetch("total_bans") > previous && inventory.call.include?(peer)
    end
    confirmations = status.call.fetch("total_bans") - previous
    peers = inventory.call
    [confirmations == 1 && peers == [peer, marker].sort, "added confirmations=#{confirmations}; peers=#{peers.inspect}"]
  end
end
