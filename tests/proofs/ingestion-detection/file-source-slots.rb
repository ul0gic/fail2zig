# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the live file limit, rename rotation, quiet slot release and restart with more saved positions than slots.
# Holds: The proof writes only scratch logs and state, and its firewall lives in a private network namespace.

require_relative "../proof"

Proof.run "CTL-042" do
  logs = scratch_dir "logs"
  pattern = "#{logs}/*.log*"
  initial = (0...8).map { |number| format("%s/%02d.log", logs, number) }
  waiting = "#{logs}/09.log"
  (initial + [waiting]).each { |path| File.write path, "" }
  socket, state, unit = isolated_file_daemon(<<~TOML, maxretry: 2)
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{pattern}"]
  TOML
  status = -> { proof_json(fail2zig("--socket", socket, "status", "--output", "json"), "read file slots") }
  limited = lambda do |snapshot|
    snapshot.fetch("sources").find { |row| row.fetch("path") == pattern && row.fetch("state") == "limited" }
  end
  time = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  failure = ->(peer) { "Failed password for root from #{peer} port 50042 ssh2\n" }
  peers = -> { isolated_nft_addresses(unit) }
  start = status.call
  initial_peers = (10..17).map { |number| "192.0.2.#{number}" }
  reread_marker = "192.0.2.18"
  first_write = time.call
  initial.zip(initial_peers).each { |path, address| File.write path, failure.call(address) * 2, mode: "a" }
  ninth = "192.0.2.19"
  successor = "192.0.2.20"
  rotated_append = "192.0.2.21"

  holds "refused: a ninth glob match displaces an attached source" do
    row = nil
    wait_until(12, "the first eight matches to install peers and the ninth to remain Limited") do
      row = limited.call(status.call)
      row && peers.call == initial_peers
    end
    table = require_success(fail2zig("--socket", socket, "status"), "read Limited row")
    jail = proof_json(fail2zig("--socket", socket, "jails", "--output", "json"), "read limited jail").find do |entry|
      entry.fetch("name") == "sshd"
    end
    before = status.call.fetch("committed_records")
    File.write initial.first, failure.call(reread_marker), mode: "a"
    wait_until(8, "an attached file to commit while a match waits") { status.call.fetch("committed_records") == before + 1 }
    [row.fetch("cause") == "SourceLimit" && row.fetch("unread_files") == 1 &&
       table.lines.any? { |line| line.start_with?("Limited: sshd #{pattern}") } && jail.fetch("source_healthy") &&
       status.call.fetch("protection") == start.fetch("protection") && peers.call == initial_peers,
     "first eight peers installed; state=#{row.fetch('state')}; cause=#{row.fetch('cause')}; unread=#{row.fetch('unread_files')}; " \
     "source healthy=#{jail.fetch('source_healthy')}"]
  end

  rotated = "#{initial.first}.1"
  holds "accepted: rename rotation continues at the old cursor while its successor waits" do
    before = status.call.fetch("committed_records")
    File.rename initial.first, rotated
    File.write initial.first, ""
    File.write rotated, failure.call(rotated_append) * 2, mode: "a"
    wait_until(12, "only the appended records from the renamed file to commit") do
      row = limited.call(status.call)
      row && row.fetch("unread_files") == 2 && peers.call.include?(rotated_append)
    end
    records = status.call.fetch("committed_records") - before
    [records == 2 && peers.call == (initial_peers + [rotated_append]).sort,
     "records committed=#{records}; two paths waiting; reread marker installed=#{peers.call.include?(reread_marker)}"]
  end

  holds "accepted: five quiet minutes free slots for the waiting files" do
    elapsed = nil
    wait_until(330, "the drained files to release slots for both waiting paths") do
      row = limited.call(status.call)
      elapsed ||= time.call - first_write if row.nil? || row.fetch("unread_files") < 2
      row.nil?
    end
    File.write initial.first, failure.call(successor) * 2, mode: "a"
    File.write waiting, failure.call(ninth) * 2, mode: "a"
    wanted = (initial_peers + [ninth, successor, rotated_append]).sort
    wait_until(12, "both admitted paths to install peers") { (wanted - peers.call).empty? }
    [elapsed >= 300 && peers.call == wanted,
     format("first decrease in unread count after %.2f s; Limited cleared before both admitted paths installed their peers", elapsed)]
  end

  holds "accepted: restarting past eight saved positions resumes a renamed copy without rereading it" do
    known = peers.call
    raise "the ten fixture files were not all read before restart" unless known == (initial_peers + [ninth, successor, rotated_append]).sort

    require_success(command("systemctl", "stop", unit), "stop file-slot daemon")
    resumed = "192.0.2.22"
    File.write rotated, failure.call(resumed) * 2, mode: "a"
    unit = unit.sub(/\.service\z/, "-restart.service")
    require_success(start_daemon(unit, File.join(File.dirname(state), "config.toml"), capabilities: ["CAP_NET_ADMIN"]), "restart file slots")
    wait_until(15, "the renamed copy's unread suffix and restored prior peers") { ((known + [resumed]) - peers.call).empty? }
    final = peers.call
    [final == (known + [resumed]).sort, "ten saved positions; resumed suffix only; kernel peers=#{final.inspect}"]
  end
end
