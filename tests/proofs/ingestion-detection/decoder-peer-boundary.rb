# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks file record limits and whether damaged encoding can manufacture a valid peer.
# Holds: Only the isolated daemon's kernel inventory and source checkpoint are used.

require_relative "../proof"

Proof.run "CTL-035" do
  logs = scratch_dir "logs"
  ssh_log = "#{logs}/auth.log"
  sized_log = "#{logs}/sized.log"
  rules = "#{scratch_dir('rules')}/sized.json"
  [ssh_log, sized_log].each { |log| File.write log, "" }
  File.write rules, JSON.generate(
    id: "login", source: "app", format: "json", subject: "peer", conditions: [{ field: "event", text: "denied" }]
  )
  socket, _, unit = isolated_file_daemon <<~TOML
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{ssh_log}"]
    [jails.sized]
    filter = "app"
    source = "file"
    timestamp = "undated"
    logpath = ["#{sized_log}"]
    rule_files = ["#{rules}"]
  TOML
  failure = ->(peer) { "Failed password for root from #{peer} port 43210 ssh2\n" }
  sized_failure = lambda do |peer, length|
    prefix = JSON.generate(event: "denied", peer: peer)
    prefix.ljust(length - 1, " ") + "\n"
  end
  addresses = -> { isolated_nft_addresses(unit) }
  source = lambda do
    status = proof_json(fail2zig("--socket", socket, "status", "--output", "json"), "read source status")
    status.fetch("sources").find { |row| row.fetch("path") == sized_log }
  end

  holds "accepted: a matching record at the encoded limit counts" do
    File.write sized_log, sized_failure.call("192.0.2.30", 2048), mode: "a"
    wait_until(12, "the boundary peer in the kernel") { addresses.call.include?("192.0.2.30") }
    [addresses.call == ["192.0.2.30"], "kernel peers=#{addresses.call.inspect}"]
  end

  holds "refused: an oversized record with an eligible prefix" do
    File.write sized_log, sized_failure.call("192.0.2.31", 2049), mode: "a"
    checkpoint = File.size(sized_log)
    wait_until(12, "the oversized record checkpoint") { source.call&.fetch("committed_offset") == checkpoint }
    row = source.call
    File.write sized_log, sized_failure.call("192.0.2.34", 128), mode: "a"
    wait_until(12, "the valid record following the oversized record") { addresses.call.include?("192.0.2.34") }
    inventory = addresses.call
    [row.fetch("oversized_rejections") == 1 && inventory == %w[192.0.2.30 192.0.2.34],
     "offset=#{row.fetch('committed_offset')}; rejected=#{row.fetch('oversized_rejections')}; kernel peers=#{inventory.inspect}"]
  end

  holds "refused: malformed bytes inside the peer field" do
    malformed = failure.call("192.0.\xFF2.32".b)
    File.write ssh_log, malformed + failure.call("192.0.2.33"), mode: "a"
    wait_until(12, "the valid record after the refusals") { addresses.call.include?("192.0.2.33") }
    inventory = addresses.call
    [inventory == %w[192.0.2.30 192.0.2.33 192.0.2.34], "kernel peers=#{inventory.inspect}"]
  end

  holds "accepted: a damaged user token leaves one shared-source ban and three checkpoints intact across restart" do
    shared_log = "#{logs}/shared.log"
    File.write shared_log, ""
    names = %w[shared-a shared-b shared-c]
    jails = names.map do |name|
      <<~TOML
        [jails.#{name}]
        filter = "sshd"
        source = "file"
        timestamp = "undated"
        logpath = ["#{shared_log}"]
      TOML
    end.join
    shared_socket, state, shared_unit = isolated_file_daemon(jails, run_name: "shared-run")
    query = ->(*args) { proof_json(fail2zig("--socket", shared_socket, "--output", "json", *args), "read shared-source #{args.first}") }
    checkpoints = lambda do
      snapshot = query.call("status")
      rows = snapshot.fetch("sources").select { |row| row.fetch("path") == shared_log }
      snapshot.fetch("unhealthy_sources").zero? && rows.map { |row| row.fetch("jail") }.sort == names &&
        rows.all? { |row| row.fetch("committed_offset") == File.size(shared_log) && row.fetch("oversized_rejections") == 1 }
    end
    owners = -> { query.call("list").map { |row| row.values_at("ip", "id", "jail") }.sort }
    # Why: A detection while a live ban covers the address places nothing, so three jails reading one line make one ban.
    placed = lambda do |peers|
      rows = owners.call
      rows.map(&:first) == peers && rows.all? { |row| names.include?(row.last) }
    end
    damaged = "192.0.2.35"
    recovered = "192.0.2.36"
    input = "Failed password for r\xFFot from #{damaged} port 43210 ssh2\n".b
    File.write shared_log, input + ("x" * 2048) + "\n", mode: "a"
    wait_until(15, "one ban and an end-of-file checkpoint per jail") do
      checkpoints.call && placed.call([damaged]) && isolated_nft_addresses(shared_unit).uniq == [damaged]
    end
    before = owners.call
    require_success(command("systemctl", "stop", shared_unit), "stop shared-source daemon")
    resumed = shared_unit.sub(/\.service\z/, "-restart.service")
    require_success(start_daemon(resumed, File.join(File.dirname(state), "config.toml"), capabilities: ["CAP_NET_ADMIN"]),
                    "reopen shared source")
    wait_until(15, "the restored ban and checkpoints") { checkpoints.call && owners.call == before }
    firewall_failures shared_log, [recovered]
    wait_until(15, "one new ban after restart") do
      checkpoints.call && placed.call([damaged, recovered]) && isolated_nft_addresses(resumed).uniq == [damaged, recovered]
    end
    after = owners.call
    [before.size == 1 && after.first == before.first && after.size == 2,
     "bans #{before.inspect} -> #{after.inspect}; all three checkpoints at byte #{File.size(shared_log)}"]
  end
end
