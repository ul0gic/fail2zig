# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that built-in and custom exclusions bypass retry admission.
# Holds: Both jails use only fixture addresses and enforce in a private network namespace.

require_relative "../proof"

Proof.run "CTL-034" do
  logs = scratch_dir "logs"
  rules = scratch_dir "rules"
  builtin_log = "#{logs}/auth.log"
  custom_log = "#{logs}/app.log"
  excluded_builtin = "192.0.2.46"
  excluded_custom = "192.0.2.47"
  [builtin_log, custom_log].each { |log| File.write log, "" }
  File.write "#{rules}/ignore", "#{excluded_custom}/32\n"
  File.write "#{rules}/app.json", JSON.generate(
    id: "login", source: "app", format: "template", template: "login failed for {peer:ip} user {user:word}",
    subject: "peer", conditions: [{ field: "user", text: "root" }]
  )
  socket, _, unit = isolated_file_daemon(<<~TOML, maxretry: 2)
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{builtin_log}"]
    ignoreip = ["#{excluded_builtin}"]
    [jails.app]
    filter = "app"
    source = "file"
    timestamp = "undated"
    logpath = ["#{custom_log}"]
    rule_files = ["#{rules}/app.json"]
    ignore_file = "#{rules}/ignore"
  TOML
  status = lambda do
    proof_json(fail2zig("--socket", socket, "--output", "json", "status"), "read retry pool")
  end
  tracked = -> { status.call.fetch("pool_tracked") }
  inventory = -> { isolated_nft_addresses(unit) }
  ssh = ->(peer) { "Failed password for root from #{peer} port 43210 ssh2\n" }
  app = ->(peer) { "login failed for #{peer} user root\n" }
  fixtures = [
    ["built-in", builtin_log, ssh, excluded_builtin, "192.0.2.48", "192.0.2.50"],
    ["custom", custom_log, app, excluded_custom, "192.0.2.49", "192.0.2.51"]
  ]

  fixtures.each do |name, log, line, _, peer, _|
    holds "accepted: #{name} jail tracks an eligible peer and enforces at threshold" do
      initial = tracked.call
      File.write log, line.call(peer), mode: "a"
      wait_until(12, "#{name} retry admission") { tracked.call == initial + 1 }
      present_below_threshold = inventory.call.include?(peer)
      File.write log, line.call(peer), mode: "a"
      wait_until(12, "#{name} threshold ban") { inventory.call.include?(peer) && tracked.call == initial }
      [!present_below_threshold, "peer #{peer} tracked after one failure and installed after two"]
    end
  end

  fixtures.each do |name, log, line, excluded, _, marker|
    holds "refused: #{name} exclusion consumes retry capacity or creates a ban" do
      initial = tracked.call
      before = inventory.call
      confirmed = status.call.fetch("total_bans")
      File.write log, line.call(excluded) + line.call(marker), mode: "a"
      wait_until(12, "#{name} progress marker tracked") { tracked.call >= initial + 1 }
      after_first = tracked.call
      before_threshold = inventory.call
      File.write log, line.call(excluded) * 2 + line.call(marker), mode: "a"
      wait_until(12, "#{name} progress marker confirmed") do
        inventory.call.include?(marker) && status.call.fetch("total_bans") > confirmed
      end
      final = tracked.call
      installed = inventory.call
      [after_first == initial + 1 && before_threshold == before && final == initial && installed == (before + [marker]).sort,
       "tracked=#{initial}/#{after_first}/#{final}; kernel peers=#{installed.inspect}"]
    end
  end
end
