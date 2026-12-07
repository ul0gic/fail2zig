# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks which configuration changes between runs start on the saved state and which are refused with RetryGenerationMismatch.
# Holds: A refused start is followed by a start on the restored configuration, which still holds the closed record of the earlier decision.

require_relative "../contract"

ATTACK = Array.new(3) { |n| "Failed password for root from 192.0.2.42 port #{n + 1} ssh2" }.freeze

Contract.run do
  # Why: A log-only jail writes a closed record ending log_only and no ban, so the decision is in history and never in list.
  decided = lambda do |fixture|
    fixture.query("history").json.fetch("items").any? { |item| item["entry"] == "192.0.2.42" && item["end"] == "log_only" }
  end

  run_attack = lambda do |fixture|
    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    fixture.append(*ATTACK)
    fixture.wait_for("the decision from three failures") { decided.call(fixture) }
    fixture.stop
  end

  test "a jail added to the configuration starts on the existing state and keeps the earlier decision" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3"))
    run_attack.call(fixture)
    second_log = File.join(fixture.root, "second.log")
    File.write(second_log, "")
    fixture.configure(jails: fixture.file_jail("maxretry = 3") + <<~TOML)
      [jails.sshd2]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{second_log}"]
    TOML
    fixture.start
    kept = decided.call(fixture)
    jails = fixture.query("jails").json.map { |jail| jail["name"] }.sort
    ok = jails == %w[sshd sshd2] && kept
    [ok, "jails #{jails.inspect}; earlier decision #{kept ? "kept" : "missing"}"]
  end

  [["maxretry", "maxretry = 3", "maxretry = 2"]].each do |key, saved, changed|
    test "a #{key} changed while stopped is refused with RetryGenerationMismatch and the restored file starts on the same state" do |fixture|
      fixture.configure(jails: fixture.file_jail("maxretry = 3\nbantime = 60"))
      run_attack.call(fixture)
      original = File.read(fixture.config_path)
      fixture.write_config(original.sub(saved, changed))
      refused = fixture.refused_start
      fixture.write_config(original)
      fixture.start
      kept = decided.call(fixture)
      named = (refused.stdout + refused.stderr).include?("RetryGenerationMismatch")
      ok = refused.exit_code == 1 && named && kept
      [ok, "refused exit #{refused.exit_code.inspect}, named=#{named}; restored start, earlier decision #{kept ? "kept" : "missing"}"]
    end
  end

  test "reordering journal_executables is refused with RetryGenerationMismatch and the original order starts" do |fixture|
    jail = lambda do |order|
      <<~TOML
        [jails.sshd]
        filter = "sshd"
        source = "journald"
        journal_executables = #{order.inspect}
      TOML
    end
    order = ["/usr/bin/true", "/usr/bin/false"]
    fixture.configure(jails: jail.call(order))
    fixture.start(healthy: false)
    fixture.stop
    fixture.configure(jails: jail.call(order.reverse))
    refused = fixture.refused_start
    fixture.configure(jails: jail.call(order))
    fixture.start(healthy: false)
    named = (refused.stdout + refused.stderr).include?("RetryGenerationMismatch")
    [refused.exit_code == 1 && named, "refused exit #{refused.exit_code.inspect}, named=#{named}; original order started"]
  end
end
