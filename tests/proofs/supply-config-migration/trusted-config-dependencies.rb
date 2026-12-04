# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks admission of an owned rule and ignore policy and refusal of unsafe inputs.
# Holds: All fixtures use private daemon state and scratch policy files.

require_relative "../proof"

Proof.run "CTL-074" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  rules = scratch_dir "rules"
  rule = "#{rules}/login.json"
  ignore = "#{rules}/ignore"
  text = JSON.generate(id: "login", source: "app", format: "json", subject: "peer", conditions: [{ field: "event", text: "failed" }])
  File.write rule, text
  File.write ignore, "192.0.2.74/32\n"
  File.write config, File.read(config).sub("[jails.live]\nfilter = \"sshd\"",
      "[jails.live]\nfilter = \"app\"\nrule_files = [\"#{rule}\"]\nignore_file = \"#{ignore}\"")
  holds "accepted: owned rule and ignore files admit detection" do
    require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start trusted dependencies fixture")
    File.write daemon.fetch(:live), "{\"event\":\"failed\",\"peer\":\"192.0.2.75\"}\n", mode: "a"
    wait_until(12, "the custom fixture rule to match") { firewall_peers(daemon) == ["192.0.2.75"] }
    [true, "custom rule produced the fixture ban"]
  end
  stopped_fixture daemon
  [rule, ignore].each_with_index do |path, index|
    label = path == rule ? "rule" : "ignore"
    holds "refused: a group-writable #{label} file is admitted" do
      File.chmod 0o664, path
      refused, code = assert_fixture_start_refused(daemon, "writable-#{index}")
      [refused && firewall_peers(daemon) == ["192.0.2.75"], "daemon exit=#{code}; prior rule unchanged"]
    ensure
      File.chmod 0o644, path
    end
  end
  holds "refused: a rule document larger than 4096 bytes is admitted" do
    File.write rule, text.ljust(4097)
    refused, code = assert_fixture_start_refused(daemon, "oversized-rule")
    [refused && File.size(rule) == 4097 && firewall_peers(daemon) == ["192.0.2.75"], "daemon exit=#{code}; oversized input preserved"]
  end
end
