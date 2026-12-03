# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks attributable configuration reload from a non-root kernel signal sender.
# Holds: The signal is delivered only to the isolated service process.

require_relative "../proof"

Proof.run "CTL-067" do
  daemon = operator_fixture(log: true)
  unit = daemon.fetch(:unit)
  pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read fixture PID"))
  raise "fixture PID unavailable" unless pid.positive?

  holds "accepted: SIGHUP audit identifies the non-root sender" do
    prior = firewall_status(daemon).fetch("generation")
    config = daemon.fetch(:config)
    File.write config, File.read(config).sub("maxretry = 1", "maxretry = 2")
    require_success(command("kill", "-HUP", pid, as: "fail2zig"), "signal from fixture service UID")
    row = nil
    wait_until(12, "applied reload audit") do
      row = File.readlines(daemon.fetch(:log_file)).map { |line| JSON.parse(line) }.find do |entry|
        entry["scope"] == "audit" && entry["command"] == "reload" && entry["outcome"] == "applied"
      end
    end
    current = firewall_status(daemon).fetch("generation")
    [row.fetch("uid") == uid("fail2zig") && current != prior, "sender uid=#{row.fetch('uid')}; generation changed=#{current != prior}"]
  end
end
