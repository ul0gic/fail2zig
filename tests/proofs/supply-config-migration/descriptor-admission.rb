# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks effective descriptor limits and refusal of a plan that cannot fit.
# Holds: All limit changes apply only to transient fixture units.

require_relative "../proof"

Proof.run "CTL-017" do
  daemon = firewall_fixture("nftables", extra: ["LimitNOFILE=64:4096"])
  config = daemon.fetch(:config)
  original = File.read(config).sub("[global]\n", "[global]\nnative_fd_ceiling = 2048\n")
  File.write config, original
  unit = daemon.fetch(:unit)
  holds "accepted: startup raises the soft limit to the configured ceiling" do
    require_success(daemon.fetch(:launch).call(unit), "start descriptor fixture")
    pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read daemon PID"))
    row = File.readlines("/proc/#{pid}/limits").find { |entry| entry.start_with?("Max open files") }
    soft, hard = row.split.drop(3).take(2).map { |value| Integer(value) }
    [soft == 2048 && hard == 4096, "soft=#{soft}; hard=#{hard}"]
  end
  holds "accepted: the hard service limit caps the configured ceiling" do
    stopped_fixture daemon
    capped_unit = "#{daemon.fetch(:unit_prefix)}-capped.service"
    result = start_daemon capped_unit, config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH],
                          network: "NetworkNamespacePath=/run/netns/#{daemon.fetch(:unit_prefix)}", extra: ["LimitNOFILE=64:1536"]
    require_success(result, "start hard-capped fixture")
    pid = Integer(require_success(command("systemctl", "show", capped_unit, "--property=MainPID", "--value"), "read capped PID"))
    row = File.readlines("/proc/#{pid}/limits").find { |entry| entry.start_with?("Max open files") }
    soft, hard = row.split.drop(3).take(2).map { |value| Integer(value) }
    stopped_fixture daemon, capped_unit
    [soft == 1536 && hard == 1536, "soft=#{soft}; hard=#{hard}"]
  end
  holds "refused: startup admits a plan above its descriptor ceiling" do
    File.write config, original.sub("native_fd_ceiling = 2048", "native_fd_ceiling = 1")
    failed_unit = "#{daemon.fetch(:unit_prefix)}-small.service"
    result = daemon.fetch(:launch).call(failed_unit)
    refused, code = fixture_refused_exit(failed_unit, result)
    log = require_success(command("journalctl", "-u", failed_unit, "--no-pager", "-o", "cat"), "read admission journal")
    [refused && log.include?("NativeFdAdmission"), "daemon exit=#{code}; documented admission cause present"]
  end
end
