#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the installed service runs with the identity, capabilities and restrictions the shipped unit declares.
# Holds: The proof only reads the running service's properties and /proc entries, so the service itself is left untouched.

require_relative "../proof"

Proof.run "CTL-068" do
  require_installed_candidate!
  unit_file = File.expand_path("../../../deploy/fail2zig.service", __dir__)
  shipped = File.readlines(unit_file).grep(/^[A-Z][A-Za-z]+=/).to_h { |l| l.chomp.split("=", 2) }
  show = lambda do |property|
    command("systemctl", "show", "fail2zig.service", "--property=#{property}", "--value").output.strip
  end
  pid = show.call("MainPID")
  proc_status = File.read("/proc/#{pid}/status")
  field = ->(name) { proc_status[/^#{name}:\s+(.*)$/, 1].to_s.strip }
  # Why: capabilities(7) numbers CAP_DAC_READ_SEARCH 2, CAP_NET_ADMIN 12 and CAP_NET_RAW 13, so the shipped set is 0x3004.
  expected_caps = (1 << 2) | (1 << 12) | (1 << 13)

  holds "accepted: the service runs as its dedicated account" do
    uids = field.call("Uid").split.map(&:to_i)
    [uids.uniq == [uid(shipped["User"])], "Uid #{field.call("Uid")}"]
  end

  holds "refused: any capability beyond the shipped three" do
    effective = field.call("CapEff").to_i(16)
    bounding = field.call("CapBnd").to_i(16)
    [effective == expected_caps && bounding == expected_caps, format("CapEff %#x CapBnd %#x", effective, bounding)]
  end

  holds "refused: gaining privileges through exec" do
    [field.call("NoNewPrivs") == "1" && field.call("Seccomp") == "2", "NoNewPrivs #{field.call("NoNewPrivs")} Seccomp #{field.call("Seccomp")}"]
  end

  holds "accepted: the manager applies the shipped filesystem and kernel restrictions" do
    checks = { "ProtectSystem" => shipped["ProtectSystem"], "ProtectHome" => shipped["ProtectHome"], "PrivateTmp" => shipped["PrivateTmp"],
               "ProtectKernelTunables" => shipped["ProtectKernelTunables"], "ProtectKernelModules" => shipped["ProtectKernelModules"],
               "RestrictNamespaces" => shipped["RestrictNamespaces"], "RestrictSUIDSGID" => shipped["RestrictSUIDSGID"],
               "ProtectClock" => shipped["ProtectClock"], "PrivateMounts" => shipped["PrivateMounts"] }
    wrong = checks.reject { |property, want| show.call(property) == want }
    [wrong.empty?, wrong.empty? ? "#{checks.size} properties as shipped" : wrong.map { |property, want| "#{property}=#{show.call(property)} (shipped #{want})" }.first]
  end
end
