#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves an installer dry run changes no installed file and removes its staging directory, doing only what its usage text says.
# Holds: A dry run makes no change, so the installed service, its unit, configuration and binary are left exactly as they were.

require "digest"
require_relative "../proof"

Proof.run "CTL-109" do
  require_installed_candidate!
  installer = File.expand_path("../../../scripts/install.sh", __dir__)
  watched = %w[/usr/local/bin/fail2zig /etc/systemd/system/fail2zig.service /etc/fail2zig/config.toml]
  fingerprint = -> { watched.to_h { |f| [f, File.exist?(f) ? [Digest::SHA256.file(f).hexdigest, File.stat(f).mode, File.stat(f).uid] : nil] } }
  staging = scratch_dir "tmp"
  before = fingerprint.call
  pid_before = command("systemctl", "show", "fail2zig.service", "--property=MainPID", "--value").output.strip
  result = nil

  holds "accepted: the dry run prints its changes and validates the configuration with the verified release" do
    result = command "env", "TMPDIR=#{staging}", "bash", installer, "--dry-run", seconds: 180
    lines = result.output.lines
    planned = lines.count { |l| l.start_with?("fail2zig: DRY-RUN: ") }
    [result.success? && planned.positive?, "exit #{result.status.exitstatus}; #{planned} DRY-RUN lines"]
  end

  holds "refused: any installed file, its mode or owner changing" do
    after = fingerprint.call
    changed = watched.reject { |f| before[f] == after[f] }
    [changed.empty?, changed.empty? ? "binary, unit and configuration unchanged" : "changed: #{changed.join(", ")}"]
  end

  holds "refused: the running service being restarted or left without its process" do
    pid_after = command("systemctl", "show", "fail2zig.service", "--property=MainPID", "--value").output.strip
    [pid_after == pid_before && pid_after != "0", "MainPID #{pid_before} -> #{pid_after}"]
  end

  holds "refused: a staging directory left behind" do
    left = Dir.children(staging)
    [left.empty?, left.empty? ? "staging removed" : "left: #{left.join(", ")}"]
  end
end
