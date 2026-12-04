#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the support bundle trusts only /usr/sbin/nft, keeps JSON-log warnings, redacts paths and addresses, leaves no partial file.
# Holds: The daemon, the fake nft, the small tmpfs and every bundle the proof writes are removed when it ends, whatever its outcome.

require "json"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-094" do
  unit = "f2z-proof-bundle-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "private-run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  out = scratch_dir "out"
  fake_bin = scratch_dir "fake-bin"
  small = scratch_dir "small"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  daemon_log = "#{run_dir}/daemon.log"

  File.write "#{logs}/auth.log", ""
  # Why: A missing log path makes the running daemon log a warning into its JSON-format log file, which the bundle must keep.
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    log_target = "#{daemon_log}"
    log_format = "json"
    [defaults]
    enforce = false
    ignoreip = ["203.0.113.0/24"]
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{logs}/auth.log", "#{logs}/not-yet-created.log"]
  TOML
  File.write "#{fake_bin}/nft", "#!/bin/sh\necho 'nft v0.0.0 planted'\n"
  File.chmod 0o755, "#{fake_bin}/nft"

  bundle = lambda do |path|
    command "env", "PATH=#{fake_bin}:/usr/sbin:/usr/bin:/sbin:/bin", executable, "support-bundle",
            "--out", path, "--config", config, "--socket", socket, seconds: 30
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
    command "umount", small
  end

  command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
          "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
          "--property=PrivateNetwork=yes", executable, "--config", config

  holds "accepted: a bundle is written for a running daemon" do
    result = bundle.call("#{out}/bundle.json")
    [File.exist?("#{out}/bundle.json") && [0, 4].include?(result.status.exitstatus), "exit #{result.status.exitstatus}"]
  end
  text = File.exist?("#{out}/bundle.json") ? File.read("#{out}/bundle.json") : ""

  holds "refused: an nft planted first in the caller's PATH" do
    [!text.include?("planted"), text[/"nft"\s*:\s*"[^"]*"/].to_s]
  end

  holds "accepted: a warning from the JSON-format log file is kept" do
    [text.include?("logpath not found"), text.include?("logpath not found") ? "logpath warning present" : "warning missing"]
  end

  holds "refused: the private state and socket paths in the bundle" do
    [!text.include?(run_dir), text.include?("<path>") ? "paths replaced by <path>" : "no <path> marker"]
  end

  holds "refused: the configured ignore address in the bundle" do
    [!text.include?("203.0.113.") && text.include?("v4-"), text.include?("203.0.113.") ? "address present" : "address replaced by a v4- label"]
  end

  holds "refused: overwriting a file that already exists" do
    File.write "#{out}/taken.json", "keep me\n"
    result = bundle.call("#{out}/taken.json")
    [result.status.exitstatus == 1 && File.read("#{out}/taken.json") == "keep me\n", "exit #{result.status.exitstatus}: #{result.first_line[0, 80]}"]
  end

  # Why: A one-page tmpfs fills before a bundle of about 13 KB is complete, so the write fails after the temporary file exists.
  holds "refused: a partial or named file after the write fails" do
    command "mount", "-t", "tmpfs", "-o", "size=4k", "tmpfs", small
    result = bundle.call("#{small}/bundle.json")
    left = Dir.children(small)
    [result.status.exitstatus == 1 && left.empty?, "exit #{result.status.exitstatus}; left behind: #{left.empty? ? "nothing" : left.join(", ")}"]
  end
end
