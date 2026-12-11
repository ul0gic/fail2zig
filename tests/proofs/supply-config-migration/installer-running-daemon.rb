#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the installer refuses only a running service, the installed binary or a state holder, never a process merely named fail2zig.
# Holds: The installed service is stopped only for the cases that need it and is started again when the proof ends, whatever its outcome.

require "fileutils"
require "securerandom"
require_relative "../proof"

Proof.run "CTL-085" do
  require_installed_candidate!
  installer = File.expand_path("../../../scripts/install.sh", __dir__)
  installed = "/usr/local/bin/fail2zig"
  unit = "f2z-proof-installer-#{SecureRandom.hex(4)}.service"
  work = scratch_dir "work"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  state = "#{work}/state.bin"
  File.write state, ""

  # Why: The installer runs its stop check only on a real install, so the proof loads the shipped check_stopped and die definitions alone.
  stop_check = lambda do |state_file = "#{work}/absent.bin"|
    command "bash", "-c", <<~SH
      PREFIX=/usr/local
      STATE_FILE=#{state_file}
      eval "$(sed -n '/^die()/p; /^check_stopped() {/,/^}/p' #{installer})"
      check_stopped && echo "installer check passed"
    SH
  end

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
    command "systemctl", "start", "--no-block", "fail2zig.service"
  end

  refuses "the installed service is active", with: "fail2zig.service is active" do
    stop_check.call
  end

  command "systemctl", "stop", "fail2zig.service"
  wait_until(30, "the installed service to stop") { command("systemctl", "is-active", "fail2zig.service").output.strip == "inactive" }

  accepts "a process merely named fail2zig does not block an install", with: "installer check passed" do
    decoy = "#{work}/fail2zig"
    FileUtils.cp "/usr/bin/sleep", decoy
    background decoy, "60"
    wait_until(5, "the decoy to run") { command("pgrep", "-x", "fail2zig").success? }
    stop_check.call
  end

  refuses "a process running the installed binary", with: "is running #{installed}" do
    File.write "#{run_dir}/config.toml", <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{run_dir}/state.sqlite"
      socket_path = "#{run_dir}/fail2zig.sock"
      metrics_enabled = false
      [defaults]
      enforce = false
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{work}/absent.log"]
    TOML
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=PrivateNetwork=yes", installed, "--config", "#{run_dir}/config.toml"
    stop_check.call
  end

  command "systemctl", "stop", unit

  refuses "a process holding the state file open", with: "state inode is open by PID" do
    background "sleep", "60", 3 => [state, "r"]
    sleep 0.5
    stop_check.call(state)
  end
end
