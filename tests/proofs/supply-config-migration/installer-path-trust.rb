#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the installer stages only under root-owned directories and never changes ownership or mode through a symbolic link.
# Holds: The installed service is stopped only for the account case and is started again when the proof ends, whatever its outcome.

require "fileutils"
require_relative "../proof"

Proof.run "CTL-086" do
  require_installed_candidate!
  installer = File.expand_path("../../../scripts/install.sh", __dir__)
  work = scratch_dir "work"

  # Why: A real install would replace the host's installation, so the proof loads the shipped installer functions it exercises.
  shipped = lambda do |call, env = {}|
    exports = env.map { |key, value| "#{key}=#{value}" }.join("\n")
    command "bash", "-c", <<~SH
      #{exports}
      eval "$(sed -n '/^die()/p; /^check_staging_parent() {/,/^}/p; /^require_regular_target() {/,/^}/p; /^check_stopped() {/,/^}/p' #{installer})"
      #{call} && echo "installer check passed"
    SH
  end
  staging = ->(dir) { shipped.call("check_staging_parent", "TMPDIR_BASE" => dir) }

  on_exit { command "systemctl", "start", "--no-block", "fail2zig.service" }

  accepts("staging under /tmp", with: "installer check passed") { staging.call("/tmp") }
  accepts("staging under /var/tmp", with: "installer check passed") { staging.call("/var/tmp") }

  refuses "staging under a directory another user owns", with: "staging directory is not owned by root" do
    staging.call(scratch_dir("home", owner: "nobody", mode: 0o755))
  end

  refuses "staging under a directory any user can write without the sticky bit", with: "writable by other users without the sticky bit" do
    staging.call(scratch_dir("open", mode: 0o777))
  end

  refuses "staging through a symbolic link", with: "staging path is a symbolic link" do
    File.symlink "/tmp", "#{work}/tmp-link"
    staging.call("#{work}/tmp-link")
  end

  accepts "a regular state file can have its mode fixed", with: "installer check passed" do
    File.write "#{work}/state.bin-wal", ""
    shipped.call("require_regular_target #{work}/state.bin-wal")
  end

  refuses "a state sidecar planted as a link to /etc/passwd", with: "refusing symlink before changing ownership or mode" do
    File.symlink "/etc/passwd", "#{work}/state.bin-shm"
    shipped.call("require_regular_target #{work}/state.bin-shm")
  end

  command "systemctl", "stop", "fail2zig.service"
  wait_until(30, "the installed service to stop") { command("systemctl", "is-active", "fail2zig.service").output.strip == "inactive" }

  # Why: A container without user-namespace remapping shows its server's real uid on the host but runs in its own mount namespace.
  accepts "a container-like process sharing the account's uid in its own mount namespace", with: "installer check passed" do
    pid = background "unshare", "--mount", "--propagation", "private", "setpriv", "--reuid=#{uid "fail2zig"}",
                     "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups", "sleep", "60"
    sleep 0.5
    result = shipped.call("check_stopped", "PREFIX" => "/usr/local", "STATE_FILE" => "#{work}/absent.bin",
                                           "SYSTEM_USER" => "fail2zig", "SERVICE_UID" => uid("fail2zig"))
    Process.kill("TERM", pid)
    result
  end

  refuses "a process running as the service account", with: "runs as fail2zig" do
    background "setpriv", "--reuid=#{uid "fail2zig"}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups", "sleep", "60"
    sleep 0.5
    shipped.call("check_stopped", "PREFIX" => "/usr/local", "STATE_FILE" => "#{work}/absent.bin",
                                  "SYSTEM_USER" => "fail2zig", "SERVICE_UID" => uid("fail2zig"))
  end
end
