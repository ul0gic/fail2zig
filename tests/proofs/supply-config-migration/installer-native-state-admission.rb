# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks installer admission of a private offline native state and refusal of a symbolic link.
# Holds: Installer execution is limited to dry runs against scratch configuration and destinations.

require "digest"
require_relative "../proof"

Proof.run "CTL-070" do
  daemon = operator_fixture
  stopped_fixture daemon
  configs = File.dirname(daemon.fetch(:config))
  target = scratch_dir "destination"
  runtime = installer_runtime_root
  state = "#{runtime}/state.sqlite"
  FileUtils.cp daemon.fetch(:state), state, preserve: true
  config = daemon.fetch(:config)
  File.write config, File.read(config).sub(/^state_file = .+$/, %Q(state_file = "#{state}"))
  run = local_installer_dry_run(configs, target)
  checksum = Digest::SHA256.file(state).hexdigest
  holds "accepted: the installer recognizes private offline native state" do
    result = run.call
    [result.success? && Digest::SHA256.file(state).hexdigest == checksum && Dir.empty?(target),
     "exit=#{result.status.exitstatus}; state and destination preserved"]
  end
  holds "refused: the installer accepts a symbolic link as native state" do
    moved = "#{state}.original"
    File.rename state, moved
    File.symlink moved, state
    result = run.call
    [result.status.exitstatus == 1 && File.symlink?(state) && Digest::SHA256.file(moved).hexdigest == checksum &&
       Dir.empty?(target), "exit=#{result.status.exitstatus}; symlink and original state preserved"]
  end
end
