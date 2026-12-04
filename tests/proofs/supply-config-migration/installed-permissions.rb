#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the installed service's state, configuration, binary, unit and runtime paths carry the shipped owners and modes.
# Holds: The proof only reads the installed service's files and runs reads as other identities; it changes nothing on the host.

require_relative "../proof"

Proof.run "CTL-071" do
  config = "/etc/fail2zig/config.toml"
  setting = ->(key) { File.read(config)[/^#{key}\s*=\s*"([^"]+)"/, 1] }
  state = setting.call("state_file")
  socket = setting.call("socket_path")
  shipped_unit = File.expand_path("../../../deploy/fail2zig.service", __dir__)
  mode = ->(path) { st = File.lstat(path); format("%s:%s %o", Etc.getpwuid(st.uid).name, Etc.getgrgid(st.gid).name, st.mode & 0o7777) }
  # Why: Each expected value is what scripts/install.sh and deploy/fail2zig.service apply, not what the host happens to hold.
  expect = lambda do |path, wanted|
    got = mode.call(path)
    [got == wanted, "#{path} #{got} (expected #{wanted})"]
  end
  # Why: setpriv gives the reader exactly one uid and gid, so group membership is tested without creating an account.
  read_as = ->(uid, group, path) { command("setpriv", "--reuid=#{uid}", "--regid=#{Etc.getgrnam(group).gid}", "--clear-groups", "head", "-c", "1", path) }

  holds("accepted: the state directory is the service account's, 0750") { expect.call(File.dirname(state), "fail2zig:fail2zig 750") }
  holds("accepted: the state file and its sidecars are owner-only, 0600") do
    files = [state, "#{state}-wal", "#{state}-shm"].select { |f| File.exist?(f) }
    wrong = files.map { |f| expect.call(f, "fail2zig:fail2zig 600") }.reject(&:first)
    [wrong.empty? && files.include?(state), wrong.empty? ? "#{files.size} files fail2zig:fail2zig 600" : wrong.first.last]
  end
  holds("accepted: the configuration directory is root's with the service group, 0750") { expect.call(File.dirname(config), "root:fail2zig 750") }
  holds("accepted: the configuration is root's with the service group, 0640") { expect.call(config, "root:fail2zig 640") }
  holds("accepted: the binary is root's, 0755") { expect.call("/usr/local/bin/fail2zig", "root:root 755") }
  holds "accepted: the installed unit is root's, 0644, and byte-identical to the shipped unit" do
    ok, text = expect.call("/etc/systemd/system/fail2zig.service", "root:root 644")
    same = File.read("/etc/systemd/system/fail2zig.service") == File.read(shipped_unit)
    [ok && same, "#{text}; identical to deploy/fail2zig.service: #{same}"]
  end
  # Why: The installed service may run an older binary, so the candidate is started under the shipped unit's runtime directory settings.
  holds "accepted: the daemon keeps the unit's RuntimeDirectoryMode 0710 under UMask 0077" do
    name = "f2z-proof-rundir-#{Process.pid}"
    dir = scratch_dir "rundir", owner: "fail2zig", mode: 0o750
    File.write "#{dir}/auth.log", ""
    File.write "#{dir}/config.toml", <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{dir}/state.sqlite"
      socket_path = "/run/#{name}/fail2zig.sock"
      metrics_enabled = false
      [defaults]
      enforce = false
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{dir}/auth.log"]
    TOML
    start_daemon "#{name}.service", "#{dir}/config.toml", extra: ["RuntimeDirectory=#{name}", "RuntimeDirectoryMode=0710", "UMask=0077"]
    expect.call("/run/#{name}", "fail2zig:fail2zig 710")
  end
  holds("accepted: the control socket is the service account's with group access, 0660") { expect.call(socket, "fail2zig:fail2zig 660") }

  holds "refused: a member of the service group reading the state file" do
    result = read_as.call(65_534, "fail2zig", state)
    [!result.success?, result.output.strip[0, 120]]
  end
  holds "accepted: a member of the service group reads the configuration (accepted trade RSK-015)" do
    result = read_as.call(65_534, "fail2zig", config)
    [result.success?, result.success? ? "readable by the group" : result.output.strip[0, 120]]
  end
  holds "refused: a user outside the service group reading the configuration or the state file" do
    results = [config, state].map { |path| read_as.call(65_534, "nogroup", path) }
    [results.none?(&:success?), results.map { |r| r.output.strip[0, 60] }.join(" | ")]
  end
end
