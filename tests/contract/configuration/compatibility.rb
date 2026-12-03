# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks documented source aliases, state paths and explicit firewall selection at validation.
# Holds: Offline validation leaves fixture state and daemon sockets absent, and each warning is matched by its documented text.

require_relative "../contract"

Contract.run do
  test "the deprecated systemd source alias validates as journald with one warning" do |fixture|
    fixture.configure(jails: <<~TOML)
      [jails.sshd]
      filter = "sshd"
      backend = "systemd"
    TOML
    result = fixture.validate
    warning = %(config: [jails.sshd] 'backend' is a deprecated fail2ban compatibility alias; use source = "journald")
    source = result.stdout.lines.any? { |line| line.match?(/\bsshd\b/) && line.match?(/\bjournald\b/) }
    warnings = result.stderr.lines.count { |line| line.include?(warning) }
    ok = result.exit_code == 0 && source && warnings == 1
    [ok, ok ? "exit 0; configured source journald; one deprecation warning" : "warnings=#{warnings}\n#{result.describe}"]
  end

  test "a state file under /run validates with the volatile-storage warning and creates nothing" do |fixture|
    volatile = "/run/#{File.basename(fixture.root)}.db"
    fixture.configure(jails: fixture.file_jail, state: volatile)
    result = fixture.validate
    warning = "persist: state_file '#{volatile}' is on volatile storage (tmpfs or /run): " \
              "state will not survive restart; use /var/lib/fail2zig"
    created = [volatile, fixture.socket_path].select { |path| File.exist?(path) }
    ok = result.exit_code == 0 && result.stderr.include?(warning) && created.empty?
    [ok, ok ? "exit 0; warning names the path; state and socket absent" : "created=#{created.inspect}\n#{result.describe}"]
  end

  test "a state file on persistent storage validates without the volatile-storage warning" do |fixture|
    fixture.configure(jails: fixture.file_jail)
    result = fixture.validate
    created = [fixture.state_path, fixture.socket_path].select { |path| File.exist?(path) }
    ok = result.exit_code == 0 && !result.stderr.include?("will not survive restart") && created.empty?
    [ok, ok ? "exit 0; no volatile-storage warning; state and socket absent" : "created=#{created.inspect}\n#{result.describe}"]
  end

  test "a log-only configuration accepts the explicit ipset selector" do |fixture|
    fixture.configure(jails: fixture.file_jail, global: 'firewall = "ipset"')
    result = fixture.validate
    ok = result.exit_code == 0 && !File.exist?(fixture.state_path) && !File.exist?(fixture.socket_path)
    [ok, ok ? "exit 0; validated without starting enforcement" : result.describe]
  end
end
