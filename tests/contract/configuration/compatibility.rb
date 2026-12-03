# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks documented source aliases, state paths and explicit firewall selection at validation.
# Holds: Offline validation leaves both fixture state and daemon sockets absent.

require_relative "../contract"

Contract.run do
  test "the deprecated systemd source alias validates as journald" do |fixture|
    fixture.configure(jails: <<~TOML)
      [jails.sshd]
      filter = "sshd"
      backend = "systemd"
    TOML
    result = fixture.validate
    source = result.stdout.lines.any? { |line| line.match?(/\bsshd\b/) && line.match?(/\bjournald\b/) }
    ok = result.exit_code == 0 && source
    [ok, ok ? "exit 0; configured source journald" : result.describe]
  end

  test "offline validation accepts persistent and volatile state paths without creating state" do |fixture|
    volatile = "/run/#{File.basename(fixture.root)}.db"
    paths = [fixture.state_path, volatile]
    results = paths.map do |path|
      fixture.configure(jails: fixture.file_jail, state: path)
      fixture.validate
    end
    created = (paths + [fixture.socket_path]).select { |path| File.exist?(path) }
    ok = results.all? { |result| result.exit_code == 0 } && created.empty?
    observed = ok ? "both exit 0; state and socket absent" : "#{results.map(&:describe).join("\n")}\ncreated=#{created.inspect}"
    [ok, observed]
  end

  test "a log-only configuration accepts the explicit ipset selector" do |fixture|
    fixture.configure(jails: fixture.file_jail, global: 'firewall = "ipset"')
    result = fixture.validate
    ok = result.exit_code == 0 && !File.exist?(fixture.state_path) && !File.exist?(fixture.socket_path)
    [ok, ok ? "exit 0; validated without starting enforcement" : result.describe]
  end
end
