# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the documented configuration success, refusal and diagnostic context through offline validation.
# Holds: Every input is a private configuration file and the daemon is never started.

require_relative "../contract"

Contract.run do
  long_config = lambda do |fixture, line37|
    header = <<~TOML
      [global]
      socket_path = "#{fixture.socket_path}"
      state_file = "#{fixture.state_path}"
      metrics_enabled = false
      [defaults]
      enforce = false
    TOML
    jail = fixture.file_jail("maxretry = 3")
    rows = header.lines + ["# pad the diagnostic fixture\n"] * (36 - header.lines.length - jail.lines.length) + jail.lines
    fixture.write_config((rows + ["#{line37}\n", "bantime = 60\n", "findtime = 120\n", "# end of fixture\n"]).join)
  end

  at_key = lambda do |fixture, result, key, section, line, code: nil, column: nil|
    label = code ? Regexp.escape(code) : "\\w+"
    column_pattern = column ? column.to_s : "[1-9][0-9]*"
    location = /config: #{Regexp.escape(fixture.config_path)}:#{line}:#{column_pattern}: #{label} /
    context = "(key '#{key}' in [#{section}])"
    result.exit_code == 2 && [result.stdout, result.stderr].any? do |stream|
      stream.lines.any? { |message| message.match?(location) && message.include?(context) }
    end
  end

  test "unknown key identifies its file, line, column, key and section" do |fixture|
    long_config.call(fixture, "bogus_key = 1")
    result = fixture.validate
    ok = at_key.call(fixture, result, "bogus_key", "jails.sshd", 37, column: 1)
    [ok, ok ? "exit 2; line 37, column 1" : result.describe]
  end

  test "valid replacement on line 37 validates the 40-line configuration" do |fixture|
    long_config.call(fixture, 'ignoreip = ["127.0.0.1"]')
    result = fixture.validate
    ok = result.exit_code == 0 && result.stdout.lines.any? { |line| line.chomp == "config: OK (1 jail(s) configured)" }
    [ok, ok ? "exit 0; one jail" : result.describe]
  end

  [
    ["non-address dns_server is refused as InvalidNativeDns", 'dns_server = "not-an-address"', nil, "InvalidNativeDns"],
    ["zero maxretry is refused as InvalidMaxretry", "", ["maxretry", "0"], "InvalidMaxretry"],
    ["unrecognized filter is refused as UnknownFilter", "", ["filter", '"unsupported-filter"'], "UnknownFilter"]
  ].each do |name, global, setting, code|
    test name do |fixture|
      jail = fixture.file_jail
      if setting
        key, value = setting
        jail = key == "filter" ? jail.sub(/^filter = .+$/, "filter = #{value}") : jail + "#{key} = #{value}\n"
      end
      fixture.configure(jails: jail, global: global)
      result = fixture.validate
      ok = result.exit_code == 2 && [result.stdout, result.stderr].any? { |stream| stream.match?(/\b#{Regexp.escape(code)}\b/) }
      [ok, ok ? "exit 2; #{code}" : result.describe]
    end
  end

  test "backend and source in the same jail are refused at the conflicting key" do |fixture|
    long_config.call(fixture, 'backend = "systemd"')
    result = fixture.validate
    ok = at_key.call(fixture, result, "backend", "jails.sshd", 37, code: "InvalidValue")
    [ok, ok ? "exit 2; InvalidValue at line 37" : result.describe]
  end

  [
    ["zero metrics_port is refused even when metrics are disabled", "metrics_port = 0", "metrics_port"],
    ["unknown firewall selector is refused with position context", 'firewall = "bogus"', "firewall"]
  ].each do |name, global, key|
    test name do |fixture|
      fixture.configure(jails: fixture.file_jail, global: global)
      line = File.readlines(fixture.config_path).index { |row| row.start_with?("#{key} =") } + 1
      result = fixture.validate
      ok = at_key.call(fixture, result, key, "global", line, code: "InvalidValue")
      [ok, ok ? "exit 2; InvalidValue at line #{line}" : result.describe]
    end
  end

  test "an ignored bantime_increment key validates with one warning at its section and key" do |fixture|
    long_config.call(fixture, 'bantime_increment_jitter = "1.5h"')
    result = fixture.validate
    warning = "config: jails.sshd.bantime_increment_jitter is ignored: ban length is set by the strike system"
    warnings = [result.stdout, result.stderr].sum { |stream| stream.lines.count { |line| line.include?(warning) } }
    ok = result.exit_code == 0 && warnings == 1
    [ok, ok ? "exit 0; one ignored-key warning" : "warnings=#{warnings}\n#{result.describe}"]
  end

  test "recidive using auto under an internal default is ignored while a file jail validates" do |fixture|
    recidive = <<~TOML
      [jails.recidive]
      filter = "recidive"
      source = "auto"
    TOML
    fixture.configure(jails: recidive + fixture.file_jail, defaults: 'source = "internal"')
    result = fixture.validate
    warning = "config: jails.recidive is ignored: repeat offenders are handled by the strike system"
    warnings = [result.stdout, result.stderr].sum { |stream| stream.lines.count { |line| line.include?(warning) } }
    valid = result.exit_code.zero? && result.stdout.lines.any? { |line| line.chomp == "config: OK (1 jail(s) configured)" }
    ok = valid && warnings == 1
    [ok, ok ? "exit 0; ignored recidive warned once; one file jail configured" : "warnings=#{warnings}\n#{result.describe}"]
  end
end
