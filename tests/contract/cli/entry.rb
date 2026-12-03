# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the documented exit classes of the offline commands and of a client with no daemon behind its socket.
# Holds: No case starts a daemon; every child runs in the case's scratch directory.

require_relative "../contract"

FIXTURES = File.expand_path("../../fixtures/rule-test", __dir__)

Contract.run do
  test "import-config exits 0 with an enabled jail, 1 with none and 2 on a parse failure" do |fixture|
    source = File.join(fixture.root, "fail2ban")
    Dir.mkdir(source)
    cases = {
      0 => "[DEFAULT]\nbantime = 600\n[sshd]\nenabled = true\nfilter = sshd\nlogpath = /var/log/auth.log\n",
      1 => "[DEFAULT]\nbantime = 600\n",
      2 => "[sshd\n"
    }
    observed = cases.map do |expected, text|
      File.write(File.join(source, "jail.conf"), text)
      output = File.join(fixture.root, "out-#{expected}.toml")
      result = fixture.command("--import-config", source, "--import-output", output)
      [expected, result.exit_code, expected.zero? ? File.file?(output) : true]
    end
    ok = observed.all? { |expected, code, written| code == expected && written }
    [ok, observed.map { |expected, code, written| "want #{expected} got #{code}#{written ? "" : " (no output file)"}" }.join("; ")]
  end

  test "usage errors exit 2 and a missing daemon exits 3" do |fixture|
    absent = File.join(fixture.root, "absent.sock")
    usage = [
      ["bogus"],
      ["--output", "xml", "status"],
      ["ban"],
      ["firewall", "show", "--limit", "0"],
      ["firewall", "show", "--limit", "257"],
      ["history", "--limit", "257", "--socket", absent]
    ]
    unavailable = [
      ["--socket", absent, "--timeout", "500", "status"],
      ["--socket", absent, "--timeout", "500", "--output", "json", "version"],
      ["firewall", "show", "--socket", absent],
      ["jail", "pause", "sshd", "--socket", absent]
    ]
    wrong = usage.map { |args| [args, 2, fixture.command(*args).exit_code] } +
            unavailable.map { |args| [args, 3, fixture.command(*args).exit_code] }
    wrong.reject! { |_, want, got| want == got }
    [wrong.empty?, wrong.empty? ? "#{usage.length} usage exits 2; #{unavailable.length} unavailable exits 3" : wrong.inspect]
  end

  test "rule-test gives the same report twice and exits 1 for a missing input and 2 without a rule" do |fixture|
    args = ["rule-test", "--file", File.join(FIXTURES, "sshd.log"), "--service", "sshd", "--output", "json"]
    first = fixture.command(*args)
    second = fixture.command(*args)
    missing = fixture.command("rule-test", "--file", File.join(fixture.root, "absent.log"), "--service", "sshd")
    usage = fixture.command("rule-test")
    report = first.exit_code == 0 ? JSON.parse(first.stdout) : nil
    ok = report.is_a?(Hash) && first.stdout == second.stdout && missing.exit_code == 1 && usage.exit_code == 2
    [ok, "first=#{first.exit_code} same=#{first.stdout == second.stdout} missing=#{missing.exit_code} usage=#{usage.exit_code}"]
  end

  test "help exits 0 when the reader of its output has gone" do |fixture|
    reader, writer = IO.pipe
    reader.close
    previous = trap("PIPE", "SYSTEM_DEFAULT")
    begin
      result = fixture.command("help", "ban", out_io: writer)
    ensure
      trap("PIPE", previous)
      writer.close
    end
    [result.exit_code == 0, "exit #{result.exit_code.inspect}"]
  end
end
