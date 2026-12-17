# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks offline rule outcomes, command exit classes and a client with no daemon behind its socket.
# Holds: No case starts a daemon; every child runs in the case's scratch directory.

require_relative "../contract"

# Why: The custom-rule walkthrough in the reference prints this rule and these records; the case runs them as written there.
APP_RULE = <<~JSON
  {
    "id": "app-denied",
    "source": "application",
    "format": "template",
    "template": "Denied login for {user:word} from {peer:ip} port {port:uint}",
    "subject": "peer",
    "conditions": [{ "field": "port", "number": 2201 }],
    "exclude": [{ "field": "user", "text": "probe" }]
  }
JSON
APP_LOG = <<~LOG
  Denied login for alice from 203.0.113.100 port 2201
  Denied login for bob from 203.0.113.101 port 22
  Denied login for probe from 203.0.113.102 port 2201
  Accepted login for carol from 203.0.113.103 port 2201
  Denied login for dave from not-an-ip port 2201
LOG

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

  # Why: event_time_us is the receipt time for undated input, so only line, outcome, reason and identity are compared.
  rows = lambda do |result|
    result.stdout.lines.map { |line| line.chomp.split("\t") }.select { |cells| cells.first.match?(/\A\d+\z/) }.map { |cells| cells[0, 4] }
  end

  test "rule-test reports the documented custom-rule example, repeats it, and exits 1 for a missing input and 2 without a rule" do |fixture|
    log = File.join(fixture.root, "app.log")
    rule = File.join(fixture.root, "app-rule.json")
    File.write(log, APP_LOG)
    File.write(rule, APP_RULE)
    args = ["rule-test", "--file", log, "--rule-file", rule, "--timestamp", "undated", "--output", "table"]
    first = fixture.command(*args)
    second = fixture.command(*args)
    counts = first.stdout.lines.find { |line| line.start_with?("counts") }&.chomp
    expected = [
      %w[1 match matched 203.0.113.100],
      %w[2 miss condition_failed -],
      %w[3 ignore exclusion_matched 203.0.113.102],
      %w[4 miss template_mismatch -],
      %w[5 reject invalid_subject -]
    ]
    missing = fixture.command("rule-test", "--file", File.join(fixture.root, "absent.log"), "--rule-file", rule)
    usage = fixture.command("rule-test")
    ok = first.exit_code.zero? && counts == "counts\tmatched=1\tmissed=2\tignored=1\trejected=1" && rows.call(first) == expected &&
         rows.call(second) == expected && missing.exit_code == 1 && usage.exit_code == 2
    [ok, "exit #{first.exit_code}; #{counts.inspect}; rows #{rows.call(first).inspect}; repeat same=#{rows.call(second) == expected}; " \
         "missing=#{missing.exit_code} usage=#{usage.exit_code}"]
  end

  test "rule-test accepts a loopback server, rejects a malformed server and checks the client before conditions" do |fixture|
    rule = File.join(fixture.root, "client.json")
    File.write(rule, <<~JSON)
      {
        "id": "client-denied",
        "source": "application",
        "format": "template",
        "template": "{event:word} {client:ip} connected to {server:ip}",
        "subject": "client",
        "conditions": [{ "field": "event", "text": "deny" }]
      }
    JSON
    File.write(fixture.log_path, <<~LOG)
      deny 203.0.113.8 connected to 127.0.0.1
      deny 203.0.113.8 connected to bad-ip
      allow 127.0.0.1 connected to 192.0.2.7
    LOG
    result = fixture.command("rule-test", "--file", fixture.log_path, "--rule-file", rule, "--timestamp", "undated", "--output", "table")
    expected = [
      %w[1 match matched 203.0.113.8],
      %w[2 reject invalid_record -],
      %w[3 reject invalid_subject -]
    ]
    observed = rows.call(result)
    [result.exit_code.zero? && observed == expected, "exit #{result.exit_code}; rows #{observed.inspect}"]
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
