#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves access-log matchers take only the first address field and the PortSentry matcher requires its two address fields to agree.
# Holds: Every record is judged offline by rule-test, so no daemon, log or firewall is involved.

require_relative "../proof"

Proof.run "CTL-033" do
  sensor = "2026-12-02T10:00:00.000+0000 Scan from: [%s] (%s) protocol: [TCP] port: [23] type: [Connect] IP opts: [unknown] " \
           "ignored: [false] triggered: [true] noblock: [true] blocked: [false]"
  # Why: One run per record isolates each line; undated judges its content alone.
  judge = lambda do |service, line|
    result = command executable, "rule-test", "--service", service, "--timestamp", "undated", "--record", line, "--output", "table"
    row = result.output.lines.map { |l| l.chomp.split("\t") }.find { |cols| cols[0] == "1" }.to_a
    [row[1], row[3]]
  end
  expect = lambda do |service, line, outcome, peer = "-"|
    got = judge.call(service, line)
    [got == [outcome, peer], "#{service}: #{got.join(" ")} (expected #{outcome} #{peer})"]
  end

  holds "accepted: nginx-botsearch attributes a probe to the first field when the path, referer and agent carry another address" do
    expect.call("nginx-botsearch", '192.0.2.50 - - [02/Dec/2026:10:00:00 +0000] "GET /198.51.100.9/.env HTTP/1.1" 404 153 ' \
                                    '"http://198.51.100.9/" "198.51.100.9 scanner"', "match", "192.0.2.50")
  end
  holds "accepted: apache-badbots attributes failed path probes to the first field in combined and common logs" do
    a = expect.call("apache-badbots", '192.0.2.54 - - [02/Dec/2026:10:00:00 +0000] "GET /wp-login.php?next=home HTTP/1.1" 404 153 "http://198.51.100.9/" ' \
                                      '"AhrefsBot/7.0 198.51.100.9"', "match", "192.0.2.54")
    b = expect.call("apache-badbots", '2001:db8::55 - - [02/Dec/2026:10:00:00 +0000] "GET /blog/xmlrpc.php HTTP/1.1" 404 153', "match", "2001:db8::55")
    [a[0] && b[0], "#{a[1]}; #{b[1]}"]
  end
  holds "refused: crawler names alone never count as failed path probes" do
    results = %w[AhrefsBot SemrushBot MJ12bot DotBot].map do |agent|
      expect.call("apache-badbots", '2001:db8::55 - - [02/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 153 "-" ' + %("#{agent}"), "miss")
    end
    [results.all?(&:first), results.map(&:last).join("; ")]
  end
  %w[nginx-botsearch apache-badbots].each do |service|
    holds "refused: #{service} ignores a probe name found only in the query" do
      expect.call(service, '192.0.2.54 - - [02/Dec/2026:10:00:00 +0000] "GET /help?next=/wp-login.php HTTP/1.1" 404 153 "-" "browser"', "miss")
    end
    holds "accepted: #{service} finds a complete probe after a partial path match" do
      expect.call(service, '2001:db8::55 - - [02/Dec/2026:10:00:00 +0000] "GET /wp-login-help/wp-login.php HTTP/1.1" 404 153', "match", "2001:db8::55")
    end
  end
  holds "refused: a line whose first field is not an address" do
    expect.call("nginx-botsearch", 'site.example:80 192.0.2.52 - - [02/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 404 153 "-" "x"', "miss")
  end
  holds "refused: a request field forged with quotes to carry a second request and address" do
    expect.call("nginx-botsearch", '192.0.2.53 - - [02/Dec/2026:10:00:00 +0000] "GET /x HTTP/1.1\" 404 1 \"-\" \"-\" 198.51.100.9 /.env" ' \
                                    '200 1 "-" "x"', "miss")
  end
  holds "refused: a probe path answered 200, which is not a failed probe" do
    expect.call("nginx-botsearch", '192.0.2.51 - - [02/Dec/2026:10:00:00 +0000] "GET /.env HTTP/1.1" 200 153 "-" "x"', "miss")
  end
  holds "accepted: a PortSentry record whose two address fields agree" do
    expect.call("portsentry", format(sensor, "192.0.2.60", "192.0.2.60"), "match", "192.0.2.60")
  end
  holds "refused: a PortSentry record whose address fields disagree" do
    expect.call("portsentry", format(sensor, "192.0.2.61", "198.51.100.61"), "miss")
  end
  holds "refused: a PortSentry record that shows a resolved host name" do
    expect.call("portsentry", format(sensor, "192.0.2.62", "host.example"), "miss")
  end
end
