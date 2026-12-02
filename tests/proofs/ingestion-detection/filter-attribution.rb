#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves each built-in service filter attributes a failure only to the producer's own peer field and refuses ambiguous records.
# Holds: Every record is judged offline by rule-test against the expectation table, so no daemon, log or firewall is involved.

require "json"
require_relative "../proof"

Proof.run "CTL-100" do
  corpus = File.expand_path("../../fixtures/filter-attribution", __dir__)
  rows = File.readlines("#{corpus}/expected.tsv").drop(1).map { |l| l.chomp.split("\t") }

  # Why: One run per record isolates each line; undated judges its content alone, since the sourced samples carry years-old dates.
  judge = lambda do |filter, line_no|
    line = File.readlines("#{corpus}/#{filter}.txt")[line_no - 1].to_s.chomp
    result = command executable, "rule-test", "--service", filter, "--timestamp", "undated", "--record", line
    sample = JSON.parse(result.output).fetch("samples", []).first || {}
    [sample["outcome"].to_s, sample["identity"].to_s]
  rescue JSON::ParserError
    ["error", result.output.lines.first.to_s.strip]
  end

  rows.group_by(&:first).each do |filter, expected|
    holds "accepted: #{filter} attributes every genuine record to its producer's peer and refuses every ambiguous one" do
      wrong = expected.filter_map do |_, line, outcome, peer|
        got, identity = judge.call(filter, line.to_i)
        ok = outcome == "match" ? (got == "match" && identity == peer) : got != "match"
        "line #{line}: expected #{outcome} #{peer}, got #{got} #{identity}" unless ok
      end
      [wrong.empty?, wrong.empty? ? "#{expected.size} records as expected" : wrong.first]
    end
  end
end
