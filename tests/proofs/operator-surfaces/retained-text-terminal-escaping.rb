# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks rendering of control and direction-changing characters in retained log records.
# Holds: The fixture is the sole source of the retained sample.

require_relative "../proof"

Proof.run "CTL-053" do
  daemon = operator_fixture
  blocked = "\e\u202e"
  line = "Failed password for pro#{blocked}of from 192.0.2.153 port 43210 ssh2"
  File.write daemon.fetch(:live), "#{line}\n", mode: "a"
  wait_until(15, "fixture ban") { firewall_owners_match?(daemon, ["192.0.2.153"]) }
  holds "accepted: retained details include the fixture line" do
    result = daemon.fetch(:client).call("list", "--details")
    row = proof_json(result, "retained text").fetch(0)
    [row.fetch("matches") == [line], "fixture line retained=#{row.fetch('matches') == [line]}"]
  end
  %w[table plain].each do |format|
    holds "refused: raw control or direction change reaches #{format} output" do
      result = fail2zig "--socket", daemon.fetch(:socket), "list", "--details", "--output", format
      rendered = require_success(result, "render #{format} details")
      dangerous = blocked.each_char.any? { |char| rendered.include?(char) }
      [!dangerous && rendered.include?("Failed password"), "raw control present=#{dangerous}"]
    end
  end
end
