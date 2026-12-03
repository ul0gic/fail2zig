# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks address label consistency within a bundle and separation between bundles.
# Holds: The log input contains only synthetic local and remote addresses.

require_relative "../proof"

Proof.run "CTL-056" do
  daemon = operator_fixture(log: true)
  out = scratch_dir "reports", owner: "fail2zig", mode: 0o700
  address = "192.0.2.156"
  File.write daemon.fetch(:log_file), JSON.generate(level: "warn", msg: "proof-marker #{address} #{address}") + "\n", mode: "a"
  checks = 2.times.map do |index|
    path = "#{out}/report-#{index}.json"
    result = operator_bundle daemon, path, lines: 100
    raise "collector exit #{result.status.exitstatus}" unless [0, 4].include?(result.status.exitstatus)
    parsed = JSON.parse(File.read(path))
    values = JSON.generate(parsed)
    [values, values.scan(/proof-marker (v4-[a-f0-9]+) (v4-[a-f0-9]+)/).fetch(0)]
  end
  holds "accepted: equal fixture addresses use one label within each bundle" do
    [checks.all? { |_, labels| labels.uniq.size == 1 }, "same-address repetitions agree"]
  end
  holds "refused: a stable cross-bundle label or an unredacted private value" do
    distinct = checks.map { |_, labels| labels.first }.uniq.size == 2
    private_values = checks.any? { |value, _| value.include?(address) || value.include?(daemon.fetch(:state)) }
    [distinct && !private_values && checks.all? { |value, _| value.include?("<path>") },
     "fresh labels=#{distinct}; raw private values=#{private_values}"]
  end
end
