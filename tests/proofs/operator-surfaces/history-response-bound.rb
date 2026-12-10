# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that detailed history serves a small page and refuses a page over its documented output limit.
# Holds: The history and kernel entries belong to a private namespace and use synthetic records.

require_relative "../proof"

Proof.run "CTL-050" do
  daemon = firewall_fixture("nftables")
  log = daemon.fetch(:live)
  config = daemon.fetch(:config)
  rules = "#{scratch_dir('rules')}/login.json"
  File.write rules, JSON.generate(
    id: "login", source: "app", format: "json", subject: "peer", conditions: [{ field: "event", text: "login_failed" }]
  )
  text = File.read(config)
  text = text.sub("[global]\n", "[global]\nhistory_max_matches = 1\n")
  text = text.sub("[jails.live]\nfilter = \"sshd\"", "[jails.live]\nfilter = \"app\"\nrule_files = [\"#{rules}\"]\nenforce = false")
  File.write config, text
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start history fixture")
  state = File.join(File.dirname(config), "state.sqlite")
  short_log = daemon.fetch(:short)
  wait_until(15, "both source cursors to reach their empty logs") do
    fixture_file_committed?(state, "live", log) && fixture_file_committed?(state, "short", short_log)
  end
  # Why: History serves closed records. The log-only jail creates those immediately while the other jail holds a real kernel ban.
  owner = "192.0.2.206"
  firewall_failures(short_log, [owner])
  wait_until(15, "short jail's ban to enter the kernel") { firewall_peers(daemon) == [owner] }
  peers = (0...256).map { |n| "198.51.100.#{n}" }
  lines = peers.to_h do |peer|
    prefix = JSON.generate(event: "login_failed", peer: peer).delete_suffix("}")
    [peer, prefix.ljust(2046, "\t") + "}"]
  end
  File.write log, lines.values.join("\n") + "\n", mode: "a"
  query = ->(limit, details) do
    args = ["history", "--jail", "live", "--limit", limit.to_s]
    args << "--details" if details
    daemon.fetch(:client).call(*args)
  end
  wait_until(30, "all 256 fixture records to reach history") do
    fixture_file_committed?(state, "live", log) && proof_json(query.call(256, false), "read closed records").fetch("items").size == peers.size
  end
  holds "accepted: small detailed history page retains a fixture line" do
    rows = proof_json(query.call(1, true), "small history page").fetch("items")
    match = rows.fetch(0).fetch("match")
    [rows.size == 1 && match == lines.fetch(rows.first.fetch("entry")), "#{match.bytesize} retained bytes matched the source line"]
  end
  holds "refused: detailed history exceeds the one-MiB response bound" do
    page = proof_json(query.call(256, false), "same history without detail")
    projected = page.fetch("items").map { |row| row.merge("match" => lines.fetch(row.fetch("entry"))) }
    bytes = JSON.generate(page.merge("items" => projected)).bytesize
    result = query.call(256, true)
    error = JSON.parse(result.output).fetch("error")
    after = proof_json(query.call(1, true), "small history page after refusal").fetch("items").fetch(0)
    [bytes > 1_048_576 && result.status.exitstatus == 1 && error.fetch("code") == 413 &&
      after.fetch("match") == lines.fetch(after.fetch("entry")) && firewall_peers(daemon) == [owner],
     "#{bytes} bytes requested, exit #{result.status.exitstatus}, code #{error.fetch('code')}, kernel owner #{owner} retained"]
  end
end
