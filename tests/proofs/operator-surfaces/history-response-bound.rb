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
  text = text.sub("[jails.live]\nfilter = \"sshd\"", "[jails.live]\nfilter = \"app\"\nrule_files = [\"#{rules}\"]")
  File.write config, text
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start history fixture")
  peers = (1..256).map { |n| "198.51.#{n / 255 + 100}.#{n % 255}" }.sort
  log_data = peers.map do |peer|
    prefix = JSON.generate(event: "login_failed", peer: peer).delete_suffix("}")
    prefix.ljust(2046, "\t") + "}\n"
  end.join
  File.write log, log_data, mode: "a"
  wait_until(30, "all history members confirmed") do
    firewall_status(daemon).fetch("total_bans") == peers.size && firewall_peers(daemon) == peers
  end
  query = ->(limit, details) do
    args = ["history", "--jail", "live", "--limit", limit.to_s]
    args << "--details" if details
    daemon.fetch(:client).call(*args)
  end
  holds "accepted: small detailed history page retains a fixture line" do
    result = proof_json(query.call(1, true), "small history page")
    [JSON.generate(result).include?(%q("matches")) && JSON.generate(result).include?('\t'), "retained detailed record served"]
  end
  holds "refused: detailed history exceeds the one-MiB response bound" do
    plain_page = query.call(256, false)
    require_success(plain_page, "same history without detail")
    result = query.call(256, true)
    error = JSON.parse(result.output).fetch("error")
    require_success(query.call(1, true), "small history page after refusal")
    [result.status.exitstatus == 1 && error.fetch("code") == 413 && firewall_peers(daemon) == peers,
     "exit=#{result.status.exitstatus}; code=#{error.fetch('code')}; all owners retained"]
  end
end
