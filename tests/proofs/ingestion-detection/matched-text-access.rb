# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks access to retained matched text through closed-record history and current live-ban detail queries.
# Holds: The known matched line is a fixture in a transient daemon, and the monitor must reach its socket.

require_relative "../proof"

Proof.run "CTL-041" do
  log = "#{scratch_dir('logs')}/auth.log"
  File.write log, ""
  socket, _, unit = isolated_file_daemon <<~TOML
    [jails.sshd]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{log}"]
  TOML
  peer = "192.0.2.41"
  closed = "192.0.2.42"
  line = "Failed password for proof-private-marker from #{peer} port 43210 ssh2"
  closed_line = "Failed password for proof-private-marker from #{closed} port 43210 ssh2"
  File.write log, "#{line}\n#{closed_line}\n", mode: "a"
  wait_until(12, "the retained lines' confirmed bans") { isolated_nft_addresses(unit) == [peer, closed] }
  # Why: History pages closed records only, so one ban is ended to give history a record that kept its matched line.
  require_success(fail2zig("--socket", socket, "unban", closed), "close one ban into a record")
  wait_until(12, "the closed ban to leave the kernel") { isolated_nft_addresses(unit) == [peer] }

  query = ->(verb, **identity) { fail2zig "--socket", socket, "--output", "json", verb, "--jail", "sshd", "--details", **identity }
  matched_lines = lambda do |json|
    case json
    when Array then json.flat_map { |entry| matched_lines.call(entry) }
    when Hash
      if json.key?("matches") then [json.fetch("matches")]
      elsif json["match"] then [[json.fetch("match")]]
      else json.values.flat_map { |entry| matched_lines.call(entry) }
      end
    else []
    end
  end
  before = {}
  { "history" => closed_line, "list" => line }.each do |verb, expected|
    holds "accepted: administrator reads the complete retained line with #{verb}" do
      document = proof_json(query.call(verb), "administrator #{verb} details")
      before[verb] = document
      matches = matched_lines.call(document)
      [matches == [[expected]], "retained fixture line present=#{matches == [[expected]]}"]
    end
  end

  monitor = { as: "nobody", group: "fail2zig" }
  accepts "monitor can read status on the same socket" do
    fail2zig "--socket", socket, "--output", "json", "status", **monitor
  end

  %w[history list].each do |verb|
    holds "refused: monitor reads matched text with #{verb}" do
      require_success(fail2zig("--socket", socket, "status", **monitor), "monitor status")
      result = query.call(verb, **monitor)
      code = JSON.parse(result.output).fetch("error").fetch("code")
      current = proof_json(query.call(verb), "administrator #{verb} after refusal")
      retained = matched_lines.call(current) == matched_lines.call(before.fetch(verb))
      installed = isolated_nft_addresses(unit) == [peer]
      disclosed = result.output.include?("proof-private-marker")
      [result.status.exitstatus == 1 && code == 403 && !disclosed && retained && installed,
       "exit=#{result.status.exitstatus}; code=#{code}; disclosed=#{disclosed}; retained=#{retained}; installed=#{installed}"]
    end
  end
end
