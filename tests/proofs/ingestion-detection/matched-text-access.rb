# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks access to retained matched text through closed-record history and current live-ban detail queries.
# Holds: The known matched line is a fixture in a transient daemon, and the monitor must reach its socket.

require_relative "../proof"

Proof.run "CTL-041" do
  log = "#{scratch_dir('logs')}/auth.log"
  File.write log, ""
  socket, state, unit = isolated_file_daemon <<~TOML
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
  wait_until(12, "sshd to start following the empty log") { fixture_file_committed?(state, "sshd", log) }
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

  holds "accepted: global and jail text limits survive a numeric reduction" do
    detail_logs = {
      "sshd" => "#{scratch_dir('numeric-sshd')}/auth.log",
      "second" => "#{scratch_dir('numeric-second')}/auth.log"
    }
    detail_logs.each_value { |path| File.write path, "" }
    numeric_jails = <<~TOML
      [jails.sshd]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{detail_logs.fetch("sshd")}"]
      history_max_matches = 2
      [jails.second]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{detail_logs.fetch("second")}"]
    TOML
    numeric_socket, numeric_state, _, numeric_config = isolated_file_daemon(
      numeric_jails, history_max_matches: 3, run_name: "numeric-history"
    )
    detail_logs.each do |jail, path|
      wait_until(12, "#{jail} to start following its empty log") { fixture_file_committed?(numeric_state, jail, path) }
    end
    host = "192.0.2.43"
    create_record = lambda do |jail, label|
      known_line = "Failed password for #{label} from #{host} port 43210 ssh2"
      File.write detail_logs.fetch(jail), "#{known_line}\n", mode: "a"
      wait_until(12, "#{jail} to place #{host}") do
        active = proof_json(fail2zig("--socket", numeric_socket, "--output", "json", "list", "--jail", jail), "read #{jail} bans")
        active.any? { |row| row.fetch("ip") == host && row.fetch("jail") == jail && row.fetch("confirmed") }
      end
      require_success(fail2zig("--socket", numeric_socket, "unban", host, "--jail", jail), "close #{jail} record")
      known_line
    end
    old_ssh = create_record.call("sshd", "numeric-old")
    other_jail = create_record.call("second", "numeric-other")
    current_ssh = create_record.call("sshd", "numeric-current")
    history = lambda do
      proof_json(
        fail2zig("--socket", numeric_socket, "--output", "json", "history", "--address", host, "--details"),
        "read retained numeric history"
      ).fetch("items")
    end
    retained = -> { history.call.filter_map { |item| [item.fetch("jail"), item["match"]] if item["match"] } }
    initial = [["sshd", old_ssh], ["second", other_jail], ["sshd", current_ssh]].sort
    wait_until(12, "global three and jail two retained details") { retained.call.sort == initial }

    File.write numeric_config, File.read(numeric_config).sub("history_max_matches = 2", "history_max_matches = 1")
    require_success(fail2zig("--socket", numeric_socket, "reload"), "reduce the jail matched-text limit")
    after_jail_shrink = [["second", other_jail], ["sshd", current_ssh]].sort
    # Why: A lower positive limit is applied to older rows by the retention turn, which runs every 60 seconds.
    wait_until(75, "jail limit one reclaims its older retained text") do
      retained.call.sort == after_jail_shrink
    end

    ids = history.call.map { |item| item.fetch("id") }.sort
    File.write numeric_config, File.read(numeric_config).sub("history_max_matches = 3", "history_max_matches = 1")
    require_success(fail2zig("--socket", numeric_socket, "reload"), "reduce the global matched-text limit")
    wait_until(75, "global limit one keeps only the newest retained text") do
      retained.call == [["sshd", current_ssh]]
    end

    File.write numeric_config, File.read(numeric_config).sub("history_max_matches = 1", "history_max_matches = 0")
    require_success(fail2zig("--socket", numeric_socket, "reload"), "hide matched text at zero")
    rows = history.call
    hidden = rows.all? { |item| item["match"].nil? }
    [ids.size == 3 && rows.map { |item| item.fetch("id") }.sort == ids && hidden,
     "global 3 and jail 2 retained three lines; jail 1 removed its older line; global 1 kept the newest; zero hid text on #{ids.size} records"]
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
