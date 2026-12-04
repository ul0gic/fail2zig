# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that one executable validates, runs a log-only daemon that detects an attack, and answers every read-only client command.
# Holds: The daemon is log-only and rootless, so a case never touches a firewall.

require_relative "../contract"

ATTACK = Array.new(3) { |n| "Failed password for root from 192.0.2.42 port #{n + 1} ssh2" }.freeze

Contract.run do
  test "a log-only daemon detects an attack and answers the read-only commands" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3"))
    validate = fixture.validate
    raise validate.describe unless validate.exit_code == 0

    fixture.start { |status| status.fetch("unhealthy_sources").zero? }
    fixture.append(*ATTACK)
    status = fixture.wait_for("the decision from three failures") do
      current = fixture.status
      current if current.fetch("decisions_total") >= 1
    end
    answers = %w[jails list stats version config].to_h { |name| [name, fixture.query(name)] }
    jails = answers["jails"].json
    plain = fixture.command("--socket", fixture.socket_path, "--output", "plain", "status")
    banned = fixture.query("ban", "192.0.2.43", "--jail", "sshd")
    reload = fixture.query("reload", timeout_ms: 5_000)
    ok = status.fetch("protection") == "log-only" &&
         answers.values.all? { |result| result.exit_code == 0 } &&
         jails.map { |jail| jail["name"] } == ["sshd"] &&
         plain.exit_code == 0 &&
         banned.exit_code == 1 &&
         reload.exit_code == 0 && reload.json.fetch("outcome") == "noop"
    observed = "protection=#{status["protection"]} decisions=#{status["decisions_total"]} " \
               "#{answers.map { |name, result| "#{name}=#{result.exit_code}" }.join(" ")} " \
               "plain=#{plain.exit_code} ban=#{banned.exit_code} reload=#{reload.exit_code}"
    [ok, observed]
  end

  test "metrics_enabled = false binds no HTTP port and the socket still answers" do |fixture|
    port = TCPServer.open("127.0.0.1", 0) { |server| server.addr[1] }
    fixture.configure(jails: fixture.file_jail, global: "metrics_port = #{port}")
    fixture.start
    bound = begin
      TCPSocket.new("127.0.0.1", port).close
      true
    rescue Errno::ECONNREFUSED
      false
    end
    ok = !bound && fixture.query("status").exit_code == 0
    [ok, "port #{port} #{bound ? "accepted a connection" : "refused"}; status answered"]
  end
end
