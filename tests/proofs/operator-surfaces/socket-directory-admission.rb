# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks denial of daemon service for untrusted socket parents and recovery after restoring them.
# Holds: The socket and both transient identities belong to a scratch fixture.

require_relative "../proof"

Proof.run "CTL-118" do
  daemon = firewall_fixture("nftables")
  dir = scratch_dir "socket", owner: "fail2zig", mode: 0o750
  path = "#{dir}/control.sock"
  config = daemon.fetch(:config)
  File.write config, File.read(config).sub(/^socket_path = .+$/, %Q(socket_path = "#{path}"))
  [
    ["world-open", 0o777, uid("fail2zig")],
    ["foreign-owned", 0o750, uid("nobody")]
  ].each do |name, mode, owner|
    holds "refused: the daemon serves in a #{name} socket directory" do
      File.chown owner, nil, dir
      File.chmod mode, dir
      unit = "#{daemon.fetch(:unit_prefix)}-#{name}.service"
      start = daemon.fetch(:launch).call(unit)
      refused, code = fixture_refused_exit(unit, start)
      outsider = fail2zig "--socket", path, "status", as: "nobody"
      log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read socket refusal journal")
      named = log.lines.any? { |line| line.include?(path) } && log.include?("refusing to start")
      [refused && outsider.status.exitstatus == 3 && !File.socket?(path) && named,
       "daemon exit=#{code}; outsider exit=#{outsider.status.exitstatus}; socket absent and path diagnosed"]
    end
  end
  holds "accepted: after directory restoration the daemon serves again" do
    File.chown uid("fail2zig"), nil, dir
    File.chmod 0o750, dir
    require_success(daemon.fetch(:launch).call("#{daemon.fetch(:unit_prefix)}-restored.service"), "start with safe socket parent")
    reply = proof_json(fail2zig("--socket", path, "--output", "json", "status"), "query restored socket")
    [File.socket?(path) && reply.fetch("storage") == "healthy", "restored socket answers"]
  end
end
