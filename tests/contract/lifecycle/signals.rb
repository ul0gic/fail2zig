# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the documented signal behaviour of a running daemon: a clean stop on SIGINT and a log target reopened on SIGUSR1.
# Holds: Each case stops its own daemon and reads its notifications from a scratch socket, never from systemd.

require_relative "../contract"

Contract.run do
  test "SIGINT stops the daemon cleanly with exit 0 and reports STOPPING=1" do |fixture|
    fixture.configure(jails: fixture.file_jail)
    env = fixture.notify_socket
    fixture.start(env: env)
    result = fixture.signal_and_wait("INT")
    messages = fixture.notify_messages
    stopping = messages.any? { |message| message.lines.include?("STOPPING=1\n") }
    ok = result.exit_code == 0 && stopping
    [ok, "exit #{result.exit_code.inspect}; STOPPING=1 #{stopping ? "sent" : "missing"}"]
  end

  test "SIGUSR1 reopens a rotated log target and leaves the rotated file untouched" do |fixture|
    log_target = File.join(fixture.root, "daemon.log")
    rotated = "#{log_target}.1"
    fixture.configure(jails: fixture.file_jail, global: %(log_target = "#{log_target}"))
    fixture.start
    File.rename(log_target, rotated)
    rotated_bytes = File.size(rotated)
    fixture.signal("USR1")
    fixture.wait_for("the reopened log target") { File.file?(log_target) }
    fixture.signal("HUP")
    written = fixture.wait_for("the reload line in the reopened log target") do
      File.read(log_target).include?("native reload (SIGHUP): outcome=")
    end
    ok = written && File.size(rotated) == rotated_bytes
    [ok, "new target has the reload line; rotated file #{File.size(rotated) == rotated_bytes ? "unchanged" : "grew"}"]
  end
end
