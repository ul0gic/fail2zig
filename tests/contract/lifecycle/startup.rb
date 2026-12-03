# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks a refused start and its repair, the startup progress sent to the service manager, and admission of an SSH journal jail.
# Holds: A refused start is observed through its exit class, its log line and the absence of READY=1, never through state internals.

require_relative "../contract"

Contract.run do
  test "an unwritable state directory refuses start with exit 1 and its log line, then starts after repair" do |fixture|
    state_dir = File.join(fixture.root, "state")
    Dir.mkdir(state_dir, 0o700)
    log_target = File.join(fixture.root, "daemon.log")
    fixture.configure(jails: fixture.file_jail, global: %(log_target = "#{log_target}"),
                      state: File.join(state_dir, "state.db"))
    File.chmod(0o500, state_dir)
    env = fixture.notify_socket
    refused = fixture.refused_start(env: env)
    log = File.exist?(log_target) ? File.read(log_target) : ""
    ready_sent = fixture.notify_messages.any? { |message| message.lines.include?("READY=1\n") }
    File.chmod(0o700, state_dir)
    fixture.start
    ok = refused.exit_code == 1 && log.include?("native: startup failed:") && log.include?("refusing to start") && !ready_sent
    [ok, "refused exit #{refused.exit_code.inspect}; log line #{log.include?("native: startup failed:") ? "written" : "missing"}; " \
         "READY=1 #{ready_sent ? "sent" : "not sent"}; started after repair"]
  end

  test "startup extends the start timeout with its phase before sending READY=1 once" do |fixture|
    fixture.configure(jails: fixture.file_jail)
    env = fixture.notify_socket
    fixture.start(env: env)
    seen = []
    messages = fixture.wait_for("READY=1 on the notification socket") do
      seen.concat(fixture.notify_messages)
      seen if seen.any? { |message| message.lines.include?("READY=1\n") }
    end
    sleep 1
    messages = seen.concat(fixture.notify_messages)
    ready_at = messages.index { |message| message.lines.include?("READY=1\n") }
    before = messages[0...ready_at]
    extensions = before.select { |message| message.start_with?("EXTEND_TIMEOUT_USEC=") }
    bounded = extensions.all? { |message| message[/\AEXTEND_TIMEOUT_USEC=(\d+)/, 1].to_i.between?(1, 30_000_000) }
    first_phase = extensions.first.to_s[/^STATUS=(\S+)/, 1]
    ready_count = messages.count { |message| message.lines.include?("READY=1\n") }
    ok = !extensions.empty? && bounded && first_phase == "admission" && ready_count == 1
    [ok, "#{extensions.length} extensions, bounded=#{bounded}, first phase #{first_phase.inspect}, READY=1 x#{ready_count}"]
  end

  [["omitted", ""], ["explicit", %(source = "journald")]].each do |label, source|
    test "an SSH journal jail with the source #{label} passes admission and starts" do |fixture|
      fixture.configure(jails: "[jails.sshd]\nfilter = \"sshd\"\n#{source}\n")
      # Why: Admission is the documented property; whether this user may read the journal decides only source health.
      fixture.start(healthy: false)
      jails = fixture.query("jails").json.map { |jail| jail["name"] }
      [jails == ["sshd"], "started; jails #{jails.inspect}"]
    end
  end
end
