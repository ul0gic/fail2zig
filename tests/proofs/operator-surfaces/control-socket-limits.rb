# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks slot reservation, the busy reply, frame admission and connection deadlines on an isolated control socket.
# Holds: All clients use a scratch daemon, and its synthetic history and firewall stay in a private namespace.

require "timeout"
require_relative "../proof"

Proof.run "CTL-049" do
  daemon = firewall_fixture("nftables")
  config = daemon.fetch(:config)
  socket = "#{File.dirname(config)}/fail2zig.sock"
  FileUtils.chown "fail2zig", "fail2zig", File.dirname(socket)
  rules = "#{scratch_dir('rules')}/login.json"
  File.write rules, JSON.generate(id: "login", source: "app", format: "json", subject: "peer",
                                 conditions: [{ field: "event", text: "login_failed" }])
  text = File.read(config).sub("[global]\n", "[global]\nhistory_max_matches = 1\n")
  text = text.sub("[jails.live]\nfilter = \"sshd\"", "[jails.live]\nfilter = \"app\"\nrule_files = [\"#{rules}\"]")
  File.write config, text
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start socket limits fixture")

  time = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  frame = lambda do |connection|
    header = connection.read(4)
    raise "missing frame length" unless header && header.bytesize == 4

    length = header.unpack1("V")
    raise "invalid fixture frame length #{length}" unless length.between?(1, 1_048_576)

    body = connection.read(length)
    raise "incomplete fixture frame" unless body && body.bytesize == length

    header + body
  end
  busy = lambda do |result|
    result.status.exitstatus == 3 && result.first_line == "error: Daemon busy: all control connections in use; retry."
  end

  holds "refused: service-group peers take the eighth slot or a full socket omits its busy reply" do
    dir = scratch_dir "monitors", owner: "nobody", mode: 0o700
    ready = "#{dir}/ready"
    monitor_group = Etc.getgrnam("fail2zig").gid
    holder = background "setpriv", "--reuid=#{uid('nobody')}", "--regid=#{monitor_group}", "--clear-groups",
                        "ruby", "-rsocket", "-e", <<~'RUBY', socket, ready
      peers = Array.new(7) { UNIXSocket.new(ARGV[0]) }
      File.write(ARGV[1], peers.length.to_s)
      sleep 30
    RUBY
    wait_until(5, "seven service-group connections") { File.file?(ready) }
    monitor = fail2zig "--socket", socket, "status", as: "nobody", group: "fail2zig"
    root = fail2zig "--socket", socket, "status"
    owner = fail2zig "--socket", socket, "status", as: "fail2zig"
    code, closed = UNIXSocket.open(socket) do
      UNIXSocket.open(socket) do |overflow|
        reply = Timeout.timeout(4) { frame.call(overflow) }
        [reply.byteslice(5, 2).unpack1("v"), Timeout.timeout(4) { overflow.read(1).nil? }]
      end
    end
    [File.read(ready) == "7" && busy.call(monitor) && root.success? && owner.success? && code == 429 && closed,
     "monitor exit=#{monitor.status.exitstatus}; root exit=#{root.status.exitstatus}; daemon UID exit=#{owner.status.exitstatus}; " \
     "all eight occupied: code=#{code}, closed=#{closed}"]
  ensure
    if holder
      Process.kill("TERM", holder)
      Process.wait(holder)
    end
  end

  holds "refused: an announced frame exceeds one MiB" do
    UNIXSocket.open(socket) do |connection|
      connection.write([1_048_577].pack("V"))
      closed = Timeout.timeout(4) { connection.read(1).nil? }
      [closed && fail2zig("--socket", socket, "status").success?, "closed without a reply=#{closed}; daemon still answers"]
    end
  end

  [["an unfinished frame", 5, "\x00"], ["an idle connection", 30, nil]].each do |label, limit, first_byte|
    holds "refused: #{label} keeps its slot past the deadline" do
      UNIXSocket.open(socket) do |connection|
        started = time.call
        connection.write(first_byte) if first_byte
        wait_until(limit + 3, "#{label} to close") { IO.select([connection], nil, nil, 0) }
        seconds = time.call - started
        closed = connection.read(1).nil?
        # Why: The documented one-second sweep and 200 ms proof poll can both occur after the deadline.
        [closed && seconds.between?(limit, limit + 1.25), format("closed=%s after %.2f s; deadline=%d s", closed, seconds, limit)]
      end
    end
  end

  holds "refused: an unread reply keeps its slot past the drain deadline" do
    peers = (1..128).map { |number| "198.51.100.#{number}" }
    records = peers.map do |peer|
      prefix = JSON.generate(event: "login_failed", peer: peer).delete_suffix("}")
      prefix.ljust(2046, "\t") + "}\n"
    end
    File.write daemon.fetch(:live), records.join, mode: "a"
    wait_until(30, "the synthetic bans to be confirmed") { firewall_status(daemon).fetch("total_bans") == records.length }
    # Why: The CLI reference limits history to closed records, so live bans leave the reply too small to block.
    peers.each do |peer|
      require_success(daemon.fetch(:client).call("unban", peer, "--jail", "live"), "close the fixture ban for #{peer}")
    end

    path = "#{scratch_dir('capture')}/control.sock"
    request = nil
    complete_length = nil
    UNIXServer.open(path) do |capture|
      client = Thread.new do
        fail2zig "--socket", path, "history", "--jail", "live", "--limit", records.length.to_s, "--details", "--output", "json"
      end
      Timeout.timeout(8) do
        caller = capture.accept
        begin
          request = frame.call(caller)
          UNIXSocket.open(socket) do |connection|
            connection.write(request)
            complete = frame.call(connection)
            complete_length = complete.bytesize - 4
            caller.write(complete)
          end
        ensure
          caller.close
        end
      end
      history = proof_json(client.value, "read complete history reply through capture socket")
      raise "incomplete history fixture" unless history.fetch("items").length == peers.length
    end

    UNIXSocket.open(socket) do |connection|
      started = time.call
      connection.write(request)
      wait_until(8, "the documented reply drain warning") do
        logs = require_success(command("journalctl", "-u", daemon.fetch(:unit), "--no-pager", "-o", "cat"), "read drain warning")
        logs.include?("did not drain response within 5000 ms; closing")
      end
      seconds = time.call - started
      partial = Timeout.timeout(3) { connection.read }
      declared = partial.byteslice(0, 4)&.unpack1("V")
      truncated = declared && partial.bytesize - 4 < declared && declared == complete_length
      [truncated && seconds.between?(5.0, 6.5),
       format("closed after %.2f s; received %d of %d reply bytes", seconds, partial.bytesize - 4, complete_length)]
    end
  end
end
