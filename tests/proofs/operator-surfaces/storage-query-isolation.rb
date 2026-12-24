#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that a query blocked in SQLite stops neither the event loop nor a shutdown, and that its reply reaches no other client.
# Holds: The locked-database cases need no reader thread, so a build that answers queries on its event loop can run and fail them.

require "socket"
require "timeout"
require_relative "../proof"

Proof.run "CTL-114" do
  # Why: A transient unit can disappear before a post-stop query reads its main process exit.
  daemon = firewall_fixture("nftables", extra: ['ExecStopPost=/usr/bin/echo proof-exit ${SERVICE_RESULT} ${EXIT_CODE} ${EXIT_STATUS}'])
  dir = File.dirname(daemon.fetch(:config))
  FileUtils.chown "fail2zig", "fail2zig", dir
  socket = "#{dir}/fail2zig.sock"
  state = "#{dir}/state.sqlite"
  client = daemon.fetch(:client)
  time = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  timed = lambda do |&body|
    began = time.call
    [body.call, time.call - began]
  end
  main_pid = ->(unit) { require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read main pid").strip }
  launch = lambda do |unit|
    require_success(daemon.fetch(:launch).call(unit), "start isolated daemon")
    wait_until(15, "healthy storage") { firewall_status(daemon).fetch("storage") == "healthy" }
  end
  reader_of = lambda do |unit|
    main = main_pid.call(unit)
    Dir.children("/proc/#{main}/task").find { |id| File.read("/proc/#{main}/task/#{id}/comm").strip == "f2z-reader" } or raise "no query reader thread"
  end
  open_query = lambda do |kind, **fields|
    body = JSON.generate({ schema_version: 1, kind: kind }.merge(fields))
    frame = [7, body.bytesize].pack("CV") + body
    UNIXSocket.new(socket).tap { |connection| connection.write([frame.bytesize].pack("V") + frame) }
  end
  reply = lambda do |connection, seconds = 30|
    Timeout.timeout(seconds) do
      raw = connection.read(connection.read(4).unpack1("V"))
      raw.getbyte(0).zero? ? JSON.parse(raw.byteslice(5..)) : { "error" => raw.byteslice(1, 2).unpack1("v") }
    end
  end
  # Does:  Runs the block with the credentials of a local group member, which the daemon takes from a connection made inside it.
  as_member = lambda do |&body|
    Process::Sys.setegid(Etc.getgrnam("fail2zig").gid)
    Process::Sys.seteuid(uid("nobody"))
    body.call
  ensure
    Process::Sys.seteuid(0)
    Process::Sys.setegid(0)
  end
  peer = 130
  # Does:  Bans one more peer and waits until the kernel holds it, which also makes the reader's cached pages stale.
  detect = lambda do
    address = "192.0.2.#{peer += 1}"
    firewall_failures daemon.fetch(:live), [address]
    wait_until(8, "the ban of #{address}") { firewall_peers(daemon).include?(address) }
    address
  end
  # Does:  Asks about a peer banned just now while the reader's file calls are delayed, and hands over the connection and the peer.
  hold_query = lambda do |reader, delay, &body|
    address = detect.call
    # Why: strace delays only the calls of the thread it traces (strace(1) inject delay_enter), so the worker keeps its storage.
    trace = background "strace", "-p", reader, "-qq", "-o", "/dev/null", "-e", "trace=pread64,fcntl", "-e", "inject=#{delay}"
    wait_until(5, "the reader delay to attach") { File.read("/proc/#{reader}/status").include?("TracerPid:\t#{trace}\n") }
    query = open_query.call("lookup", address: address)
    sleep 0.4
    body.call query, address
  ensure
    if trace
      Process.kill("TERM", trace)
      Process.wait(trace)
    end
  end
  held = ->(connection) { connection.wait_readable(0).nil? }
  # Does:  Stops a daemon and returns the seconds it took, its exit line, whether its socket is left and whether it logged the ended query.
  stop = lambda do |unit|
    _, took = timed.call { require_success(command("systemctl", "stop", unit, seconds: 60), "stop isolated daemon") }
    lines = []
    wait_until(5, "the main process exit") { (lines = journal(unit).lines(chomp: true)).any? { |line| line.start_with?("proof-exit ") } }
    [took, lines.grep(/^proof-exit /), File.exist?(socket), lines.grep(/stop ended a storage query that had not finished/).size]
  end

  first = daemon.fetch(:unit)
  second = "#{daemon.fetch(:unit_prefix)}-second.service"
  launch.call first
  2.times { detect.call }
  bans = firewall_peers(daemon)
  role = reply.call(as_member.call { open_query.call("history") })["error"]
  locked = {}
  with_storage_locked(state) do
    wait_until(20, "the reported storage failure") { firewall_status(daemon).fetch("storage") != "healthy" }
    waiting = Array.new(2) { as_member.call { open_query.call("ignore") } }
    unanswered = -> { waiting.count { |connection| held.call(connection) } }
    sleep 0.5
    locked[:before] = unanswered.call
    asks = {
      health: -> { reply.call(open_query.call("health"), 60) },
      withdraw: -> { netns_command(daemon, executable, "--socket", socket, "--output", "json", "firewall", "withdraw", seconds: 60) }
    }
    # Why: Both requests start together, so a build that makes them wait for the queries shows it for each one.
    threads = asks.transform_values { |ask| Thread.new { [*timed.call(&ask), unanswered.call] } }
    locked.merge!(threads.transform_values(&:value))
    locked[:kernel] = firewall_peers(daemon)
    late = open_query.call("history", limit: 256)
    sleep 0.3
    locked[:late] = held.call(late)
    locked[:stop] = stop.call(first)
  end

  holds "accepted: health answers and a firewall withdrawal is applied while two group members' queries wait for a locked database" do
    health, health_s, health_waiting = locked[:health]
    withdraw, withdraw_s, withdraw_waiting = locked[:withdraw]
    outcome = withdraw.output[/"outcome":"(\w+)"/, 1]
    [role == 403 && locked[:before] == 2 && health["ready"] == false && health_s < 1 && health_waiting == 2 &&
     withdraw.success? && outcome == "applied" && withdraw_s < 5 && withdraw_waiting == 2 && bans.size == 2 && locked[:kernel].empty?,
     format("member refused history=%s; queries waiting: %d at first, %d when health answered after %.2f s, %d when the withdrawal ended after %.2f s; " \
            "outcome %s; kernel peers %d, then %d", role, locked[:before], health_waiting, health_s, withdraw_waiting, withdraw_s, outcome.inspect,
            bans.size, locked[:kernel].size)]
  end

  launch.call second

  holds "refused: a stop outlives a query inside SQLite's lock wait, or leaves the socket or the state damaged" do
    took, exit_line, left, ended = locked[:stop]
    sound = fixture_sql(state, "PRAGMA integrity_check;").strip
    wait_until(12, "the bans after the restart") { firewall_peers(daemon) == bans }
    [locked[:late] && took < 5 && exit_line == ["proof-exit success exited 0"] && !left && ended == 1 && sound == "ok",
     format("query waiting=%s; stopped in %.2f s; %s; socket left=%s; ended queries logged=%d; integrity %s; %d bans back",
            locked[:late], took, exit_line.inspect, left, ended, sound, bans.size)]
  end

  holds "accepted: health, status, a command and a detected ban are served while a storage query is held and the worker is healthy" do
    hold_query.call(reader_of.call(second), "pread64:delay_enter=8s:when=1") do |query, asked|
      health, health_s = timed.call { query_request(daemon, "health") }
      status, status_s = timed.call { client.call("status") }
      ban, ban_s = timed.call { client.call("ban", "192.0.2.120", "--jail", "live") }
      detected, detect_s = timed.call { detect.call }
      still = held.call(query)
      kernel = firewall_peers(daemon)
      page = JSON.generate(reply.call(query))
      [health.code.zero? && status.success? && ban.success? && [health_s, status_s].max < 1 && ban_s < 3 && detect_s < 3 && still &&
       kernel.include?("192.0.2.120") && kernel.include?(detected) && page.include?('"kind":"lookup"') && page.include?(asked),
       format("health %.2f s, status %.2f s, command %.2f s, detected ban %.2f s; query still held=%s, then answered for %s=%s",
              health_s, status_s, ban_s, detect_s, still, asked, page.include?(asked))]
    end
  end

  holds "refused: the reply of a client that left reaches the next client of its connection slot" do
    hold_query.call(reader_of.call(second), "pread64:delay_enter=3s:when=1") do |gone, asked|
      gone.close
      sleep 0.2
      following = open_query.call("lookup", address: "192.0.2.120")
      waited = held.call(following)
      page = JSON.generate(reply.call(following))
      extra = !following.wait_readable(0.5).nil?
      own, foreign = page.include?("192.0.2.120"), page.include?(asked)
      [waited && own && !foreign && !extra,
       "the next client waited=#{waited}; its reply names 192.0.2.120=#{own} and #{asked}=#{foreign}; another reply followed=#{extra}"]
    end
  end

  holds "refused: a stop that waits for a held storage query" do
    # Why: strace keeps a thread stopped until its delay ends, even when the process exits, so each call gets a short one.
    hold_query.call(reader_of.call(second), "pread64,fcntl:delay_enter=1s") do |query, _|
      still = held.call(query)
      took, exit_line, left, ended = stop.call(second)
      [still && took < 5 && exit_line == ["proof-exit success exited 0"] && !left && ended == 1,
       format("stopped in %.2f s; %s; socket left=%s; ended queries logged=%d", took, exit_line.inspect, left, ended)]
    end
  end
end
