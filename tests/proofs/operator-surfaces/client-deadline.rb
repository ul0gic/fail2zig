#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a client command ends at its timeout even when the peer keeps sending one byte a second.
# Holds: The slow peer is a scratch socket the proof owns; the installed service is never contacted.

require "socket"
require_relative "../proof"

Proof.run "CTL-108" do
  dir = scratch_dir "peer"
  path = "#{dir}/slow.sock"

  # Why: A valid frame header (size, ok tag, payload length) then one payload byte a second defeats any timeout applied per read.
  background "ruby", "-rsocket", "-e", <<~RUBY, path
    server = UNIXServer.new(ARGV[0])
    File.chmod(0o666, ARGV[0])
    loop do
      client = server.accept
      Thread.new(client) do |c|
        c.write([100, 0, 90].pack("VCV")) rescue nil
        60.times { c.write("{"); sleep 1 } rescue nil
        c.close rescue nil
      end
    end
  RUBY
  wait_until(5, "the slow peer") { File.socket?(path) }

  holds "refused: a peer dribbling one byte a second keeping a 3000 ms command open" do
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    result = command executable, "--socket", path, "--timeout", "3000", "status", seconds: 30
    took = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    [!result.success? && took < 5 && result.output.include?("did not respond within 3000ms"),
     format("exit %d after %.1f s: %s", result.status.exitstatus, took, result.first_line)]
  end
end
