# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks admission at the client reply length limit and immediate refusal above it.
# Holds: The client's stand-in peer is a private scratch listener that sends only a frame length.

require "timeout"
require_relative "../proof"

Proof.run "CTL-055" do
  dir = scratch_dir "reply", mode: 0o700
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  receive = lambda do |length|
    path = "#{dir}/#{length}.sock"
    UNIXServer.open(path) do |server|
      client = Thread.new { fail2zig "--socket", path, "--timeout", "2500", "status" }
      connection = Timeout.timeout(5) { server.accept }
      begin
        Timeout.timeout(3) do
          size = connection.read(4).unpack1("V")
          raise "missing client request" unless connection.read(size)&.bytesize == size
        end
        started = clock.call
        connection.write([length].pack("V"))
        [client.value, clock.call - started]
      ensure
        connection.close
      end
    end
  end

  holds "accepted: a declared one MiB reply can wait for its body" do
    result, elapsed = receive.call(1_048_576)
    [result.status.exitstatus == 3 && result.first_line == "error: Daemon did not respond within 2500ms. Check daemon health.",
     format("exit=%s after %.2f s; %s", result.status.exitstatus, elapsed, result.first_line)]
  end

  holds "refused: a declaration over one MiB waits for its reply body" do
    result, elapsed = receive.call(1_048_577)
    [result.status.exitstatus == 3 && elapsed < 2.5 && result.first_line == "error: Malformed response from daemon (PayloadTooLarge).",
     format("exit=%s after %.2f s; %s", result.status.exitstatus, elapsed, result.first_line)]
  end
end
