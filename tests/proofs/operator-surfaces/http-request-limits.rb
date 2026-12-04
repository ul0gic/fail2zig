# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the documented HTTP header, retained-client and request deadline limits.
# Holds: All sockets open in an isolated network namespace and close at the end of each case.

require_relative "../proof"

Proof.run "CTL-052" do
  daemon = operator_fixture(metrics: true)
  inside = daemon.fetch(:kernel)
  holds "accepted: a complete request within the header limit is served" do
    result = inside.call "curl", "-fsS", "http://127.0.0.1:9100/api/health"
    [proof_json(result, "HTTP health").fetch("ready"), "ready response"]
  end
  holds "refused: HTTP headers beyond 8 KiB" do
    result = inside.call "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-H",
                         "X-Fixture: #{'a' * 8300}", "http://127.0.0.1:9100/api/health"
    code = Integer(require_success(result, "oversized HTTP header"))
    [code == 413, "HTTP #{code}"]
  end
  holds "refused: an incomplete HTTP header outlives the read deadline" do
    result = inside.call "ruby", "-rsocket", "-rjson", "-e", <<~'RUBY'
      socket = TCPSocket.new("127.0.0.1", 9100)
      t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      socket.write("GET /api/health HTTP/1.1\r\n")
      bytes = socket.read
      puts JSON.generate(seconds: Process.clock_gettime(Process::CLOCK_MONOTONIC) - t, bytes: bytes.bytesize)
    RUBY
    evidence = proof_json(result, "HTTP deadline")
    [evidence.fetch("bytes").zero? && evidence.fetch("seconds").between?(4.95, 6.25),
     format("closed without response after %.2f s", evidence.fetch("seconds"))]
  end
  holds "refused: a seventeenth incomplete HTTP request is retained" do
    result = inside.call "ruby", "-rsocket", "-rjson", "-e", <<~'RUBY'
      sockets = Array.new(16) do
        socket = TCPSocket.new("127.0.0.1", 9100)
        socket.write("GET /api/health HTTP/1.1\r\n")
        socket
      end
      sleep 0.2
      extra = TCPSocket.new("127.0.0.1", 9100)
      closed = IO.select([extra], nil, nil, 2) && extra.read(1).nil?
      sockets.first.write("Host: localhost\r\n\r\n")
      puts JSON.generate(extra_closed: !!closed, first_status: sockets.first.gets.to_s.split[1])
    RUBY
    evidence = proof_json(result, "HTTP concurrent client limit")
    [evidence.fetch("extra_closed") && evidence.fetch("first_status") == "200",
     "extra closed=#{evidence.fetch('extra_closed')}; first status=#{evidence.fetch('first_status')}"]
  end
end
