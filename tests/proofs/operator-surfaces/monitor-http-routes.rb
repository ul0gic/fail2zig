# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the read-only HTTP routes and their redacted status projection.
# Holds: Traffic stays inside the proof daemon's private network namespace.

require_relative "../proof"

Proof.run "CTL-051" do
  daemon = operator_fixture(metrics: true, missing: true)
  {
    "metrics" => ["GET", "/metrics", 200],
    "health" => ["GET", "/api/health", 200],
    "redacted status" => ["GET", "/api/status", 200],
    "ban list" => ["GET", "/api/bans", 403],
    "unknown route" => ["GET", "/not-a-route", 404],
    "non-GET request" => ["POST", "/api/status", 405]
  }.each do |label, (method, path, status)|
    prefix = status == 200 ? "accepted" : "refused"
    holds "#{prefix}: #{label}" do
      response = require_success(daemon.fetch(:kernel).call("curl", "-sS", "-X", method, "-w", "\n%{http_code}",
                                 "http://127.0.0.1:9100#{path}"), "isolated HTTP request")
      body, _, code = response.rpartition("\n")
      correct = Integer(code) == status
      if path == "/api/status" && method == "GET"
        private_path = daemon.fetch(:short)
        admin = firewall_status(daemon)
        redacted = JSON.parse(body)
        correct &&= JSON.generate(admin).include?(private_path) && !body.include?(private_path) &&
                    redacted.fetch("generation") == admin.fetch("generation")
      elsif path == "/api/health"
        correct &&= JSON.parse(body).fetch("ready")
      end
      [correct, "HTTP #{code}"]
    end
  end
end
