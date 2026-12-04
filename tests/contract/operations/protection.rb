# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks how a daemon with no usable firewall reports itself under on_no_backend = "log-only" and restarts on its state.
# Holds: An enforcing jail without a usable backend is never reported as active protection.

require_relative "../contract"

ATTACK = Array.new(3) { |n| "Failed password for root from 192.0.2.42 port #{n + 1} ssh2" }.freeze

Contract.run do
  [["auto", ""], ["ipset off PATH", %(firewall = "ipset")]].each do |label, selector|
    test "an enforcing jail with no usable backend (#{label}) runs degraded with a cause under on_no_backend = log-only" do |fixture|
      fixture.configure(jails: fixture.file_jail("maxretry = 3\nenforce = true"),
                        global: %(on_no_backend = "log-only"\n#{selector}))
      env = selector.empty? ? {} : { "PATH" => fixture.root }
      fixture.start(env: env)
      fixture.append(*ATTACK)
      fixture.wait_for("the decision from three failures") { fixture.status.fetch("decisions_total") >= 1 }
      status = fixture.status
      cause = status["protection_cause"] || status["cause"]
      ok = status.fetch("protection") == "degraded" && cause.is_a?(String) && cause != "none" &&
           status.fetch("active_bans", 0).zero?
      [ok, "protection=#{status["protection"]} cause=#{cause.inspect} active_bans=#{status["active_bans"].inspect}"]
    end
  end

  test "a log-only fallback restarts on the same state" do |fixture|
    fixture.configure(jails: fixture.file_jail("maxretry = 3\nenforce = true"), global: %(on_no_backend = "log-only"))
    fixture.start
    fixture.stop
    status = fixture.start
    [status.fetch("protection") == "degraded", "second start protection=#{status["protection"]}"]
  end
end
