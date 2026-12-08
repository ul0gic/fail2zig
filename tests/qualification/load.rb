# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Measures steady offenders, a recurring offender and a permanent ban on nftables through a load and drain.
# Holds: Every verdict comes from the kernel ruleset, the client's status, list, standing and lookup, and the daemon's memory and state.

require_relative "../proofs/proof"

abort("usage: ruby load.rb [--feature]") unless ARGV.empty? || ARGV == ["--feature"]
FEATURE = ARGV == ["--feature"]
# Why: The short run spans three first-strike terms and drains for more than one while the second strike stays live.
CLOCK_RATE, LOAD_SECONDS, DRAIN_SECONDS = FEATURE ? [240, 45, 25] : [30, 600, 300]
RATE = 3
HOT_EVERY = 2
SAMPLE_EVERY = 2
# Why: These are the qualification budgets the load run has carried since it was written: 5 s p95, 150 MiB RSS and 272 MiB state.
LATENCY_P95 = 5.0
RSS_KIB = 150 * 1024
STATE_BYTES = 272 * 1024 * 1024
HOT = "198.18.250.1"
PERMANENT = "198.19.9.9"

Proof.run(FEATURE ? "feature load" : "load qualification") do
  fixture = firewall_fixture("nftables", name: "load")
  config = fixture.fetch(:config)
  require_success(fixture.fetch(:launch).call(fixture.fetch(:unit), binary: diag_executable, environment: ["F2Z_DIAG_CLOCK_RATE=#{CLOCK_RATE}"]),
                  "start load fixture")
  state = File.join(File.dirname(config), "state.sqlite")
  pid = command("systemctl", "show", fixture.fetch(:unit), "-p", "MainPID", "--value").output.strip
  clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
  offender = ->(n) { "198.18.#{(n / 250) % 200}.#{n % 250 + 1}" }

  place_standing fixture, PERMANENT
  appended = {}
  writer = Thread.new do
    started = clock.call
    n = 0
    while clock.call - started < LOAD_SECONDS
      peer = offender.call(n)
      firewall_failures fixture.fetch(:live), [peer]
      appended[peer] ||= clock.call
      firewall_failures fixture.fetch(:live), [HOT] if (n % (RATE * HOT_EVERY)).zero?
      n += 1
      sleep 1.0 / RATE
    end
  end

  seen = {}
  permanent_lost = 0
  peak_rss = 0
  peak_state = 0
  sample = lambda do
    now = clock.call
    firewall_peers(fixture).each { |peer| seen[peer] ||= now }
    permanent_lost += 1 unless standing_kernel(fixture).fetch("hosts4", []).include?(PERMANENT)
    rss = File.read("/proc/#{pid}/status")[/^VmRSS:\s+(\d+)/, 1].to_i
    size = [state, "#{state}-wal"].sum { |path| File.exist?(path) ? File.size(path) : 0 }
    peak_rss = [peak_rss, rss].max
    peak_state = [peak_state, size].max
  end
  report_event("wait", name: "the load and drain phases", seconds: LOAD_SECONDS + DRAIN_SECONDS)
  finish = clock.call + LOAD_SECONDS + DRAIN_SECONDS
  while clock.call < finish
    sample.call
    sleep SAMPLE_EVERY
  end
  writer.value

  holds "refused: an offender in the steady stream never reaches the kernel, or p95 from log line to kernel exceeds #{LATENCY_P95} s" do
    latencies = appended.map { |peer, at| seen[peer] && seen[peer] - at }
    missing = latencies.count(&:nil?)
    sorted = latencies.compact.sort
    p95 = sorted.empty? ? Float::INFINITY : sorted[(sorted.size * 0.95).ceil - 1]
    [missing.zero? && p95 <= LATENCY_P95,
     format("%d offenders, %d never seen; p95 %.2f s, max %.2f s (upper bounds, %d s sampling)",
            appended.size, missing, p95, sorted.last.to_f, SAMPLE_EVERY)]
  end

  holds "refused: the permanent ban leaves its standing set at any sample" do
    [permanent_lost.zero?, "permanent missing from the standing host set in #{permanent_lost} samples"]
  end

  holds "refused: daemon memory passes 150 MiB or the state file with its WAL passes 272 MiB" do
    [peak_rss <= RSS_KIB && peak_state <= STATE_BYTES, format("peak RSS %.1f MiB; peak state %.1f MiB", peak_rss / 1024.0, peak_state / 1048576.0)]
  end

  holds "accepted: after the drain only HOT's strike-2 ban is listed, the permanent ban is standing, and protection is healthy and fresh" do
    status = firewall_status(fixture)
    kernel = firewall_peers(fixture)
    listed = firewall_owners(fixture)
    standing = proof_json(fixture.fetch(:client).call("standing"), "read standing").fetch("items").map { |item| item.fetch("entry") }
    hot = standing_lookup(fixture, HOT)
    health = status.values_at("storage", "knowledge")
    checks = [kernel == [HOT], listed == [HOT], hot.fetch("state") == "active", hot.dig("strike", "count") == 2, standing == [PERMANENT],
              health == %w[healthy fresh], status.fetch("overdue_removals", 0).zero?]
    [checks.all?, "kernel #{kernel.first(3).inspect} (#{kernel.size}); list #{listed.size}; HOT #{hot.fetch('state')} at strike " \
                  "#{hot.dig('strike', 'count')}; standing #{standing.inspect}; #{health.join('/')}; overdue #{status['overdue_removals']}"]
  end
end
