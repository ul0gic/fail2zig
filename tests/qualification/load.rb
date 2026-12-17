# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Measures steady offenders, a recurring offender and a permanent ban on nftables through a load and drain.
# Holds: Each steady offender is timed from before the log append through the first completed kernel read that includes it.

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
  sleep_until = lambda do |deadline|
    rest = deadline - clock.call
    sleep rest if rest.positive?
  end
  offender = ->(n) { "198.18.#{(n / 250) % 200}.#{n % 250 + 1}" }

  place_standing fixture, PERMANENT
  report_event("wait", name: "the load and drain phases", seconds: LOAD_SECONDS + DRAIN_SECONDS)
  expected = RATE * LOAD_SECONDS
  started = clock.call
  writer = Thread.new do
    issued = {}
    expected.times do |n|
      sleep_until.call(started + n.fdiv(RATE))
      peer = offender.call(n)
      at = clock.call
      # Why: Catch-up bursts after a slow write would hide missed input and change the workload.
      next if at >= started + (n + 1).fdiv(RATE)
      firewall_failures fixture.fetch(:live), [peer]
      issued[peer] = at
      firewall_failures fixture.fetch(:live), [HOT] if (n % (RATE * HOT_EVERY)).zero?
    end
    [issued, clock.call - started]
  end
  on_exit { writer.kill.join if writer.alive? }

  seen = {}
  permanent_lost = 0
  peak_rss = 0
  peak_state = 0
  samples = 0
  sample_until = lambda do |finish|
    while (poll = clock.call) < finish
      peers = firewall_peers(fixture)
      observed = clock.call
      peers.each { |peer| seen[peer] ||= observed }
      permanent_lost += 1 unless standing_kernel(fixture).fetch("hosts4", []).include?(PERMANENT)
      rss = Integer(File.read("/proc/#{pid}/status")[/^VmRSS:\s+(\d+)/, 1])
      wal = begin
        File.size("#{state}-wal")
      rescue Errno::ENOENT
        0
      end
      peak_rss = [peak_rss, rss].max
      peak_state = [peak_state, File.size(state) + wal].max
      samples += 1
      sleep_until.call([poll + SAMPLE_EVERY, finish].min)
    end
  end
  sample_until.call(started + LOAD_SECONDS)
  appended, elapsed = writer.value
  sample_until.call(clock.call + DRAIN_SECONDS)

  holds "refused: incomplete steady load, missing kernel observations or p95 above #{LATENCY_P95} s" do
    sorted = appended.filter_map { |peer, at| seen[peer] - at if seen.key?(peer) }.sort
    counts = format("%d/%d steady offenders appended in %.3f s, %d observed", appended.size, expected, elapsed, sorted.size)
    next [false, counts] if sorted.empty?

    p95 = sorted[(sorted.size * 0.95).ceil - 1]
    [elapsed <= LOAD_SECONDS && sorted.size == expected && p95 <= LATENCY_P95,
     format("%s; append to kernel observation p95 %.2f s, max %.2f s (%d s target cadence)", counts, p95, sorted.last, SAMPLE_EVERY)]
  end

  holds "refused: the permanent ban leaves its standing set at any sample" do
    [permanent_lost.zero?, "permanent missing from the standing host set in #{permanent_lost}/#{samples} samples"]
  end

  holds "refused: sampled RSS or state plus WAL exceeds its budget" do
    [peak_rss <= RSS_KIB && peak_state <= STATE_BYTES,
     format("sampled maxima: RSS %.1f/%d MiB, state plus WAL %.1f/%d MiB",
            peak_rss / 1024.0, RSS_KIB / 1024, peak_state / 1048576.0, STATE_BYTES / 1048576)]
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
