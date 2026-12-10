# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that at the capacity line closed records are shed oldest first, before live bans or tracked failures, as bans are admitted.
# Holds: The full state belongs to the proof's private directory, and a record's end is its placed time plus end offset.

require_relative "../proof"

Proof.run "CTL-025" do
  daemon = firewall_fixture("nftables", name: "shedding")
  config = daemon.fetch(:config)
  run = File.dirname(config)
  dir = "#{run}/records"
  state = "#{dir}/fail2zig.sqlite"
  fixtures = ENV["FAIL2ZIG_UPGRADE_FIXTURES"]
  saved = File.join(fixtures, "retention-capacity.sqlite") if fixtures
  if saved && File.file?(saved)
    Dir.mkdir(dir, 0o700)
    FileUtils.cp(saved, state, preserve: true)
    FileUtils.chown("fail2zig", "fail2zig", [dir, state])
  else
    helper = ENV.fetch("FAIL2ZIG_LOAD_FIXTURE", "/usr/local/bin/f2z-load-fixture")
    # Why: Records ending 10 days ago or later are inside every allowed retention, so only room can remove them.
    require_success(command(helper, "records", dir, "fill=1", "age=10d", "match=2048", as: "fail2zig", seconds: 900),
                    "prepare closed records up to the capacity line")
  end
  File.write config, File.read(config).sub("#{run}/state.sqlite", state).sub("maxretry = 1", "maxretry = 2")
  sql = ->(query) { fixture_sql(state, query).strip }
  prepared = sql.call("SELECT count(*) FROM record;").to_i
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start at the capacity line")
  live = daemon.fetch(:live)
  tracked = "192.0.2.25"
  banned = "192.0.2.26"
  firewall_failures live, [tracked]

  holds "accepted: at the capacity line a new detection ban is admitted and confirmed while records are shed" do
    firewall_failures live, [banned, banned]
    wait_until(60, "the new ban confirmed") { firewall_peers(daemon) == [banned] && firewall_owners_match?(daemon, [banned]) }
    records = nil
    wait_until(120, "the held retention reported") do
      records = firewall_status(daemon).fetch("records")
      records.fetch("retention_held_s") < records.fetch("retention_asked_s")
    end
    left = sql.call("SELECT count(*) FROM record;").to_i
    [left < prepared, "records #{prepared} -> #{left}; status records #{records.inspect}"]
  end

  holds "refused: a newer record is shed while an older one is kept, or matched text outlives its record" do
    through = sql.call("SELECT max(shed_through_us) FROM retention_policy;")
    older = sql.call("SELECT count(*) FROM record WHERE placed_us + end_s * 1000000 < #{through.to_i};")
    orphans = sql.call("SELECT count(*) FROM cause_detail WHERE id NOT IN (SELECT id FROM record) AND id NOT IN (SELECT id FROM placement);")
    [through.to_i.positive? && older == "0" && orphans == "0",
     "shed through #{through}; records ending earlier still held: #{older}; matched text without a row: #{orphans}"]
  end

  holds "refused: shedding takes a live ban or a tracked address's failure count while records remain" do
    firewall_failures live, [tracked]
    wait_until(15, "the tracked address's second failure to ban") { firewall_peers(daemon) == [tracked, banned].sort }
    remaining = sql.call("SELECT count(*) FROM record;").to_i
    [remaining.positive? && firewall_owners_match?(daemon, [tracked, banned].sort),
     "#{remaining} records still held; the live ban and the tracked address's first failure kept"]
  end
end
