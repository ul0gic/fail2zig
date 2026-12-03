# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks source configuration fingerprint validation before migration.
# Holds: A source layout is built from synthetic configuration and fixture-owned paths.

require "digest"
require_relative "../proof"

Proof.run "CTL-078" do
  source = scratch_dir "source"
  filter_dir = "#{source}/filter.d"
  Dir.mkdir filter_dir
  output = "#{scratch_dir('plan')}/plan.json"
  log = "#{source}/auth.log"
  File.write log, ""
  File.write "#{source}/jail.conf", <<~INI
    [sshd]
    enabled = true
    backend = polling
    filter = sshd
    logpath = #{log}
    banaction = nftables-multiport
  INI
  validate = -> { fail2zig "migrate", "validate", "--plan", output, "--source-dir", source }
  holds "accepted: inspecting a supported source succeeds repeatedly without touching its files" do
    paths = Dir.glob("#{source}/**/*").select { |path| File.file?(path) }.sort
    before = paths.map { |path| Digest::SHA256.file(path).hexdigest }
    inspect_source = -> { fail2zig "migrate", "inspect", "--source-dir", source, "--output", "json" }
    first = proof_json(inspect_source.call, "inspect supported source")
    second = proof_json(inspect_source.call, "repeat source inspection")
    after = Dir.glob("#{source}/**/*").select { |path| File.file?(path) }.sort
    [first.is_a?(Hash) && second.is_a?(Hash) && after == paths && paths.map { |path| Digest::SHA256.file(path).hexdigest } == before,
     "two successful JSON inspections; source files and hashes preserved"]
  end

  holds "refused: inspect accepts incomplete command arguments" do
    result = fail2zig "migrate", "inspect"
    [result.status.exitstatus == 2, "inspect without a source option exited #{result.status.exitstatus}"]
  end

  holds "accepted: a plan matching the source configuration validates" do
    require_success(fail2zig("migrate", "plan", "--source-dir", source, "--out", output,
                             "--continuity", "reset-replay", "--replay-window", "60"), "prepare migration plan")
    accepts_result = validate.call
    [accepts_result.success? && File.file?(output), "matching source and plan validate"]
  end

  holds "refused: a reset-replay plan without a replay window passes validation" do
    blocked_plan = File.join(File.dirname(output), "blocked.json")
    plan = fail2zig "migrate", "plan", "--source-dir", source, "--out", blocked_plan, "--continuity", "reset-replay"
    before = Digest::SHA256.file(blocked_plan).hexdigest
    result = fail2zig "migrate", "validate", "--plan", blocked_plan, "--source-dir", source
    blocker = [plan.output, File.read(blocked_plan)].any? { |value| value.include?("replay-window-missing") }
    [plan.status.exitstatus == 1 && blocker && result.status.exitstatus == 1 && Digest::SHA256.file(blocked_plan).hexdigest == before,
     "plan exit=#{plan.status.exitstatus}; missing-window blocker=#{blocker}; validate exit=#{result.status.exitstatus}"]
  end
  holds "refused: a covered filter added after planning is accepted" do
    before = Digest::SHA256.file(output).hexdigest
    File.write "#{filter_dir}/sshd.local", "[Definition]\nfailregex = ^Fixed fixture from <HOST>$\n"
    result = validate.call
    [result.status.exitstatus == 1 && Digest::SHA256.file(output).hexdigest == before,
     "exit=#{result.status.exitstatus}; plan checksum preserved"]
  ensure
    File.unlink "#{filter_dir}/sshd.local" if File.exist?("#{filter_dir}/sshd.local")
  end
  holds "refused: changed plan content retains the original fingerprint" do
    require_success(validate.call, "validate original plan after restoring source")
    original = File.read(output)
    tampered = JSON.parse(original)
    tampered["replay_window_s"] = 61
    File.write output, JSON.generate(tampered)
    before = Digest::SHA256.file(output).hexdigest
    result = validate.call
    [result.status.exitstatus == 2 && Digest::SHA256.file(output).hexdigest == before,
     "exit=#{result.status.exitstatus}; changed plan was not rewritten"]
  ensure
    File.write output, original if original
  end

  holds "accepted: an offline resume reuses its stage and rejects a different plan" do
    fixture = migration_run_fixture(name: "plan-binding")
    invoke = fixture.fetch(:invoke)
    initial = invoke.call("cutover")
    report = initial.output.lines.find { |line| line.start_with?("{") }
    run = JSON.parse(report).fetch("run_id")
    raise "cutover did not stage offline" unless initial.status.exitstatus == 3 && run.match?(/\A[0-9a-f]{64}\z/)

    recovery = File.join(fixture.fetch(:paths), "recovery-point-#{run[0, 16]}.sqlite3")
    snapshot = lambda do
      stat = File.stat(recovery)
      [stat.ino, stat.mtime, Digest::SHA256.file(recovery).hexdigest]
    end
    before = snapshot.call
    resumed = invoke.call("cutover", "--run-id", run)
    another = File.join(fixture.fetch(:paths), "other-plan.json")
    require_success(fixture.fetch(:migrate).call("plan", "--source-dir", fixture.fetch(:paths), "--source-db", fixture.fetch(:source),
                  "--staging-dir", fixture.fetch(:paths), "--out", another, "--continuity", "reset-replay", "--replay-window", "90"),
                    "prepare a different plan for the same source")
    raise "alternate plan is identical" if Digest::SHA256.file(another).hexdigest == Digest::SHA256.file(fixture.fetch(:plan)).hexdigest

    other = fixture.fetch(:migrate).call("status", "--plan", another, "--state-file", fixture.fetch(:destination),
                 "--staging-dir", fixture.fetch(:paths), "--backend", "nftables", "--run-id", run)
    [resumed.status.exitstatus == 3 && other.status.exitstatus == 1 && snapshot.call == before &&
       firewall_peers(fixture.fetch(:daemon)).empty?,
     "resume=#{resumed.status.exitstatus}; other plan=#{other.status.exitstatus}; original recovery point and empty kernel retained"]
  end
end
