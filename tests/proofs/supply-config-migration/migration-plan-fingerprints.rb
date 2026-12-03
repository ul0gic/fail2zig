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
  holds "accepted: a plan matching the source configuration validates" do
    require_success(fail2zig("migrate", "plan", "--source-dir", source, "--out", output,
                             "--continuity", "reset-replay", "--replay-window", "60"), "prepare migration plan")
    accepts_result = validate.call
    [accepts_result.success? && File.file?(output), "matching source and plan validate"]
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
end
