#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves migration commands read a plan only from a regular file that no one but its reader or root can have written.
# Holds: The accepted case uses the same file as the refused ones, so each refusal is caused by its mode, owner or type alone.

require_relative "../proof"

Proof.run "CTL-081" do
  dir = scratch_dir "plan"
  plan = "#{dir}/plan.json"
  File.write plan, "{}\n"

  # Why: The placeholder is not a valid plan, so reaching the parser (PlanInvalid) shows the file passed the ownership check.
  holds "accepted: owner-only file reaches the parser" do
    File.chmod 0o600, plan
    result = fail2zig "migrate", "validate", "--plan", plan
    [result.status.exitstatus == 2 && result.output.include?("PlanInvalid"), "exit #{result.status.exitstatus}: #{result.first_line}"]
  end

  refuses "group-writable plan", exit_code: 2, with: "PlanFileUnsafe" do
    File.chmod 0o620, plan
    fail2zig "migrate", "validate", "--plan", plan
  end

  refuses "other-writable plan", exit_code: 2, with: "PlanFileUnsafe" do
    File.chmod 0o602, plan
    fail2zig "migrate", "validate", "--plan", plan
  end

  refuses "plan owned by another user", exit_code: 2, with: "PlanFileUnsafe" do
    File.chmod 0o600, plan
    chown "nobody", plan
    fail2zig "migrate", "validate", "--plan", plan
  ensure
    chown "root", plan
  end

  refuses "symbolic link to a plan", exit_code: 2, with: "NotRegularFile" do
    File.symlink plan, "#{dir}/link.json"
    fail2zig "migrate", "validate", "--plan", "#{dir}/link.json"
  end

  refuses "FIFO, without blocking", exit_code: 2, with: "NotRegularFile" do
    File.mkfifo "#{dir}/fifo.json"
    fail2zig "migrate", "validate", "--plan", "#{dir}/fifo.json"
  end
end
