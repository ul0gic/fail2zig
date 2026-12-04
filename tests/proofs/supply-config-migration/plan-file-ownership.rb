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
  accepts "owner-only file reaches the parser", with: "PlanInvalid" do
    File.chmod 0o600, plan
    fail2zig "migrate", "validate", "--plan", plan
  end

  refuses "group-writable plan", with: "PlanFileUnsafe" do
    File.chmod 0o620, plan
    fail2zig "migrate", "validate", "--plan", plan
  end

  refuses "other-writable plan", with: "PlanFileUnsafe" do
    File.chmod 0o602, plan
    fail2zig "migrate", "validate", "--plan", plan
  end

  refuses "plan owned by another user", with: "PlanFileUnsafe" do
    File.chmod 0o600, plan
    chown "nobody", plan
    fail2zig "migrate", "validate", "--plan", plan
  ensure
    chown "root", plan
  end

  refuses "symbolic link to a plan", with: "NotRegularFile" do
    File.symlink plan, "#{dir}/link.json"
    fail2zig "migrate", "validate", "--plan", "#{dir}/link.json"
  end

  refuses "FIFO, without blocking", with: "NotRegularFile" do
    File.mkfifo "#{dir}/fifo.json"
    fail2zig "migrate", "validate", "--plan", "#{dir}/fifo.json"
  end
end
