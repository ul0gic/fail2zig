# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks release manifest verification against independently hashed fixture assets.
# Holds: The installer runs in dry-run mode with a local download fixture and scratch destination paths.

require "digest"
require_relative "../proof"

Proof.run "CTL-069" do
  run, assets, manifest = release_installer_fixture
  asset = "fail2zig.service"
  holds "accepted: matching staged payloads pass manifest verification" do
    result, requests, clean = run.call("x86_64")
    [result.success? && requests.include?(asset) && clean, "matching release verified; no writes to destination"]
  end
  holds "refused: a staged component has a different digest" do
    path = "#{assets}/#{asset}"
    original = File.binread(path)
    File.binwrite(path, original + "changed bytes\n")
    result, requests, clean = run.call("x86_64")
    [result.status.exitstatus == 1 && requests.last == asset && clean, "exit=#{result.status.exitstatus}; changed asset stopped acquisition"]
  ensure
    File.binwrite(path, original) if original
  end
  %w[missing duplicate].each do |mode|
    holds "refused: manifest has a #{mode} entry for the staged asset" do
      entries = manifest.lines.select { |line| line.end_with?("  #{asset}\n") }
      altered = mode == "missing" ? manifest.lines.reject { |line| entries.include?(line) }.join : manifest + entries.join
      File.write "#{assets}/SHA256SUMS", altered
      result, requests, clean = run.call("x86_64")
      [result.status.exitstatus == 1 && requests.last == asset && clean, "exit=#{result.status.exitstatus}; no destination writes"]
    end
  end
end
