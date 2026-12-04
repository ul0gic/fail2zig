# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks architecture selection before installer asset acquisition.
# Holds: No network downloads or installation writes occur in this dry-run fixture.

require "digest"
require_relative "../proof"

Proof.run "CTL-072" do
  run, = release_installer_fixture
  { "x86_64" => "x86_64-linux-musl", "aarch64" => "aarch64-linux-musl" }.each do |machine, target|
    holds "accepted: #{machine} fetches only its packaged executable" do
      result, requests, clean = run.call(machine)
      binaries = requests.grep(/\Afail2zig-v/)
      [result.success? && binaries == ["fail2zig-v0.4.12-#{target}"] && clean, "selected=#{binaries.inspect}"]
    end
  end
  holds "refused: an unsupported architecture starts acquiring files" do
    result, requests, clean = run.call("armv7l")
    [result.status.exitstatus == 1 && requests.empty? && clean, "exit=#{result.status.exitstatus}; downloads=#{requests.length}"]
  end
end
