# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks owner-only bundle creation and no-replace publication.
# Holds: Both named refusals use only paths owned by the scratch collector.

require_relative "../proof"

Proof.run "CTL-057" do
  daemon = operator_fixture(log: true)
  out = scratch_dir "reports", owner: "fail2zig", mode: 0o700
  path = "#{out}/bundle.json"
  holds "accepted: a complete named bundle is a private regular file" do
    result = operator_bundle daemon, path
    raise "collector exit #{result.status.exitstatus}" unless [0, 4].include?(result.status.exitstatus)
    stat = File.lstat(path)
    document = JSON.parse(File.read(path))
    [stat.file? && stat.uid == uid("fail2zig") && (stat.mode & 0o777) == 0o600 && document.is_a?(Hash),
     format("mode=%04o; owner=%d", stat.mode & 0o777, stat.uid)]
  end
  holds "refused: an existing bundle is replaced" do
    before = File.read(path)
    result = operator_bundle daemon, path
    [result.status.exitstatus == 1 && File.read(path) == before && Dir.children(out) == ["bundle.json"],
     "exit=#{result.status.exitstatus}; prior bytes preserved"]
  end
  holds "refused: an output symlink is followed or replaced" do
    link = "#{out}/linked.json"
    before = File.read(path)
    File.symlink path, link
    result = operator_bundle daemon, link
    [result.status.exitstatus == 1 && File.symlink?(link) && File.readlink(link) == path &&
       File.read(path) == before && Dir.children(out).sort == %w[bundle.json linked.json],
     "exit=#{result.status.exitstatus}; symlink and target preserved"]
  end
end
