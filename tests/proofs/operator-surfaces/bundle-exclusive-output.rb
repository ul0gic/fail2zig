# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks owner-only creation and no-replace publication of the support bundle, the ban export and the list export.
# Holds: Every refusal uses only paths owned by the scratch collector, and a refused or failed write leaves no file.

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

  client = daemon.fetch(:client)
  require_success(client.call("ban", "192.0.2.57", "--jail", "live", "--force"), "place the open ban the export carries")
  require_success(client.call("ban", "192.0.2.58", "--jail", "live", "--force"), "place the ban the export carries closed")
  require_success(client.call("unban", "192.0.2.58"), "close that ban")
  listed = %w[203.0.113.90 2001:db8:f::9 198.51.100.96/27]
  load_list(daemon, "exported", listed)
  # Why: umask 022 would leave a file created with the default mode readable by everyone, so a 0600 file shows the mode is set explicitly.
  as_service = lambda do |*args|
    command "sh", "-c", 'umask 022; exec "$@"', "sh", executable, "--socket", daemon.fetch(:socket), *args, as: "fail2zig"
  end
  exports = {
    "export" => { out: "#{out}/records.jsonl", args: ["export", "--out"], absent: ["export", "--since", "2031-01-02", "--until", "2031-01-01", "--out"] },
    "blocklist export" => { out: "#{out}/exported.txt", args: ["blocklist", "export", "exported", "--out"], absent: ["blocklist", "export", "nosuch", "--out"] }
  }
  exports.each do |kind, set|
    path = set.fetch(:out)
    holds "accepted: #{kind} writes a private regular file that ends with its end line" do
      result = as_service.call(*set.fetch(:args), path)
      stat = File.lstat(path)
      lines = File.readlines(path, chomp: true)
      complete = if kind == "export"
                   rows = lines.map { |line| JSON.parse(line) }
                   rows.first["type"] == "header" && rows.last == { "type" => "end", "records" => rows.count { |row| row["type"] == "record" } } &&
                     rows.count { |row| row["type"] == "record" } >= 2
                 else
                   lines.first == "# fail2zig blocklist exported" && lines[1].match?(/\A# 3 entries, loaded \S+, sha256 \h{64}\z/) &&
                     lines[2...-1] == list_order(listed) && lines.last == "# end 3"
                 end
      [result.status.exitstatus.zero? && stat.file? && stat.uid == uid("fail2zig") && (stat.mode & 0o777) == 0o600 && complete,
       format("exit %<code>d; mode=%<mode>04o; owner=%<owner>d; header and end line complete=%<done>s", code: result.status.exitstatus, mode: stat.mode & 0o777, owner: stat.uid, done: complete)]
    end
    holds "refused: #{kind} replaces an existing file" do
      before = File.read(path)
      children = Dir.children(out).sort
      result = as_service.call(*set.fetch(:args), path)
      [result.status.exitstatus == 1 && result.output.include?("exists; export never replaces a file") && File.read(path) == before && Dir.children(out).sort == children,
       "exit #{result.status.exitstatus}: #{result.first_line}; prior bytes preserved=#{File.read(path) == before}"]
    end
    holds "refused: #{kind} follows or replaces an output symlink" do
      link = "#{out}/#{kind.tr(' ', '-')}.link"
      File.symlink path, link
      before = File.read(path)
      result = as_service.call(*set.fetch(:args), link)
      [result.status.exitstatus == 1 && File.symlink?(link) && File.readlink(link) == path && File.read(path) == before,
       "exit #{result.status.exitstatus}; symlink and target preserved"]
    end
    holds "refused: a failed #{kind} leaves no file and no temporary file" do
      target = "#{out}/failed-#{kind.tr(' ', '-')}.out"
      children = Dir.children(out).sort
      result = as_service.call(*set.fetch(:absent), target)
      [!result.success? && !File.exist?(target) && Dir.children(out).sort == children, "exit #{result.status.exitstatus}: #{result.first_line}; folder unchanged=#{Dir.children(out).sort == children}"]
    end
  end
  holds "refused: an export asked of a daemon that is not there leaves no file" do
    target = "#{out}/lost.jsonl"
    children = Dir.children(out).sort
    result = command "sh", "-c", 'umask 022; exec "$@"', "sh", executable, "--socket", "#{out}/no-such.sock", "export", "--out", target, as: "fail2zig"
    [!result.success? && !File.exist?(target) && Dir.children(out).sort == children, "exit #{result.status.exitstatus}: #{result.first_line}"]
  end
end
