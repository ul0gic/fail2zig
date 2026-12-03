# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Cuts the installed baseline over to a candidate, upgrades it in place and runs a held start, then restores the baseline.
# Holds: The backup is deleted only after every restored artifact, the state tree and the nftables ruleset match the baseline.

require "digest"
require "etc"
require "fileutils"
require "open3"
require "tmpdir"

BIN = "/usr/local/bin/fail2zig"
CLIENT = "/usr/local/bin/fail2zig-client"
UNIT = "/etc/systemd/system/fail2zig.service"
CONFIG_DIR = "/etc/fail2zig"
STATE_DIR = "/var/lib/fail2zig"
STATE_FILES = %w[state.bin state.bin-wal state.bin-shm].map { |name| File.join(STATE_DIR, name) }
OPTIONAL = {
  CLIENT => "fail2zig-client",
  "/usr/local/share/man/man1/fail2zig.1" => "fail2zig.1",
  "/usr/local/share/man/man5/fail2zig.toml.5" => "fail2zig.toml.5",
  "/usr/local/share/doc/fail2zig" => "docs"
}.freeze
OWNED_TABLE = /\Ainet f2z_[0-9a-f]{24}\z/

def usage!(message)
  warn "release-gate: #{message}"
  exit 2
end

def run(*command)
  output, status = Open3.capture2e(*command)
  [status.success?, output]
end

def run!(*command)
  ok, output = run(*command)
  raise "#{command.join(' ')} failed: #{output.strip}" unless ok

  output
end

def copy(from, to) = run!("cp", "-a", from, to)
def nft_tables = run!("nft", "list", "tables").lines.filter_map { |line| line.split.drop(1).join(" ") if line.start_with?("table ") }.sort
def ruleset_digest = Digest::SHA256.hexdigest(run!("nft", "list", "ruleset"))
def same_file?(a, b) = File.exist?(a) && File.exist?(b) && FileUtils.compare_file(a, b)

# Does:  Lists each entry of a state tree with its type, owner, group, mode and link target, so a copy can be compared exactly.
def state_metadata(root)
  Dir.glob("**/*", File::FNM_DOTMATCH, base: root).reject { |path| File.basename(path) == "." }.sort.map do |path|
    stat = File.lstat(File.join(root, path))
    target = stat.symlink? ? File.readlink(File.join(root, path)) : ""
    [path, stat.ftype, stat.uid, stat.gid, format("%o", stat.mode & 0o7777), target].join(" ")
  end
end

def state_matches?(root, backup)
  run("diff", "--no-dereference", "-r", root, File.join(backup, "state")).first &&
    state_metadata(root) == File.readlines(File.join(backup, "state.metadata"), chomp: true)
end

local_bin, hold = ARGV
usage!("usage: release_gate.rb ABSOLUTE_BIN_DIR [HOLD_SECONDS]") unless local_bin&.start_with?("/")
hold = Integer(hold || "0", exception: false)
usage!("HOLD_SECONDS is 0 to 120") unless hold&.between?(0, 120)
usage!("requires root") unless Process.uid.zero?
usage!("requires an existing baseline installation") unless File.executable?(BIN)
candidate = File.join(local_bin, "fail2zig")
usage!("no executable candidate at #{candidate}") unless File.executable?(candidate)
installer = File.expand_path("../../scripts/install.sh", __dir__)

FileUtils.mkdir_p "/var/backups"
backup = Dir.mktmpdir("fail2zig-release-gate.", "/var/backups")
File.chmod 0o700, backup
was_active = run("systemctl", "is-active", "--quiet", "fail2zig").first
copy BIN, backup
copy UNIT, backup
copy CONFIG_DIR, File.join(backup, "config")
baseline = [BIN, UNIT, File.join(CONFIG_DIR, "config.toml")].to_h { |path| [path, Digest::SHA256.file(path).hexdigest] }
baseline_ruleset = ruleset_digest
baseline_tables = nft_tables
present = OPTIONAL.select { |path, _| File.exist?(path) }
present.each { |path, name| copy path, File.join(backup, name) }
had_user = !Etc.getpwnam("fail2zig").nil? rescue false
had_group = !Etc.getgrnam("fail2zig").nil? rescue false
baseline_client = present.key?(CLIENT) ? CLIENT : BIN
install_attempted = false
result = false

begin
  raise "refusing cutover while the baseline daemon has active bans" unless run!(baseline_client, "--output", "json", "list").strip == "[]"

  run! "systemctl", "stop", "fail2zig"
  # Why: A running fail2zig or an open baseline state file could write the tree during the copy, so the cutover refuses while one exists.
  Dir.glob("/proc/[0-9]*").each do |proc_dir|
    raise "fail2zig still running: #{File.basename(proc_dir)}" if (File.read("#{proc_dir}/comm").strip rescue "") == "fail2zig"

    Dir.glob("#{proc_dir}/fd/*").each do |fd|
      open_state = STATE_FILES.find { |state| File.exist?(state) && (File.identical?(fd, state) rescue false) }
      raise "baseline state still open by #{File.basename(proc_dir)}" if open_state
    end
  end
  raise "#{STATE_DIR} must be a real directory" unless File.directory?(STATE_DIR) && !File.symlink?(STATE_DIR)
  # Why: rename(2) is atomic only within one filesystem, and the state moves between the state directory and the backup.
  raise "state and backup must share a filesystem" unless File.stat(STATE_DIR).dev == File.stat(backup).dev

  copy STATE_DIR, File.join(backup, "state")
  File.write File.join(backup, "state.metadata"), state_metadata(File.join(backup, "state")).join("\n") + "\n"
  raise "state copy differs from the baseline" unless state_matches?(STATE_DIR, backup)

  File.rename STATE_DIR, File.join(backup, "original-state")
  owned = baseline_tables.grep(OWNED_TABLE)
  raise "expected exactly one owned baseline nftables table, found #{owned.inspect}" unless owned.size == 1

  run! "nft", "delete", "table", *owned.first.split
  raise "baseline nftables table remained after delete" if run("nft", "list", "table", *owned.first.split).first

  puts "release-gate: backup=#{backup}"
  install_attempted = true
  run! "bash", installer, "--local-bin", local_bin
  raise "installer changed the existing configuration" unless same_file?(File.join(CONFIG_DIR, "config.toml"), File.join(backup, "config", "config.toml"))
  raise "installer touched the saved baseline state" unless state_matches?(File.join(backup, "original-state"), backup)

  example = File.read(File.join(CONFIG_DIR, "fail2zig.toml.example"))
  upgrade_facts = [%r{^state_file\s*=\s*"/var/lib/fail2zig/state\.bin"}, /^\[jails\.sshd\]\n(?:.*\n){0,4}source\s*=\s*"journald"/,
                   /^\[jails\.recidive\]\n(?:.*\n){0,3}source\s*=\s*"internal"/]
  raise "installed example lost an upgrade fact" unless upgrade_facts.all? { |fact| example.match?(fact) }

  upgrade = File.join(CONFIG_DIR, "config.toml")
  File.write upgrade, example
  FileUtils.chown "root", "fail2zig", upgrade
  File.chmod 0o640, upgrade
  run! "systemctl", "start", "fail2zig"
  pid = run!("systemctl", "show", "fail2zig", "-p", "MainPID", "--value").strip
  raise "running executable is not the candidate" unless same_file?("/proc/#{pid}/exe", candidate)

  puts run!(BIN, "--output", "json", "version")
  puts "release-gate: READY_FOR_CONNECTIVITY pid=#{pid} hold=#{hold}"
  sleep hold
  raise "service restarted during the hold" unless run!("systemctl", "show", "fail2zig", "-p", "NRestarts", "--value").strip == "0"

  protection = run!(BIN, "status", "--output", "plain").lines.map { |line| line.chomp.split("\t") }.find { |key, _| key == "protection" }&.last
  raise "protection is #{protection.inspect}, not active" unless protection == "active"

  puts run!(BIN, "--output", "json", "status")
  puts "release-gate: PASS candidate deployment gates"
  result = true
rescue RuntimeError, SystemCallError => e
  warn "release-gate: #{e.message}"
ensure
  restored = true
  failed = ->(what) { warn "release-gate: restore: #{what}"; restored = false }
  unless run("systemctl", "stop", "fail2zig").first
    warn "release-gate: cannot stop the candidate; keeping backup #{backup}"
    exit 1
  end
  (nft_tables - baseline_tables).each do |added|
    next failed.call("refusing to delete unexpected table #{added}") unless added.match?(OWNED_TABLE)

    run("nft", "delete", "table", *added.split).first || failed.call("delete #{added}")
  end
  run("cp", "-a", File.join(backup, "fail2zig"), BIN).first || failed.call("binary")
  run("cp", "-a", File.join(backup, "fail2zig.service"), UNIT).first || failed.call("unit")
  FileUtils.rm_rf CONFIG_DIR
  run("cp", "-a", File.join(backup, "config"), CONFIG_DIR).first || failed.call("configuration")
  original = File.join(backup, "original-state")
  if File.directory?(original)
    FileUtils.rm_rf STATE_DIR
    File.rename original, STATE_DIR
    unless state_matches?(STATE_DIR, backup)
      warn "release-gate: state restoration failed; the service stays stopped; backup=#{backup}"
      exit 1
    end
  end
  OPTIONAL.each do |path, name|
    FileUtils.rm_rf path
    run("cp", "-a", File.join(backup, name), path).first || failed.call(name) if present.key?(path)
  end
  if install_attempted
    run("userdel", "fail2zig").first || failed.call("userdel") if !had_user && (Etc.getpwnam("fail2zig") rescue nil)
    run("groupdel", "fail2zig").first || failed.call("groupdel") if !had_group && (Etc.getgrnam("fail2zig") rescue nil)
  end
  run("systemctl", "daemon-reload").first || failed.call("daemon-reload")
  if was_active
    run("systemctl", "start", "fail2zig").first || failed.call("start")
    answered = 30.times.any? { run(baseline_client, "--output", "json", "version").first || (sleep 0.2; false) }
    answered || failed.call("baseline does not answer")
    pid = run("systemctl", "show", "fail2zig", "-p", "MainPID", "--value").last.strip
    same_file?("/proc/#{pid}/exe", File.join(backup, "fail2zig")) || failed.call("running executable is not the baseline")
  end
  baseline.each { |path, digest| (File.exist?(path) && Digest::SHA256.file(path).hexdigest == digest) || failed.call("#{path} differs") }
  ruleset_digest == baseline_ruleset || failed.call("nftables ruleset differs")
  puts "release-gate: baseline restored=#{restored}; backup=#{backup}"
  if restored
    FileUtils.rm_rf backup
    puts "release-gate: removed verified backup"
  end
  exit(result && restored ? 0 : 1)
end
