# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs one control's proof cases: the proof-host gate, accepted and refused cases, scratch directories, listeners and units.
# Holds: Everything a proof creates or starts is removed or stopped before the script exits, whatever its cases did.

require "etc"
require "json"
require "fileutils"
require "open3"
require "socket"
require "tmpdir"

class Proof
  F2Z = ENV.fetch("FAIL2ZIG_BIN", "/usr/local/bin/fail2zig")

  Result = Struct.new(:output, :status) do
    def success? = status.success?
    def first_line = output.lines.first.to_s.strip
  end

  def self.run(id, &cases)
    proof = new(id)
    proof.require_host
    begin
      proof.instance_eval(&cases)
    ensure
      proof.cleanup
    end
    exit(proof.failed? ? 1 : 0)
  end

  def initialize(id)
    @id = id
    @failed = false
    @listeners = []
    @exit_hooks = []
    @base = nil
  end

  def failed? = @failed

  def require_host
    refuse_to_run("set FAIL2ZIG_PROOF_HOST=1 on a disposable proof host") unless ENV["FAIL2ZIG_PROOF_HOST"] == "1"
    refuse_to_run("proofs need root") unless Process.euid.zero?
    refuse_to_run("no fail2zig executable at #{F2Z}") unless File.executable?(F2Z)
  end

  # Does:  Passes when the case's command exits zero, or, given with: or without:, when its output contains or lacks that text.
  def accepts(name, with: nil, without: nil, &body)
    check("accepted: #{name}") do
      result = body.call
      if with
        [result.output.include?(with), result.first_line]
      elsif without
        [!result.output.include?(without), result.first_line]
      else
        [result.success?, result.success? ? "exit 0" : "exit #{result.status.exitstatus}: #{result.first_line}"]
      end
    end
  end

  # Does:  Passes when the case's command output contains the expected refusal text.
  def refuses(name, with:, &body)
    check("refused: #{name}") do
      result = body.call
      [result.output.include?(with), result.first_line]
    end
  end

  def executable = F2Z

  # Does:  Starts a daemon as a transient systemd unit under the service account in its own network namespace, stopped when the proof ends.
  def start_daemon(unit, config, capabilities: [], network: "PrivateNetwork=yes", binary: F2Z, extra: [])
    on_exit do
      command "systemctl", "stop", unit
      command "systemctl", "reset-failed", unit
    end
    properties = ["Type=notify", "NotifyAccess=main", "TimeoutStartSec=15", "User=fail2zig", "Group=fail2zig", network]
    caps = capabilities.join(" ")
    properties += ["AmbientCapabilities=#{caps}", "CapabilityBoundingSet=#{caps}"] unless capabilities.empty?
    properties += extra
    command "systemd-run", "--unit=#{unit}", *properties.map { |p| "--property=#{p}" }, binary, "--config", config, seconds: 20
  end

  def status_json(socket)
    result = fail2zig "--socket", socket, "status", "--output", "json"
    result.success? ? JSON.parse(result.output) : {}
  end

  def journal(unit)
    command("journalctl", "-u", unit, "--no-pager", "-o", "cat").output
  end

  # Does:  Passes when the block returns true; the block returns [passed, observed] for checks that are not a single command.
  def holds(name, &body)
    check(name) { body.call }
  end

  def fail2zig(*args, as: nil, group: nil)
    command(F2Z, *args, as: as, group: group)
  end

  # Does:  Runs any host command within a time limit (ten seconds unless given), optionally as another user and group.
  def command(*args, as: nil, group: nil, seconds: 10)
    line = ["timeout", seconds.to_s, *args.map(&:to_s)]
    if as
      gid = group ? Etc.getgrnam(group).gid : Etc.getpwnam(as).gid
      line = ["setpriv", "--reuid=#{uid(as)}", "--regid=#{gid}", "--clear-groups", *line]
    end
    output, status = Open3.capture2e(*line)
    Result.new(output, status)
  end

  def wait_until(seconds, what)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    until yield
      raise "timed out after #{seconds}s waiting for #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      sleep 0.2
    end
  end

  def on_exit(&hook)
    @exit_hooks << hook
  end

  def scratch_dir(name, mode: 0o755, owner: nil)
    @base ||= Dir.mktmpdir("f2z-proof.", "/var/tmp").tap { |dir| File.chmod(0o755, dir) }
    path = File.join(@base, name)
    Dir.mkdir(path)
    File.chmod(mode, path)
    chown(owner, path) if owner
    path
  end

  # Does:  Starts a Unix stream listener at path in a child process running as the given user, and waits until the socket exists.
  def listen(path, as:)
    account = Etc.getpwnam(as)
    pid = fork do
      # Why: The child shares the parent's exit handlers, so a stop signal must end it without running the parent's cleanup.
      trap("TERM") { exit!(0) }
      Process.groups = []
      Process::GID.change_privilege(account.gid)
      Process::UID.change_privilege(account.uid)
      UNIXServer.new(path)
      sleep 60
      exit!(0)
    end
    @listeners << pid
    50.times do
      return if File.socket?(path)
      sleep 0.1
    end
    raise "listener at #{path} did not start"
  end

  # Does:  Starts a long-running host process for the proof and stops it when the proof ends.
  def background(*args, **options)
    pid = Process.spawn(*args, **options)
    @listeners << pid
    pid
  end

  def chown(user, *paths)
    FileUtils.chown(user, nil, paths)
  end

  def uid(user) = Etc.getpwnam(user).uid

  def cleanup
    @exit_hooks.reverse_each do |hook|
      hook.call
    rescue StandardError => e
      warn "cleanup step failed: #{e.message}"
    end
    @listeners.each do |pid|
      Process.kill("TERM", pid)
      Process.wait(pid)
    rescue Errno::ESRCH, Errno::ECHILD
      next
    end
    FileUtils.rm_rf(@base) if @base
  end

  private

  def check(name)
    passed, observed = yield
    record(passed, name, observed)
  rescue StandardError => e
    record(false, name, "#{e.class}: #{e.message}")
  end

  def record(passed, name, observed)
    @failed ||= !passed
    puts [passed ? "PASS" : "FAIL", name, observed].join("\t")
  end

  def refuse_to_run(reason)
    warn "refusing to run: #{reason}"
    exit 2
  end
end
