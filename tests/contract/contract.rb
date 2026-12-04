# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs rootless contract cases with a private fixture, bounded commands and a scratch daemon.
# Holds: Each child and its scratch directory are cleaned up before the case result is reported.

require "json"
require "socket"
require "tempfile"
require "tmpdir"

class Contract
  EVENT_PREFIX = "contract-event\t"

  Result = Struct.new(:exit_code, :stdout, :stderr) do
    def describe
      text = [stdout.strip, stderr.strip].reject(&:empty?).join("\n")
      ["exit=#{exit_code.inspect}", text[0, 1200]].reject(&:empty?).join("\n")
    end

    def json
      raise describe unless exit_code == 0

      JSON.parse(stdout)
    end
  end

  def self.run(&cases)
    abort "contract tests must run without root" if Process.euid.zero?
    binary = File.expand_path(ENV.fetch("F2Z_BIN") { abort "set F2Z_BIN to the fail2zig executable" })
    abort "fail2zig is not executable at #{binary}" unless File.file?(binary) && File.executable?(binary)

    contract = new(binary)
    $stdout.sync = true
    contract.instance_eval(&cases)
    exit(contract.failed? ? 1 : 0)
  end

  def initialize(binary)
    @binary = binary
    @failed = false
  end

  def failed? = @failed

  def test(name)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    begin
      passed, observed = Dir.mktmpdir("f2zc-", Dir.home) do |root|
        fixture = Fixture.new(@binary, root)
        begin
          yield fixture
        ensure
          fixture.stop
        end
      end
    rescue StandardError => error
      passed = false
      observed = "#{error.class}: #{error.message}"
    end
    @failed ||= !passed
    seconds = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    detail = observed.to_s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
    puts EVENT_PREFIX + JSON.generate(type: "case", name: name, passed: !!passed, observed: detail, seconds: seconds)
  end

  class Fixture
    attr_reader :root, :config_path, :socket_path, :state_path, :log_path

    def initialize(binary, root)
      @binary = binary
      @root = root
      @config_path = File.join(root, "config.toml")
      @socket_path = File.join(root, "d.sock")
      @state_path = File.join(root, "state.db")
      @log_path = File.join(root, "input.log")
      File.write(@log_path, "")
    end

    def write_config(toml)
      File.write(config_path, toml)
      File.chmod(0o600, config_path)
    end

    def configure(jails:, global: "", defaults: "", state: state_path)
      write_config <<~TOML
        [global]
        state_file = "#{state}"
        socket_path = "#{socket_path}"
        metrics_enabled = false
        #{global}
        [defaults]
        enforce = false
        #{defaults}
        #{jails}
      TOML
    end

    def file_jail(settings = "")
      <<~TOML
        [jails.sshd]
        filter = "sshd"
        source = "file"
        timestamp = "undated"
        logpath = ["#{log_path}"]
        #{settings}
      TOML
    end

    def command(*args, seconds: 5, env: {}, out_io: nil)
      Tempfile.create("stdout", root) do |out|
        Tempfile.create("stderr", root) do |err|
          child = spawn_child(args, out_io || out, err, env)
          unless child.join(seconds)
            terminate(child)
            raise "command exceeded #{seconds}s: #{args.first}"
          end
          out.rewind
          err.rewind
          Result.new(child.value.exitstatus, out.read, err.read)
        end
      end
    end

    def validate
      command("--validate-config", "--config", config_path)
    end

    def query(*args, timeout_ms: 1_000)
      command("--socket", socket_path, "--timeout", timeout_ms.to_s, "--output", "json", *args)
    end

    def start(env: {}, healthy: true, &ready)
      raise "fixture daemon already started" if @daemon

      @daemon_stdout = File.join(root, "daemon.stdout")
      @daemon_stderr = File.join(root, "daemon.stderr")
      @daemon = spawn_child(["--foreground", "--config", config_path], @daemon_stdout, @daemon_stderr, env)
      seconds = 10
      puts EVENT_PREFIX + JSON.generate(type: "wait", name: "the scratch daemon to report readiness", seconds: seconds)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
      observed_status = nil
      loop do
        if @daemon.join(0)
          result = Result.new(@daemon.value.exitstatus, File.read(@daemon_stdout), File.read(@daemon_stderr))
          raise "scratch daemon exited before readiness\n#{result.describe}"
        end

        if File.socket?(socket_path)
          result = query("status", timeout_ms: 500)
          if result.exit_code == 0
            observed_status = result.json
            return observed_status unless healthy
            return observed_status if observed_status.fetch("storage") == "healthy" && (!ready || ready.call(observed_status))
          end
          raise result.describe unless [0, 3].include?(result.exit_code)
        end

        if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
          status = observed_status&.slice("storage", "protection", "cause", "unhealthy_sources", "sources")
          raise "scratch daemon readiness timed out; status=#{status.inspect}\n#{File.read(@daemon_stderr)[0, 1200]}"
        end
        sleep 0.1
      end
    end

    def stop
      return unless @daemon

      terminate(@daemon)
      @daemon = nil
    end

    # Does:  Starts the daemon in the foreground and waits for it to exit on its own, for a start the docs say is refused.
    def refused_start(seconds: 10, env: {})
      command("--foreground", "--config", config_path, seconds: seconds, env: env)
    end

    # Does:  Sends a signal to the running daemon and returns its exit result once it has exited.
    def signal_and_wait(signal, seconds: 10)
      raise "fixture daemon is not running" unless @daemon

      Process.kill(signal, @daemon.pid)
      unless @daemon.join(seconds)
        terminate(@daemon)
        @daemon = nil
        raise "daemon did not exit within #{seconds}s after #{signal}"
      end
      status = @daemon.value
      @daemon = nil
      Result.new(status.exitstatus, File.read(@daemon_stdout), File.read(@daemon_stderr))
    end

    def signal(name)
      Process.kill(name, @daemon.pid)
    end

    def daemon_log
      File.read(@daemon_stderr)
    end

    def append(*lines)
      File.open(log_path, "a") { |file| lines.each { |line| file.write(line, "\n") } }
    end

    def status
      query("status").json
    end

    # Does:  Polls a condition until it holds or the deadline passes, and reports the wait while it runs.
    def wait_for(what, seconds: 10)
      puts EVENT_PREFIX + JSON.generate(type: "wait", name: what, seconds: seconds)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
      loop do
        value = yield
        return value if value
        raise "timed out after #{seconds}s waiting for #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

        sleep 0.1
      end
    end

    # Does:  Binds a datagram socket in the scratch directory that stands in for systemd's NOTIFY_SOCKET.
    def notify_socket
      path = File.join(root, "n.sock")
      socket = Socket.new(:UNIX, :DGRAM)
      socket.bind(Socket.pack_sockaddr_un(path))
      @notify = socket
      { "NOTIFY_SOCKET" => path }
    end

    def notify_messages
      messages = []
      loop do
        messages << @notify.recv_nonblock(4096)
      rescue IO::WaitReadable
        break
      end
      messages
    end

    private

    def spawn_child(args, out, err, env = {})
      Process.detach(Process.spawn(env, @binary, *args, chdir: root, in: File::NULL, out: out, err: err, pgroup: true))
    end

    def terminate(child)
      return if child.join(0)

      Process.kill("TERM", -child.pid)
      return if child.join(1)

      Process.kill("KILL", -child.pid)
      child.join
    rescue Errno::ESRCH
      child.join
    end
  end
end
