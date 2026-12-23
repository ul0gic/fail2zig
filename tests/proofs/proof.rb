# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs one control's proof cases, manages their fixtures and reports their observations and waits.
# Holds: Everything a proof creates or starts is removed or stopped before the script exits, whatever its cases did.

require "digest"
require "etc"
require "fcntl"
require "ipaddr"
require "json"
require "fileutils"
require "open3"
require "securerandom"
require "socket"
require "timeout"
require "tmpdir"

class Proof
  F2Z = ENV.fetch("FAIL2ZIG_BIN", "/usr/local/bin/fail2zig")
  F2Z_DIAG = ENV["FAIL2ZIG_DIAG_BIN"]
  EVENT_ENV = "FAIL2ZIG_PROOF_EVENTS"
  EVENT_PREFIX = "proof-event\t"
  PROBE_PORT = 47_123
  # Why: The kernel object names of each standing set, on nftables and as the ipset suffix after the installation name.
  STANDING_SLOTS = {
    "hosts4" => %w[standing_ipv4 h4], "hosts6" => %w[standing_ipv6 h6],
    "ranges4_a" => %w[standing_net4_a a4], "ranges4_b" => %w[standing_net4_b b4],
    "ranges6_a" => %w[standing_net6_a a6], "ranges6_b" => %w[standing_net6_b b6],
    "ignore4_a" => %w[ignore4_a x4], "ignore4_b" => %w[ignore4_b y4],
    "ignore6_a" => %w[ignore6_a x6], "ignore6_b" => %w[ignore6_b y6],
    "marker" => %w[standing_marker m6]
  }.freeze
  STANDING_NFT_SETS = STANDING_SLOTS.values.map(&:first).freeze
  # Why: An ipset standing set is the 28-character installation name, an underscore and its two-character suffix.
  STANDING_IPSET = /\A.{28}_(?:#{STANDING_SLOTS.values.map(&:last).join('|')})\z/
  LISTENER = <<~'RUBY'
    port = Integer(ARGV.shift)
    servers = ARGV.map { |address| TCPServer.new(address, port) }
    loop { IO.select(servers).first.each { |server| server.accept.close } }
  RUBY
  PROBE = <<~'RUBY'
    source, target, port, seconds = ARGV
    socket = Socket.new(target.include?(":") ? :INET6 : :INET, :STREAM)
    socket.bind(Addrinfo.ip(source))
    address = Addrinfo.tcp(target, port.to_i)
    begin
      socket.connect_nonblock(address)
      puts "open"
    rescue IO::WaitWritable
      if IO.select(nil, [socket], nil, seconds.to_f)
        begin
          socket.connect_nonblock(address)
          puts "open"
        rescue Errno::EISCONN
          puts "open"
        rescue SystemCallError => e
          puts "refused #{e.class.name.split("::").last}"
        end
      else
        puts "blocked"
      end
    rescue SystemCallError => e
      puts "refused #{e.class.name.split("::").last}"
    end
  RUBY
  SERIES = <<~'RUBY'
    source, target, port, out, stop = ARGV
    address = Addrinfo.tcp(target, port.to_i)
    File.open(out, "a") do |file|
      until File.exist?(stop)
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        socket = Socket.new(target.include?(":") ? :INET6 : :INET, :STREAM)
        socket.bind(Addrinfo.ip(source))
        outcome = begin
          socket.connect_nonblock(address)
          "open"
        rescue IO::WaitWritable
          if IO.select(nil, [socket], nil, 0.1)
            begin
              socket.connect_nonblock(address)
              "open"
            rescue Errno::EISCONN
              "open"
            rescue SystemCallError => e
              "refused #{e.class.name.split("::").last}"
            end
          else
            "blocked"
          end
        rescue SystemCallError => e
          "refused #{e.class.name.split("::").last}"
        ensure
          socket.close
        end
        file.puts outcome
        file.flush
        rest = 0.1 - (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
        sleep rest if rest.positive?
      end
    end
  RUBY

  # Why: One end of a traffic case echoes, the other sends a fresh token, so "open" means this exchange's own bytes came back.
  AGENT = <<~'RUBY'
    require "json"
    require "socket"
    require "securerandom"

    held = {}
    now = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
    exchange = lambda do |socket|
      token = SecureRandom.hex(8)
      socket.send(token, 0)
      seen = "".b
      deadline = now.call + 1
      loop do
        left = deadline - now.call
        break "blocked" unless left.positive? && IO.select([socket], nil, nil, left)

        chunk = socket.recv(4096)
        break "closed" if chunk.to_s.empty?

        seen << chunk
        break "open" if seen.include?(token)
      end
    rescue SystemCallError => e
      "refused #{e.class.name.split("::").last}"
    end
    dial = lambda do |proto, source, target, port|
      kind = proto == "tcp" ? :STREAM : :DGRAM
      socket = Socket.new(target.include?(":") ? :INET6 : :INET, kind)
      socket.bind(Addrinfo.public_send(proto, source, 0))
      begin
        socket.connect_nonblock(Addrinfo.public_send(proto, target, port))
      rescue IO::WaitWritable
        next [socket, "blocked"] unless IO.select(nil, [socket], nil, 1)

        error = socket.getsockopt(:SOCKET, :ERROR).int
        raise SystemCallError.new(nil, error) unless error.zero?
      end
      [socket, exchange.call(socket)]
    rescue SystemCallError => e
      [socket, "refused #{e.class.name.split("::").last}"]
    end
    together = ->(map, &work) { map.map { |name, value| [name, Thread.new { work.call(value) }] }.to_h { |name, thread| [name, thread.value] } }
    serve = lambda do |proto, address, port|
      if proto == "tcp"
        server = TCPServer.new(address, port)
        Thread.new do
          loop do
            Thread.new(server.accept) do |client|
              loop { client.write(client.readpartial(4096)) }
            rescue IOError, SystemCallError
              client.close
            end
          end
        end
      else
        server = UDPSocket.new(address.include?(":") ? Socket::AF_INET6 : Socket::AF_INET)
        server.bind(address, port)
        Thread.new do
          loop do
            data, from = server.recvfrom(4096)
            server.send(data, 0, from[3], from[1])
          rescue SystemCallError
            next
          end
        end
      end
    end

    $stdout.sync = true
    while (line = $stdin.gets)
      request = JSON.parse(line)
      reply = begin
        items = request.fetch("items")
        result = case request.fetch("op")
                 when "serve" then items.each { |item| serve.call(*item) }.size
                 when "probe"
                   together.call(items) do |spec|
                     socket, outcome = dial.call(*spec)
                     socket&.close
                     outcome
                   end
                 when "open"
                   together.call(items) { |spec| dial.call(*spec) }.to_h do |name, (socket, outcome)|
                     held[name] = socket
                     [name, outcome]
                   end
                 when "ping" then together.call(items.to_h { |name| [name, held.fetch(name)] }) { |socket| exchange.call(socket) }
                 when "close" then items.each { |name| held.delete(name)&.close }.size
                 end
        { result: result }
      rescue StandardError => e
        { error: "#{e.class}: #{e.message}" }
      end
      puts JSON.generate(reply)
    end
  RUBY
  # Why: The routed cases use documentation addresses (RFC 5737, RFC 3849) for the links between client, router, this host and server.
  ROUTED_HOST = { "IPv4" => "192.0.2.1", "IPv6" => "2001:db8:a::1" }.freeze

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
    expected = ENV["FAIL2ZIG_PROOF_SHA256"]
    refuse_to_run("set FAIL2ZIG_PROOF_SHA256 to the expected build's SHA-256") if expected.to_s.empty?
    digest = binary_digest(F2Z)
    refuse_to_run("selected executable SHA-256 #{digest} differs from FAIL2ZIG_PROOF_SHA256") unless digest == expected
    version = fail2zig("--version")
    refuse_to_run("cannot read the selected executable's version") unless version.success?
    @version = version.first_line
    puts "#{@version} sha256 #{digest}"
  end

  # Holds: An exclusion is meaningful only alongside the expected content of the same successful read.
  def accepts(name, with: nil, without: nil, &body)
    raise ArgumentError, "a text check needs positive evidence" if (with || without) && with.to_s.empty?

    check_command("accepted: #{name}", 0, with, without, &body)
  end

  def refuses(name, with:, exit_code: 1, &body)
    raise ArgumentError, "expected a refusal class and reason" unless (1..3).cover?(exit_code) && !with.to_s.empty?

    check_command("refused: #{name}", exit_code, with, nil, &body)
  end

  def executable = F2Z

  # Does:  Gives the -Ddiag build of the candidate, whose stop points and compressed clock reach crash seams and long deadlines.
  def diag_executable
    refuse_to_run("set FAIL2ZIG_DIAG_BIN to the -Ddiag build of the candidate") unless F2Z_DIAG && File.executable?(F2Z_DIAG)
    version = command(F2Z_DIAG, "--version")
    refuse_to_run("diagnostic executable must identify as #{@version}+diag") unless version.success? && version.first_line == "#{@version}+diag"
    F2Z_DIAG
  end

  # Does:  Confirms a running systemd service executes the requested fail2zig bytes, not a stale installed copy.
  def verify_unit_binary!(unit, binary)
    result = command("systemctl", "show", unit, "--property=MainPID", "--value")
    pid = result.success? ? result.output.strip.to_i : 0
    refuse_to_run("#{unit} has no live MainPID for executable identity check") unless pid.positive?
    verify_pid_binary!(pid, binary, "#{unit}")
  end

  # Does:  Refuses an installed-service proof unless the live service and installed artifact both match the candidate.
  def require_installed_candidate!(unit = "fail2zig.service", artifact: "/usr/local/bin/fail2zig")
    expected = binary_digest(F2Z)
    installed = binary_digest(artifact)
    refuse_to_run("installed artifact #{artifact} does not match candidate #{F2Z}") unless installed == expected
    verify_unit_binary!(unit, F2Z)
  end

  def binary_digest(path)
    Digest::SHA256.file(path).hexdigest
  rescue SystemCallError => e
    refuse_to_run("cannot hash executable #{path}: #{e.message}")
  end

  def verify_pid_binary!(pid, binary, context)
    expected = binary_digest(binary)
    running = binary_digest("/proc/#{pid}/exe")
    refuse_to_run("#{context} PID #{pid} executable does not match requested #{binary}") unless running == expected
  end

  # Does:  Starts a daemon as a transient systemd unit under the service account in its own network namespace, stopped when the proof ends.
  # Holds: A start that does not wait (block false) returns before readiness and checks no identity.
  def start_daemon(unit, config, capabilities: [], network: "PrivateNetwork=yes", binary: F2Z, extra: [], startup_timeout: 15,
                   wrapper: [], block: true)
    on_exit do
      command "systemctl", "stop", unit
      command "systemctl", "reset-failed", unit
    end
    properties = ["Type=notify", "NotifyAccess=main", "TimeoutStartSec=#{startup_timeout}", "User=fail2zig", "Group=fail2zig", network]
    caps = capabilities.join(" ")
    properties += ["AmbientCapabilities=#{caps}", "CapabilityBoundingSet=#{caps}"] unless capabilities.empty?
    properties += extra
    wait = block ? [] : ["--no-block"]
    result = command "systemd-run", "--unit=#{unit}", *wait, *properties.map { |p| "--property=#{p}" }, *wrapper, binary, "--config", config,
                     seconds: startup_timeout + 5
    verify_unit_binary!(unit, binary) if block && result.success?
    result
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
    report_event("wait", name: "#{File.basename(args.first.to_s)} to complete", seconds: seconds) if seconds > 10
    output, status = Open3.capture2e(*line)
    Result.new(output, status)
  end

  def wait_until(seconds, what)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    announce = seconds >= 10
    until yield
      raise "timed out after #{seconds}s waiting for #{what}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      if announce
        report_event("wait", name: what, seconds: seconds)
        announce = false
      end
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

  def require_success(result, operation)
    return result.output if result.success?

    raise "#{operation}: exit #{result.status.exitstatus.inspect}: #{result.first_line}"
  end

  def proof_json(result, operation)
    JSON.parse(require_success(result, operation))
  end

  def isolated_file_daemon(jails, maxretry: 1, global: "", history_max_matches: 1, run_name: "run")
    dir = scratch_dir run_name, owner: "fail2zig", mode: 0o750
    FileUtils.chown "fail2zig", "fail2zig", dir
    socket = "#{dir}/fail2zig.sock"
    state = "#{dir}/state.sqlite"
    config = "#{dir}/config.toml"
    token = File.basename(File.dirname(dir)).delete_prefix("f2z-proof.")
    unit = "f2z-proof-#{token}#{"-#{run_name}" unless run_name == "run"}.service"
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{state}"
      socket_path = "#{socket}"
      metrics_enabled = false
      firewall = "nftables"
      history_max_matches = #{history_max_matches}
      #{global}
      [defaults]
      maxretry = #{maxretry}
      findtime = "10m"
      #{jails}
    TOML
    require_success(start_daemon(unit, config, capabilities: ["CAP_NET_ADMIN"]), "start #{unit}")
    [socket, state, unit, config]
  end

  def isolated_nft_addresses(unit)
    pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read unit PID"))
    raise "#{unit} has no main process" unless pid.positive?

    rules = proof_json(command("nsenter", "--net=/proc/#{pid}/ns/net", "nft", "-j", "list", "ruleset"), "read kernel ruleset")
    rules.fetch("nftables").flat_map do |object|
      set = object["set"]
      next [] unless set && %w[ipv4_addr ipv6_addr].include?(set.fetch("type")) && !STANDING_NFT_SETS.include?(set.fetch("name"))

      set.fetch("elem", []).map { |entry| entry.is_a?(Hash) ? entry.fetch("elem").fetch("val") : entry }
    end.sort
  end

  def isolated_dns_fixture(sibling: false, name: "dns", exclusion: nil)
    dir = scratch_dir name
    log = "#{dir}/dns.log"
    other = "#{dir}/other.log"
    answers = "#{dir}/answers.json"
    queries = "#{dir}/queries.jsonl"
    ready = "#{dir}/ready"
    [log, other, queries].each { |file| File.write file, "" }
    File.write answers, JSON.generate(mode: "silent", peers: [])
    kind = exclusion ? "ip" : "hostname"
    File.write "#{dir}/app.json", JSON.generate(
      id: "login", source: "app", format: "template", template: "login failed for {host:#{kind}} user {user:word}",
      subject: "host", subject_kind: kind, conditions: [{ field: "user", text: "root" }]
    )
    File.write "#{dir}/ignore", "#{exclusion}\n" if exclusion
    jails = <<~TOML
      [jails.app]
      filter = "app"
      source = "file"
      timestamp = "undated"
      logpath = ["#{log}"]
      rule_files = ["#{dir}/app.json"]
      #{%(ignore_file = "#{dir}/ignore") if exclusion}
    TOML
    if sibling
      jails += <<~TOML
        [jails.other]
        filter = "sshd"
        source = "file"
        timestamp = "undated"
        logpath = ["#{other}"]
      TOML
    end
    resolver = 'dns_server = "127.0.0.1"' + "\ndns_port = 5353"
    socket, _, unit = isolated_file_daemon(jails, global: resolver, run_name: "#{name}-run")
    main_pid = Integer(require_success(command("systemctl", "show", unit, "--property=MainPID", "--value"), "read DNS unit PID"))
    raise "#{unit} has no main process" unless main_pid.positive?

    background "nsenter", "--net=/proc/#{main_pid}/ns/net", "ruby", "-rsocket", "-rresolv", "-rjson", "-e", <<~'RUBY',
      answers, queries, ready = ARGV
      normal = UDPSocket.new
      normal.bind("127.0.0.1", 5353)
      other_port = UDPSocket.new
      other_port.bind("127.0.0.1", 0)
      other_address = UDPSocket.new
      other_address.bind("127.0.0.2", 5353)
      a = Resolv::DNS::Resource::IN::A
      aaaa = Resolv::DNS::Resource::IN::AAAA
      File.write ready, "#{other_port.addr.fetch(1)}\n"
      loop do
        bytes, peer = normal.recvfrom(4096)
        received = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        query = Resolv::DNS::Message.decode(bytes)
        name, type = query.question.fetch(0)
        plan = JSON.parse(File.read(answers))
        mode = plan.fetch("mode")
        if mode != "silent"
          question_name = mode == "wrong_name" ? Resolv::DNS::Name.create("other.example") : name
          question_type = mode == "wrong_type" ? (type == a ? aaaa : a) : type
          id = mode == "wrong_id" ? (query.id + 1) % 65_536 : query.id
          reply = Resolv::DNS::Message.new(id)
          reply.qr = 1
          reply.rd = query.rd
          reply.ra = 1
          reply.add_question(question_name, question_type)
          if question_type == a
            plan.fetch("peers").each { |address| reply.add_answer(question_name, 120, a.new(address)) }
          else
            reply.add_answer(question_name, 120, aaaa.new(plan.fetch("ipv6")))
          end
          sender = { "wrong_port" => other_port, "wrong_address" => other_address }.fetch(mode, normal)
          sender.send(reply.encode, 0, peer.fetch(3), peer.fetch(1))
        end
        File.write queries, JSON.generate(name: name.to_s, received: received, mode: mode) + "\n", mode: "a"
      end
    RUBY
      answers, queries, ready
    wait_until(5, "the isolated DNS fixture to bind") { File.file?(ready) }
    { socket: socket, unit: unit, log: log, sibling: other, answers: answers, queries: queries }
  end

  def set_dns_fixture(fixture, mode, peers: [], ipv6: "2001:db8::ff")
    answers = fixture.fetch(:answers)
    File.write "#{answers}.next", JSON.generate(mode: mode, peers: peers, ipv6: ipv6)
    File.rename "#{answers}.next", answers
  end

  def dns_fixture_status(fixture)
    result = fail2zig "--socket", fixture.fetch(:socket), "status", "--output", "json"
    proof_json(result, "read DNS source status")
  end

  def dns_fixture_hold(fixture, status = dns_fixture_status(fixture))
    status.fetch("sources").find do |row|
      row.fetch("path") == fixture.fetch(:log) && row.fetch("state") == "waiting" && row.fetch("cause") == "DnsUnresolved"
    end
  end

  def dns_fixture_queries(fixture, name)
    File.readlines(fixture.fetch(:queries)).map { |line| JSON.parse(line) }.select { |row| row.fetch("name") == name }
  end

  def firewall_fixture(backend, extra: [], name: backend)
    run = scratch_dir "run-#{name}", owner: "fail2zig", mode: 0o750
    logs = scratch_dir "logs-#{name}"
    short_log = "#{logs}/short.log"
    live_log = "#{logs}/live.log"
    [short_log, live_log].each { |log| File.write log, "" }
    token = File.basename(File.dirname(run)).delete_prefix("f2z-proof.")
    namespace = "f2z-proof-#{token}-#{name}"
    config = "#{run}/config.toml"
    socket = "#{run}/fail2zig.sock"
    # Why: A detection ban lasts an hour at least, so a case that must see an expiry places an operator ban of this length.
    short_seconds = 12
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{run}/state.sqlite"
      socket_path = "#{socket}"
      metrics_enabled = false
      firewall = "#{backend}"
      on_no_backend = "fail-closed"
      [defaults]
      maxretry = 1
      [jails.live]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{live_log}"]
      [jails.short]
      filter = "sshd"
      source = "file"
      timestamp = "undated"
      logpath = ["#{short_log}"]
    TOML
    require_success(command("ip", "netns", "add", namespace), "create private firewall namespace")
    on_exit { require_success(command("ip", "netns", "delete", namespace), "delete private firewall namespace") }
    require_success(command("ip", "-n", namespace, "link", "set", "lo", "up"), "enable private loopback")
    launch = lambda do |unit, selected_config = config, binary: executable, environment: [], **options|
      start_daemon unit, selected_config, capabilities: %w[CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH],
                   network: "NetworkNamespacePath=/run/netns/#{namespace}", binary: binary,
                   extra: extra + environment.map { |pair| "Environment=#{pair}" }, **options
    end
    {
      unit: "#{namespace}-first.service", unit_prefix: namespace, launch: launch, backend: backend,
      live: live_log, short: short_log, short_seconds: short_seconds, config: config,
      kernel: ->(*args) { command "ip", "netns", "exec", namespace, *args },
      client: ->(*args) { command "ip", "netns", "exec", namespace, executable, "--socket", socket, "--output", "json", *args }
    }
  end

  def firewall_status(fixture)
    proof_json(fixture.fetch(:client).call("status"), "read firewall status")
  end

  def firewall_owners(fixture)
    proof_json(fixture.fetch(:client).call("list"), "read firewall owners").map { |entry| entry.fetch("ip") }.sort
  end

  def firewall_owners_match?(fixture, expected)
    result = fixture.fetch(:client).call("list")
    if result.status.exitstatus == 1 && JSON.parse(result.output).dig("error", "code") == 503
      return false
    end
    proof_json(result, "read firewall owners").map { |entry| entry.fetch("ip") }.sort == expected
  end

  def firewall_kernel(fixture, *args)
    require_success(fixture.fetch(:kernel).call(*args), "kernel #{args.join(' ')}")
  end

  # Does:  Lists the addresses the fixture's active sets or rules hold; standing sets are read by standing_kernel.
  def firewall_peers(fixture)
    case fixture.fetch(:backend)
    when "nftables"
      JSON.parse(firewall_kernel(fixture, "nft", "-j", "list", "ruleset")).fetch("nftables").flat_map do |object|
        set = object["set"]
        next [] unless set && %w[ipv4_addr ipv6_addr].include?(set.fetch("type")) && !STANDING_NFT_SETS.include?(set.fetch("name"))

        set.fetch("elem", []).map { |entry| entry.is_a?(Hash) ? entry.fetch("elem").fetch("val") : entry }
      end.sort
    when "ipset"
      firewall_kernel(fixture, "ipset", "save").lines.filter_map do |line|
        fields = line.split
        fields.fetch(2) if fields.first == "add" && !fields.fetch(1).match?(STANDING_IPSET)
      end.sort
    when "iptables"
      firewall_kernel(fixture, "iptables", "-S").scan(/^-A \S+ -s (\d+\.\d+\.\d+\.\d+)\/32 .*?-j DROP(?:\s|$)/).flatten.sort
    end
  end

  def firewall_failures(log, peers)
    File.write log, peers.map { |peer| "Failed password for root from #{peer} port 43210 ssh2\n" }.join, mode: "a"
  end

  def firewall_nft_peer_set(fixture, peer)
    objects = JSON.parse(firewall_kernel(fixture, "nft", "-j", "list", "ruleset")).fetch("nftables")
    set = objects.filter_map { |object| object["set"] }.find do |candidate|
      candidate.fetch("elem", []).any? { |value| (value.is_a?(Hash) ? value.dig("elem", "val") : value) == peer }
    end
    raise "fixture peer has no nftables set" unless set

    set.values_at("family", "table", "name")
  end

  def nft_table(fixture)
    tables = JSON.parse(firewall_kernel(fixture, "nft", "-j", "list", "tables")).fetch("nftables").filter_map { |object| object["table"] }
    table = tables.find { |row| row.fetch("family") == "inet" }
    raise "the fixture installed no inet table" unless table

    table.fetch("name")
  end

  # Does:  Names the kernel object of each standing set on the fixture's backend, keyed by slot (hosts4, ranges4_a, marker and the rest).
  def standing_names(fixture)
    return STANDING_SLOTS.transform_values(&:first) if fixture.fetch(:backend) == "nftables"

    installation = firewall_kernel(fixture, "ipset", "list", "-n").lines.filter_map { |name| name.strip[/\A(.{28})_m6\z/, 1] }
    raise "expected one standing marker set, found #{installation.size}" unless installation.size == 1

    STANDING_SLOTS.transform_values { |(_, suffix)| "#{installation.first}_#{suffix}" }
  end

  # Does:  Reads the standing sets the kernel holds as slot and sorted elements, a range as address/length; an absent set is left out.
  def standing_kernel(fixture)
    if fixture.fetch(:backend) == "nftables"
      sets = JSON.parse(firewall_kernel(fixture, "nft", "-j", "list", "ruleset")).fetch("nftables").filter_map { |object| object["set"] }
      STANDING_SLOTS.each_with_object({}) do |(slot, (name, _)), held|
        set = sets.find { |row| row.fetch("family") == "inet" && row.fetch("name") == name }
        held[slot] = set.fetch("elem", []).map { |entry| standing_element(entry) }.sort if set
      end
    else
      saved = firewall_kernel(fixture, "ipset", "save").lines.map(&:split)
      names = saved.select { |fields| fields[0] == "create" && fields[1].match?(STANDING_IPSET) }.map { |fields| fields[1] }
      STANDING_SLOTS.each_with_object({}) do |(slot, (_, suffix)), held|
        name = names.find { |candidate| candidate.end_with?("_#{suffix}") }
        held[slot] = saved.select { |fields| fields[0] == "add" && fields[1] == name }.map { |fields| standing_element(fields[2]) }.sort if name
      end
    end
  end

  def standing_element(entry)
    entry = entry.fetch("elem").fetch("val") if entry.is_a?(Hash) && entry.key?("elem")
    text = entry.is_a?(Hash) ? "#{entry.fetch('prefix').fetch('addr')}/#{entry.fetch('prefix').fetch('len')}" : entry.to_s
    address = IPAddr.new(text)
    address.prefix == (address.ipv4? ? 32 : 128) ? address.to_s : "#{address}/#{address.prefix}"
  end

  def standing_lookup(fixture, address)
    proof_json(fixture.fetch(:client).call("lookup", address), "look up #{address}")
  end

  # Does:  Waits until a standing placement covers the address and every one covering it is published in a confirmed set.
  def wait_standing(fixture, address, seconds = 15)
    wait_until(seconds, "the standing entry covering #{address}") do
      reply = standing_lookup(fixture, address)
      standing = reply.fetch("placements").select { |row| row.fetch("state") == "standing" }
      reply.fetch("state") == "standing" && standing.any? && standing.none? { |row| row.fetch("pending") } &&
        standing.all? { |row| row.dig("set", "confirmed") }
    end
  end

  # Does:  Places an operator's standing entry past the lockout guard and waits until it is published in a confirmed set.
  def place_standing(fixture, target, inside = target.split("/").first)
    result = fixture.fetch(:client).call("ban", target, "--permanent", "--force")
    raise "ban #{target} --permanent: exit #{result.status.exitstatus}: #{result.first_line}" unless [0, 4].include?(result.status.exitstatus)

    wait_standing(fixture, inside)
    result
  end

  # Does:  Releases the standing entries equal to target and waits until the lookup of an address inside it no longer shows them.
  def release_standing(fixture, target, inside = target.split("/").first)
    result = fixture.fetch(:client).call("release", target)
    raise "release #{target}: exit #{result.status.exitstatus}: #{result.first_line}" unless [0, 4].include?(result.status.exitstatus)

    wait_until(15, "the release of #{target}") do
      standing_lookup(fixture, inside).fetch("placements").none? { |row| row.fetch("state") == "standing" && row.fetch("entry") == target }
    end
    result
  end

  Frame = Struct.new(:code, :body, :request) do
    def refusal = body.is_a?(Hash) ? body["refusal"] : nil
    def outcome = body.is_a?(Hash) ? body["outcome"] : nil
    # Why: A commit or a removal is answered `pending` in an error frame of code 508, because the work goes on after the reply.
    def pending? = code == 508 && outcome == "pending"
    def text = body.is_a?(Hash) ? JSON.generate(body) : body.to_s
  end

  # Does:  Gives the control socket of a fixture daemon.
  def fixture_socket(fixture) = fixture[:socket] || File.join(File.dirname(fixture.fetch(:config)), "fail2zig.sock")

  # Does:  Sends one frame to a control socket and returns the protocol status with the reply body as an object, or as text when it is not JSON.
  def socket_frame(socket, tag, body, id: nil, seconds: 10)
    raw = body.is_a?(String) ? body.b : JSON.generate(body).b
    # Why: The frame is the protocol's: tag, then for a request that carries one the 32-byte request id, then the little-endian body length and body.
    frame = [tag].pack("C") + (id ? id.b : "".b) + [raw.bytesize].pack("V") + raw
    UNIXSocket.open(socket) do |connection|
      reply = Timeout.timeout(seconds) do
        connection.write([frame.bytesize].pack("V") + frame)
        header = connection.read(4)
        raise "no reply frame" unless header&.bytesize == 4

        length = header.unpack1("V")
        raise "invalid reply frame length #{length}" unless length.between?(1, 1_048_576)

        connection.read(length)
      end
      code = reply.getbyte(0).zero? ? 0 : reply.byteslice(1, 2).unpack1("v")
      text = reply.byteslice((code.zero? ? 5 : 7)..).to_s
      parsed = begin
        JSON.parse(text)
      rescue JSON::ParserError
        text
      end
      Frame.new(code, parsed, id&.unpack1("H*"))
    end
  end

  # Does:  Sends an administrative request with fresh expected revisions and a fresh request id, as an administrator would.
  def admin_request(fixture, kind, **fields)
    status = firewall_status(fixture)
    body = { schema_version: 1, kind: kind.to_s, expected_generation: status.fetch("generation"),
             expected_mutation_revision: status.fetch("mutation_revision") }.merge(fields)
    socket_frame(fixture_socket(fixture), 8, body, id: SecureRandom.random_bytes(32))
  end

  def query_request(fixture, kind, **fields)
    socket_frame(fixture_socket(fixture), 7, { schema_version: 1, kind: kind.to_s }.merge(fields))
  end

  # Does:  Sends one list chunk by the load frame; entries is the chunk's list of canonical entry texts.
  def chunk_request(fixture, load_id, chunk, entries)
    socket_frame(fixture_socket(fixture), 11, { schema_version: 1, load_id: load_id, chunk: chunk, entries: entries })
  end

  def list_rows(fixture)
    query_request(fixture, "blocklists").body
  end

  def list_row(fixture, name)
    list_rows(fixture).fetch("items").find { |row| row.fetch("name") == name }
  end

  # Does:  Starts a load and returns the reply; the SHA-256 label is the digest of the entries given, as a client would send.
  def load_begin(fixture, name, count, entries: [], allow_wide: nil)
    fields = { name: name, entries: count, sha256: Digest::SHA256.hexdigest(entries.join("\n")) }
    fields[:allow_wide] = allow_wide unless allow_wide.nil?
    admin_request(fixture, "blocklist_load_begin", **fields)
  end

  def load_commit(fixture, load_id, sent)
    admin_request(fixture, "blocklist_load_commit", load_id: load_id, entries_sent: sent)
  end

  def load_abort(fixture, load_id)
    admin_request(fixture, "blocklist_load_abort", load_id: load_id)
  end

  # Does:  Waits until the list's row shows the edition of one load published and its load object empty.
  def wait_list(fixture, name, load_id, seconds = 60)
    wait_until(seconds, "list #{name} to publish load #{load_id}") do
      row = list_row(fixture, name)
      row && row["state"] == "loaded" && row["load_id"] == load_id && row["load"].nil?
    end
  end

  # Does:  Loads a whole list by raw frames in chunks of at most size entries and waits until it is published; returns the commit reply.
  def load_list(fixture, name, entries, allow_wide: false, size: 512)
    began = load_begin(fixture, name, entries.size, entries: entries, allow_wide: allow_wide ? true : nil)
    raise "begin of #{name}: #{began.code} #{began.text}" unless began.code.zero?

    id = began.body.fetch("load_id")
    entries.each_slice(size).with_index do |slice, index|
      sent = chunk_request(fixture, id, index, slice)
      raise "chunk #{index} of #{name}: #{sent.code} #{sent.text}" unless sent.code.zero?
    end
    committed = load_commit(fixture, id, entries.size)
    raise "commit of #{name}: #{committed.code} #{committed.text}" unless committed.pending?

    wait_list(fixture, name, id)
    committed
  end

  # Does:  Reads every page of one list's entries in the order the daemon returns them.
  def list_entries(fixture, name)
    items = []
    cursor = nil
    loop do
      fields = { name: name, limit: 16_384 }
      fields[:cursor] = cursor if cursor
      page = query_request(fixture, "blocklist_entries", **fields)
      raise "blocklist_entries #{name}: #{page.code} #{page.text}" unless page.code.zero?

      items.concat(page.body.fetch("items").map { |item| item.is_a?(Hash) ? item.fetch("entry") : item })
      cursor = page.body["next_cursor"]
      return items unless cursor
    end
  end

  # Does:  Orders canonical entries as the daemon lists them: IPv4 hosts, IPv6 hosts, IPv4 ranges, IPv6 ranges, each by address then prefix.
  def list_order(entries)
    entries.sort_by do |entry|
      address = IPAddr.new(entry)
      host = address.prefix == (address.ipv4? ? 32 : 128)
      [(host ? 0 : 2) + (address.ipv4? ? 0 : 1), address.to_i, address.prefix]
    end
  end

  # Does:  Writes a deterministic list file with tests/tools/list_fixture.rb into dir and returns its path and the tool's printed facts.
  def list_fixture_file(dir, name, **counts)
    path = File.join(dir, name)
    tool = File.expand_path("../tools/list_fixture.rb", __dir__)
    result = command("ruby", tool, path, *counts.map { |key, value| "#{key}=#{value}" }, seconds: 120)
    facts = require_success(result, "write list file #{name}").split.filter_map { |pair| pair.split("=", 2) if pair.include?("=") }.to_h
    [path, facts]
  end

  # Does:  Runs a host command inside a fixture's network namespace within a time limit.
  def netns_command(fixture, *args, seconds: 10)
    command("ip", "netns", "exec", fixture.fetch(:unit_prefix), *args, seconds: seconds)
  end

  # Does:  Runs the client in a fixture's namespace with table output, optionally with extra environment assignments.
  def list_cli(fixture, *args, env: [], seconds: 30)
    prefix = env.empty? ? [] : ["env", *env]
    netns_command(fixture, *prefix, executable, "--socket", fixture_socket(fixture), *args, seconds: seconds)
  end

  # Does:  Links a peer namespace to the fixture's by a veth pair, listens on the fixture side and returns connect probes from both sides.
  def traffic_peer(fixture, hosts:, peers:)
    namespace = fixture.fetch(:unit_prefix)
    peer = "#{namespace}-peer"
    require_success(command("ip", "netns", "add", peer), "create the peer namespace")
    on_exit { require_success(command("ip", "netns", "delete", peer), "delete the peer namespace") }
    require_success(command("ip", "-n", namespace, "link", "add", "f2z-host", "type", "veth", "peer", "name", "f2z-peer", "netns", peer),
                    "link the fixture and peer namespaces")
    { namespace => [hosts, "f2z-host"], peer => [peers, "f2z-peer"] }.each do |space, (addresses, link)|
      addresses.each do |address|
        require_success(command("ip", "-n", space, "address", "add", address, "dev", link, "nodad"), "address #{link} with #{address}")
      end
    end
    [[namespace, "f2z-host"], [peer, "f2z-peer"], [peer, "lo"]].each do |space, link|
      require_success(command("ip", "-n", space, "link", "set", link, "up"), "bring up #{link}")
    end
    listening = hosts.map { |address| address.split("/").first }
    background "ip", "netns", "exec", namespace, "ruby", "-rsocket", "-e", LISTENER, PROBE_PORT.to_s, *listening, out: File::NULL, err: File::NULL
    probe = ->(space, source, target) { command("ip", "netns", "exec", space, "ruby", "-rsocket", "-e", PROBE, source, target, PROBE_PORT, 1.5).output.strip }
    local = ->(source, target) { probe.call(namespace, source, target) }
    wait_until(10, "the fixture listener") { listening.all? { |address| local.call(address, address) == "open" } }
    { peer: peer, reach: ->(source, target) { probe.call(peer, source, target) }, local: local }
  end

  # Does:  Starts the echo-and-probe agent in a namespace and returns a call that sends it one operation over its items.
  def agent(namespace)
    io = IO.popen(["ip", "netns", "exec", namespace, "ruby", "-e", AGENT], "r+")
    on_exit do
      Process.kill("KILL", io.pid)
      io.close
    end
    lambda do |op, items|
      io.puts JSON.generate(op: op, items: items)
      reply = JSON.parse(Timeout.timeout(30) { io.gets } || raise("the agent in #{namespace} stopped"))
      raise "agent #{op}: #{reply['error']}" if reply.key?("error")

      reply.fetch("result")
    end
  end

  # Does:  Repeats the block until it gives the expected value or the time ends, and returns what it gave last.
  def observe(expected, seconds = 8)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    loop do
      seen = yield
      return seen if seen == expected || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.1
    end
  end

  # Does:  Judges a map of outcomes against the wanted one and names each entry that differs.
  def tally(seen, wanted)
    wrong = wanted.keys.reject { |name| seen[name] == wanted[name] }
    [!wanted.empty? && wrong.empty?,
     "#{wanted.size - wrong.size} of #{wanted.size} as expected#{wrong.map { |name| "; #{name}: #{seen[name]}" }.join}"]
  end

  # Does:  Puts a client behind a router namespace, and a server if addresses are given, around a fixture's namespace, which forwards.
  # Holds: A banned client address is never on a link of this host, so a ban cannot stop the neighbour discovery the path needs.
  def routed_network(fixture, clients:, servers: [], client_prefixes: [])
    host = fixture.fetch(:unit_prefix)
    client = "#{host}-c"
    router = "#{host}-r"
    server = "#{host}-s"
    ip = ->(*args) { require_success(command("ip", *args), "ip #{args.join(' ')}") }
    [client, router, (server unless servers.empty?)].compact.each do |space|
      ip.call("netns", "add", space)
      on_exit { require_success(command("ip", "netns", "delete", space), "delete namespace #{space}") }
      ip.call("-n", space, "link", "set", "lo", "up")
    end
    links = [[client, "f2z-c", router, "f2z-rc"], [router, "f2z-rh", host, "f2z-hr"]]
    links << [host, "f2z-hs", server, "f2z-s"] unless servers.empty?
    links.each { |near, a, far, b| ip.call("-n", near, "link", "add", a, "type", "veth", "peer", "name", b, "netns", far) }
    address = ->(space, link, text) { ip.call("-n", space, "address", "add", "#{text}/#{text.include?(':') ? 64 : 24}", "dev", link, "nodad") }
    clients.each { |text| address.call(client, "f2z-c", text) }
    %w[198.51.100.1 2001:db8:c::1].each { |text| address.call(router, "f2z-rc", text) }
    %w[192.0.2.2 2001:db8:a::2].each { |text| address.call(router, "f2z-rh", text) }
    ROUTED_HOST.each_value { |text| address.call(host, "f2z-hr", text) }
    unless servers.empty?
      %w[203.0.113.1 2001:db8:5::1].each { |text| address.call(host, "f2z-hs", text) }
      servers.each { |text| address.call(server, "f2z-s", text) }
    end
    links.each do |near, a, far, b|
      ip.call("-n", near, "link", "set", a, "up")
      ip.call("-n", far, "link", "set", b, "up")
    end
    routes = [[client, "default", "via", "198.51.100.1"], [client, "default", "via", "2001:db8:c::1"],
              [router, "default", "via", "192.0.2.1"], [router, "default", "via", "2001:db8:a::1"],
              [host, "198.51.100.0/24", "via", "192.0.2.2"], [host, "2001:db8:c::/64", "via", "2001:db8:a::2"]]
    routes.push([server, "default", "via", "203.0.113.1"], [server, "default", "via", "2001:db8:5::1"]) unless servers.empty?
    client_prefixes.each { |prefix| routes.push([router, prefix, "dev", "f2z-rc"], [host, prefix, "via", "192.0.2.2"]) }
    routes.each do |space, destination, kind, hop|
      ip.call("-n", space, *(hop.include?(":") ? ["-6"] : []), "route", "add", destination, kind, hop)
    end
    [host, router].each do |space|
      ip.call("netns", "exec", space, "sh", "-c",
              "echo 1 > /proc/sys/net/ipv4/ip_forward && echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
    end
    { client: client, router: router, server: (server unless servers.empty?) }
  end

  # Does:  Rewrites destinations in this host's prerouting from a table of the proof's own, and masquerades what the server opens.
  def publish_ports(fixture, forwards)
    rules = forwards.flat_map do |address, port, target, target_port|
      family = address.include?(":") ? "ip6" : "ip"
      to = address.include?(":") ? "[#{target}]:#{target_port}" : "#{target}:#{target_port}"
      %w[tcp udp].map { |proto| "#{family} daddr #{address} #{proto} dport #{port} dnat #{family} to #{to}" }
    end
    file = "#{scratch_dir("publish-#{fixture.fetch(:unit_prefix)}")}/rules.nft"
    File.write file, <<~NFT
      table inet proof_nat {
        chain prerouting {
          type nat hook prerouting priority -100; policy accept;
          #{rules.join("\n    ")}
        }
        chain postrouting {
          type nat hook postrouting priority 100; policy accept;
          oifname "f2z-hr" masquerade
        }
      }
    NFT
    netns_nft(fixture, "-f", file)
  end

  def netns_nft(fixture, *args)
    require_success(netns_command(fixture, "nft", *args, seconds: 120), "nft #{args.first(4).join(' ')}")
  end

  # Does:  Reads the daemon's own table through the given nft call as chain attributes, each chain's rules and each set's elements.
  # Holds: Handles, counters and the time left on an element are left out, so two reads of one state compare equal.
  def daemon_table(nft)
    named = JSON.parse(nft.call("-j", "list", "tables")).fetch("nftables").filter_map { |object| object["table"] }
    table = named.find { |row| row.fetch("family") == "inet" && row.fetch("name").start_with?("f2z_") }
    return { name: nil, chains: {}, rules: {}, sets: {} } unless table

    name = table.fetch("name")
    found = { name: name, chains: {}, rules: {}, sets: {} }
    JSON.parse(nft.call("-j", "list", "table", "inet", name)).fetch("nftables").each do |object|
      if (chain = object["chain"])
        found[:chains][chain.fetch("name")] = chain.values_at("type", "hook", "prio", "policy")
        found[:rules][chain.fetch("name")] ||= []
      elsif (rule = object["rule"])
        (found[:rules][rule.fetch("chain")] ||= []) << JSON.generate(rule.fetch("expr").reject { |part| part.key?("counter") })
      elsif (set = object["set"])
        found[:sets][set.fetch("name")] = set.fetch("elem", []).map { |entry| set_element(entry) }.sort
      end
    end
    found
  end

  def set_element(entry)
    entry = entry.fetch("elem").fetch("val") if entry.is_a?(Hash) && entry.key?("elem")
    return entry.fetch("range").join("-") if entry.is_a?(Hash) && entry.key?("range")

    standing_element(entry)
  end

  # Does:  Says which of the two layouts the table holds, by its chains, hooks and fixed rules, or describes what else it holds.
  def layout_of(table)
    fixed = ->(chain) { table[:rules].fetch(chain, []).reject { |rule| range_rule?(rule) } }
    shared = lambda do |chain|
      rules = fixed.call(chain)
      rules.size == 3 && rules[0].include?('"@banned_ipv6"') && rules[1].include?('"@banned_ipv4"') &&
        rules[0..1].all? { |rule| rule.include?('"drop"') } && rules[2].include?('"jump":{"target":"standing"}')
    end
    hooked = ->(chain, hook) { table[:chains].fetch(chain, []).drop(1) == [hook, -1, "accept"] }
    into = ->(chain) { fixed.call(chain).size == 1 && table[:rules].fetch(chain).size == 1 && fixed.call(chain)[0].include?('"jump":{"target":"banned"}') }
    names = table[:chains].keys.sort
    return "host" if names == %w[input standing] && hooked.call("input", "input") && shared.call("input")

    redirected = ['"key":"status"', '"dnat"', '"key":"direction"', '"original"']
    return "published" if names == %w[banned input published standing] && table[:chains]["banned"].compact.empty? &&
                          shared.call("banned") && hooked.call("input", "input") && into.call("input") &&
                          hooked.call("published", "forward") && into.call("published") &&
                          redirected.all? { |part| fixed.call("published")[0].include?(part) }

    "other: #{table[:rules].map { |chain, rules| "#{chain}=#{rules.size}" }.join(',')}"
  end

  # Does:  Tells the rule of one timed range from the fixed rules: it drops and names no set.
  def range_rule?(rule) = rule.include?('"drop"') && !rule.include?('"@')

  # Does:  Gives every ban the table enforces, wherever the layout keeps it: active addresses, range rules and standing sets.
  # Holds: The two slots of a range or ignore set count as one, because a rebuild moves entries between them.
  def ban_content(table)
    ranges = %w[input banned].flat_map { |chain| table[:rules].fetch(chain, []).select { |rule| range_rule?(rule) } }
    standing = table[:sets].reject { |name, _| name.start_with?("banned_") || name == "standing_marker" }
                           .group_by { |name, _| name.sub(/_[ab]\z/, "") }
                           .transform_values { |slots| slots.flat_map(&:last).uniq.sort }
    { "addresses" => table[:sets].values_at("banned_ipv4", "banned_ipv6").compact.flatten.sort,
      "ranges" => ranges.sort, "standing" => standing }
  end

  # Does:  Reads the coverage line and JSON value from status and lookup, as text and JSON; "absent" is a reply without the key.
  def coverage_view(fixture, address)
    [["status"], ["lookup", address]].to_h do |verb|
      text = require_success(list_cli(fixture, *verb), "read #{verb.first}")
      lines = text.lines.map { |line| line.gsub(/[│┃|]/, " ").split.join(" ") }.grep(/\A(?:Covers|Coverage):/)
      json = proof_json(fixture.fetch(:client).call(*verb), "read #{verb.first} as JSON")
      [verb.first, [lines, json.fetch("coverage", "absent")]]
    end
  end

  # Does:  Gives the view that both commands must show for one line and JSON value, or no line and no key for nil.
  def coverage_expected(line, value)
    %w[status lookup].to_h { |verb| [verb, [line ? [line] : [], value || "absent"]] }
  end

  # Does:  Gives the strace prefix that records the named system calls, sendto whole, and can fail or delay one numbered call.
  # Holds: With -D the tracer is not the unit's main process, so readiness and the identity check still see the daemon.
  def sendto_trace(path, follow: true, inject: nil, calls: "sendto", on: "sendto")
    argv = ["/usr/bin/strace", "-D", "-qq", "-xx", "-s", "16000000", "-e", "trace=#{calls}", "-e", "verbose=none", "-o", path]
    argv += ["-f", "--seccomp-bpf"] if follow
    argv += ["-e", "inject=#{on}:#{inject}"] if inject
    argv
  end

  # Does:  Reads a trace as one entry per sendto or setsockopt: its thread, its number there, sent bytes and whether strace made it fail.
  # Why: strace counts the calls that an injection's when= selects separately for each thread and each system call.
  # Why: A layout batch is megabytes on one line, so the bytes are matched by a character class, which does not backtrack.
  def traced_calls(path)
    counts = Hash.new(0)
    last = {}
    calls = []
    File.foreach(path) do |line|
      if (match = line.match(/\A(?:(\d+)\s+)?(sendto|setsockopt)\((?:\d+, "([\\x\h]*)")?/))
        thread, name, sent = match.captures
        key = [thread, name]
        counts[key] += 1
        bytes = [sent.to_s.gsub("\\x", "")].pack("H*")
        last[key] = { call: name, thread: thread, number: counts[key], bytes: bytes, injected: line.include?("(INJECTED)") }
        calls << last[key]
      elsif (match = line.match(/\A(\d+)\s+<\.\.\. (sendto|setsockopt) resumed.*\(INJECTED\)/))
        last.fetch(match.captures)[:injected] = true
      end
    end
    calls
  end

  def sendto_calls(path) = traced_calls(path).select { |call| call.fetch(:call) == "sendto" }

  # Does:  Tells the netlink batch that adds or removes the chain for published ports: a batch start (type 16) that names it.
  def layout_batch?(call) = netlink_type(call) == 0x10 && call.fetch(:bytes).include?("published\0".b)

  def netlink_type(call) = call.fetch(:bytes).byteslice(4, 2).to_s.ljust(2, "\0").unpack1("S")

  # Does:  Starts one connect attempt from source to target every 100 ms in the peer namespace; the lambda returned stops it and gives each outcome.
  def probe_series(network, source, target)
    @series = (@series || 0) + 1
    dir = scratch_dir "series-#{@series}"
    out = "#{dir}/outcomes"
    stop = "#{dir}/stop"
    File.write out, ""
    pid = background("ip", "netns", "exec", network.fetch(:peer), "ruby", "-rsocket", "-e", SERIES, source, target, PROBE_PORT.to_s, out, stop)
    wait_until(5, "the peer to complete a traffic sample") { !File.zero?(out) }
    lambda do
      bytes = File.size(out)
      wait_until(5, "the peer to complete a final traffic sample") { File.size(out) > bytes }
      File.write stop, ""
      Process.wait(pid)
      File.readlines(out, chomp: true)
    end
  end

  def operator_fixture(metrics: false, log: false, ignore: nil, missing: false, log_only_short: false)
    fixture = firewall_fixture("nftables")
    config = fixture.fetch(:config)
    dir = File.dirname(config)
    socket = "#{dir}/fail2zig.sock"
    FileUtils.chown "fail2zig", "fail2zig", dir
    text = File.read(config)
    text = text.sub("metrics_enabled = false", "metrics_enabled = true") if metrics
    log_file = "#{dir}/proof-daemon.log"
    text = text.sub("[global]\n", "[global]\nlog_target = \"#{log_file}\"\nlog_format = \"json\"\n") if log
    text = text.sub("[defaults]\n", "[defaults]\nignoreip = [\"#{ignore}\"]\n") if ignore
    text = text.sub("[jails.short]\n", "[jails.short]\nenforce = false\n") if log_only_short
    File.unlink(fixture.fetch(:short)) if missing
    File.write config, text
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start isolated operator fixture")
    fixture.merge(socket: socket, state: "#{dir}/state.sqlite", log_file: log_file)
  end

  def operator_bundle(fixture, output, lines: 0)
    fail2zig "support-bundle", "--config", fixture.fetch(:config), "--socket", fixture.fetch(:socket),
             "--log-lines", lines.to_s, "--out", output, as: "fail2zig"
  end

  def stopped_fixture(fixture, unit = fixture.fetch(:unit))
    require_success(command("systemctl", "stop", unit), "stop isolated daemon")
  end

  # Does:  Runs scratch SQL with a bounded lock wait and names the operation if it fails.
  def fixture_sql(state, statement, readonly: true, context: "run fixture SQL")
    flags = readonly ? ["-readonly"] : []
    require_success(command("sqlite3", "-batch", "-bail", "-cmd", ".timeout 5000", *flags, state, statement), context)
  end

  # Does:  Holds SQLite's shared-memory locks, bytes 120 to 127 of the -shm file, so neither connection of the daemon can read or write.
  def with_storage_locked(state)
    File.open("#{state}-shm", "r+b") do |file|
      (120..127).each do |byte|
        wait_until(8, "the daemon to release a storage lock") do
          file.fcntl(Fcntl::F_SETLK, [Fcntl::F_WRLCK, IO::SEEK_SET, byte, 1, 0].pack("s!s!x4q!q!i!x4"))
          true
        rescue Errno::EACCES, Errno::EAGAIN
          false
        end
      end
      yield
    end
  end

  # Holds: Fresh and upgraded state have the page size and rooted tables and indexes priced by the intake budget.
  def assert_capacity_layout(state)
    shape = fixture_sql(state, <<~SQL).lines.map(&:strip)
      PRAGMA page_size;
      SELECT type, count(*) FROM sqlite_schema WHERE rootpage > 0 GROUP BY type ORDER BY type;
    SQL
    raise "review the storage page budget for this schema: #{shape.inspect}" unless shape == ["4096", "index|26", "table|47"]
  end

  def fixture_file_committed?(state, jail, path)
    name = jail.gsub("'", "''")
    file = path.gsub("'", "''")
    # Why: The status source view reports continuity and rejection evidence, so ordinary input is observed in its committed cursor.
    offset = fixture_sql(state, <<~SQL).strip
      SELECT json_extract(CAST(cursor AS TEXT), '$.offset')
      FROM source_cursors WHERE jail='#{name}' AND path='#{file}';
    SQL
    offset == File.size(path).to_s
  end

  # Does:  Changes a stopped daemon's scratch state as the service account, so any file SQLite creates beside it stays the daemon's.
  def fixture_write(state, statement)
    require_success(command("sqlite3", "-batch", "-bail", state, statement, as: "fail2zig"), "change stopped scratch SQLite state")
  end

  # Does:  Gives the stored scope of one IPv4 host as an SQL blob literal: the set byte 1, then the address in network order.
  def fixture_host_scope(address)
    "x'01#{address.split('.').map { |octet| format('%02X', Integer(octet, 10)) }.join}'"
  end

  def assert_fixture_start_refused(fixture, suffix)
    unit = "#{fixture.fetch(:unit_prefix)}-#{suffix}.service"
    started = fixture.fetch(:launch).call(unit)
    fixture_refused_exit(unit, started)
  end

  def fixture_refused_exit(unit, started)
    exit_code = Integer(require_success(command("systemctl", "show", unit, "--property=ExecMainStatus", "--value"), "read daemon exit"))
    [!started.success? && exit_code == 1, exit_code]
  end

  def release_installer_fixture
    tools = scratch_dir "installer-tools"
    assets = scratch_dir "fixture-assets"
    target = scratch_dir "fixture-target"
    temp = scratch_dir "fixture-tmp"
    trace = "#{tools}/downloads"
    File.write "#{tools}/uname", "#!/bin/sh\nprintf '%s\\n' \"$PROOF_MACHINE\"\n"
    File.write "#{tools}/curl", <<~'RUBY'
      #!/usr/bin/ruby
      url = ARGV.last
      name = File.basename(url)
      abort "unexpected download URL" unless url.start_with?("https://github.com/") && name.match?(/\A[\w.-]+\z/)
      File.write(ENV.fetch("PROOF_TRACE"), name + "\n", mode: "a")
      File.binwrite(ARGV.fetch(ARGV.index("-o") + 1), File.binread(File.join(ENV.fetch("PROOF_ASSETS"), name)))
    RUBY
    %w[uname curl].each { |name| File.chmod 0o755, "#{tools}/#{name}" }
    names = %w[fail2zig-v0.4.12-x86_64-linux-musl fail2zig-v0.4.12-aarch64-linux-musl fail2zig.service
               fail2zig.toml.example fail2zig.1 fail2zig.toml.5 LICENSE SQLITE-NOTICE.md]
    names.each { |name| File.write("#{assets}/#{name}", "fixture #{name}\n") }
    manifest = names.map { |name| "#{Digest::SHA256.file("#{assets}/#{name}").hexdigest}  #{name}\n" }.join
    File.write "#{assets}/SHA256SUMS", manifest
    install = File.expand_path("../../scripts/install.sh", __dir__)
    run = lambda do |machine|
      File.write trace, ""
      result = command "env", "PATH=#{tools}:/usr/sbin:/usr/bin:/sbin:/bin", "TMPDIR=#{temp}",
                       "PROOF_TRACE=#{trace}", "PROOF_ASSETS=#{assets}", "PROOF_MACHINE=#{machine}",
                       "FAIL2ZIG_PREFIX=#{target}/prefix", "FAIL2ZIG_CONFIG_DIR=#{target}/config",
                       "FAIL2ZIG_SYSTEMD_DIR=#{target}/units", "bash", install, "--dry-run", "--version", "v0.4.12", seconds: 25
      [result, File.readlines(trace, chomp: true), Dir.empty?(target) && Dir.empty?(temp)]
    end
    [run, assets, manifest]
  end

  def migration_source_database(source, jail)
    fixture_sql(source, <<~SQL, readonly: false)
      CREATE TABLE fail2banDb(version INTEGER); INSERT INTO fail2banDb VALUES(4);
      CREATE TABLE jails(name TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL);
      CREATE TABLE logs(jail TEXT,path TEXT,firstlinemd5 TEXT,lastfilepos INTEGER);
      CREATE TABLE bans(jail TEXT,ip TEXT,timeofban INTEGER,bantime INTEGER,bancount INTEGER,data JSON);
      CREATE TABLE bips(ip TEXT,jail TEXT,timeofban INTEGER,bantime INTEGER,bancount INTEGER,data JSON,PRIMARY KEY(ip,jail));
      INSERT INTO jails VALUES('#{jail}',1);
    SQL
  end

  def migration_run_fixture(backend: "nftables", name: backend, log_only: false, permanent: false, permanent_count: nil, legacy_stage: false)
    daemon = firewall_fixture(backend, name: name)
    directory = name == "nftables" ? "migration" : "migration-#{name}"
    paths = scratch_dir directory, owner: "fail2zig", mode: 0o700
    source = "#{paths}/source.sqlite"
    destination = "#{File.dirname(daemon.fetch(:config))}/state.sqlite"
    socket = "#{File.dirname(daemon.fetch(:config))}/fail2zig.sock"
    runtime = "#{paths}/source.sock"
    plan = "#{paths}/plan.json"
    peer = "192.0.2.179"
    protected_peer = "192.0.2.180"
    migration_source_database(source, "live")
    now = Time.now.to_i
    permanent_count = permanent_count || (permanent ? 1 : 0)
    peer_term = permanent_count >= 1 ? -1 : 600
    protected_term = permanent_count >= 2 ? -1 : 600
    fixture_sql(source, <<~SQL, readonly: false)
      INSERT INTO bans VALUES('live','#{peer}',#{now},#{peer_term},1,'{}');
      INSERT INTO bans VALUES('live','#{protected_peer}',#{now},#{protected_term},1,'{}');
      INSERT INTO bips VALUES('#{peer}','live',#{now},#{peer_term},1,'{}');
      INSERT INTO bips VALUES('#{protected_peer}','live',#{now},#{protected_term},1,'{}');
    SQL
    FileUtils.chown "fail2zig", "fail2zig", source
    File.write "#{paths}/jail.conf", <<~INI
      [live]
      enabled = true
      backend = polling
      filter = sshd
      logpath = #{daemon.fetch(:live)}
      banaction = #{backend}-multiport
    INI
    run_migrate = lambda do |binary, *args|
      # Why: Verified rollback must see the fixture's running source process. Cutover needs an isolated process list.
      if args.first == "rollback" && args.include?("--source-verified")
        next command(binary, "migrate", *args, as: "fail2zig", seconds: 60)
      end
      command "unshare", "--pid", "--fork", "--mount-proc", "--kill-child=KILL",
              "setpriv", "--reuid=#{uid("fail2zig")}", "--regid=#{Etc.getgrnam("fail2zig").gid}", "--clear-groups",
              binary, "migrate", *args, seconds: 60
    end
    migrate = ->(*args) { run_migrate.call(executable, *args) }
    old_binary = ENV.fetch("FAIL2ZIG_OLD_BIN") if legacy_stage
    old_migrate = ->(*args) { run_migrate.call(old_binary, *args) } if legacy_stage
    prepare_migration = legacy_stage ? old_migrate : migrate
    require_success(prepare_migration.call("plan", "--source-dir", paths, "--source-db", source, "--staging-dir", paths,
                                 "--runtime-socket", runtime, "--out", plan, "--continuity", "reset-replay",
                                 "--replay-window", "60"), "plan fixture cutover")
    invoke = lambda do |verb, *args|
      migrate.call(verb, "--plan", plan, "--state-file", destination, "--staging-dir", paths,
                    "--backend", backend, "--socket", socket, *args)
    end
    if log_only
      config = daemon.fetch(:config)
      File.write config, File.read(config).sub("[defaults]\n", "[defaults]\nenforce = false\n")
    end
    initialized = "#{daemon.fetch(:unit_prefix)}-init.service"
    if legacy_stage
      require_success(daemon.fetch(:launch).call(initialized, daemon.fetch(:config), binary: old_binary), "initialize schema-29 destination with 0.4.14")
    else
      require_success(daemon.fetch(:launch).call(initialized), "initialize destination native state")
    end
    stopped_fixture daemon, initialized
    staged_run_id = nil
    if legacy_stage
      staged = old_migrate.call("cutover", "--plan", plan, "--state-file", destination, "--staging-dir", paths,
                                "--backend", backend, "--socket", socket)
      line = staged.output.lines.find { |entry| entry.start_with?("{") }
      raise "0.4.14 cutover did not stage fixture run: exit=#{staged.status.exitstatus}; #{staged.output.lines.first(3).join}" unless staged.status.exitstatus == 3 && line
      report = JSON.parse(line)
      raise "0.4.14 cutover report was not staged: #{report.inspect}" unless report.fetch("state") == "staged"
      staged_run_id = report.fetch("run_id")
    end
    { daemon: daemon, invoke: invoke, peer: peer, protected_peer: protected_peer, socket: socket, runtime: runtime, source: source,
      paths: paths, plan: plan, destination: destination, migrate: migrate, staged_run_id: staged_run_id }
  end

  def local_installer(configs, target, dry_run: true)
    install = File.expand_path("../../scripts/install.sh", __dir__)
    payload = scratch_dir "installer-binary"
    FileUtils.cp executable, "#{payload}/fail2zig", preserve: true
    mode = dry_run ? ["--dry-run"] : []
    lambda do
      command "env", "FAIL2ZIG_PREFIX=#{target}/prefix", "FAIL2ZIG_SYSTEMD_DIR=#{target}/units",
              "FAIL2ZIG_CONFIG_DIR=#{configs}", "bash", install, *mode, "--local-bin", payload, seconds: 30
    end
  end

  def installer_runtime_root
    directory = Dir.mktmpdir("f2z-proof-install.", "/var/lib")
    on_exit { FileUtils.remove_entry_secure(directory) }
    directory
  end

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

  def check_command(name, exit_code, required, excluded)
    check(name) do
      result = yield
      status = result.status
      passed = status.exitstatus == exit_code &&
               (!required || result.output.include?(required)) && (!excluded || !result.output.include?(excluded))
      observed = status.signaled? ? "signal #{status.termsig}" : "exit #{status.exitstatus}"
      [passed, passed && !required ? observed : "#{observed}: #{result.first_line}"]
    end
  end

  def check(name)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    passed, observed = yield
    record(passed, name, observed, started)
  rescue StandardError => e
    record(false, name, "#{e.class}: #{e.message}", started)
  end

  def record(passed, name, observed, started)
    @failed ||= !passed
    if ENV[EVENT_ENV] == "1"
      seconds = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      observation = observed.to_s.encode(Encoding::UTF_8, invalid: :replace, undef: :replace)
      report_event("case", passed: !!passed, name: name, observed: observation, seconds: seconds)
    else
      puts [passed ? "PASS" : "FAIL", name, observed].join("\t")
    end
  end

  def report_event(type, **fields)
    return unless ENV[EVENT_ENV] == "1"

    puts EVENT_PREFIX + JSON.generate(type: type, **fields)
    $stdout.flush
    nil
  end

  def refuse_to_run(reason)
    warn "refusing to run: #{reason}"
    exit 2
  end
end
