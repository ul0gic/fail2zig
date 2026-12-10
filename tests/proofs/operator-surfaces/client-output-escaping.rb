#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves configured values and daemon-reported status text carrying terminal escapes or newlines reach the operator escaped.
# Holds: The daemon under test is a log-only transient unit in its own namespace and the status peer is a private scratch listener.

require "io/console"
require "json"
require "pty"
require "securerandom"
require_relative "../proof"

module StatusFixture
  UNIT = "\e[31m\u202e\u009b\nNLINJ\tTABINJ\x7f\u2066\r\u0085\u200e\u061c\a".freeze
  SHORT = %W[\e \x7f \u0085 \u009b \u202e \u2066 \u200e \u061c \a \b \x00].freeze
  TINY = %W[\e \x7f \a \b \x00].freeze

  # Does:  Builds a status reply whose every drawn string carries hostile bytes: :short fits eighty columns boxed, :long and :wide do not.
  # Holds: The boxed repair row needs more than eighty columns, so :short has no repair and :wide (read on a wide terminal) has one.
  def self.status(size, variant)
    n = -1
    text = lambda do |tag, kind = :plain|
      n += 1
      next "#{tag}#{UNIT * 4}" if size == :long
      next TINY[n % TINY.size] if kind == :tiny

      "#{tag}#{SHORT[n % SHORT.size]}#{SHORT[(n + 5) % SHORT.size] if kind == :wide}"
    end
    marked = ->(tag, mark) { size == :long ? text.call(tag) : "#{tag}\e#{mark == "NLINJ" ? "\n" : "\t"}#{mark}" }
    source = lambda do |state, extra = {}|
      { jail: text.call("j", :tiny), kind: text.call("k", :tiny), path: text.call("p", :tiny), on_truncation: text.call("t", :wide),
        state: state, cause: text.call("c", :tiny), inode: 77, committed_offset: 4096, observed_size: 8192 }.merge(extra)
    end
    repair = size == :short ? {} : { repair: text.call("fix", :wide) }
    last_loss = { sequence: 9, jail: text.call("j", :tiny), path: text.call("p", :tiny), wall_us: 1_700_000_000_000_000,
                  reason: text.call("lr", :tiny), inode: 5, committed_offset: 10, observed_size: 20 }
    sources = [
      source.call("paused", { loss_reason: text.call("r", :tiny), loss_events: 2, last_loss: last_loss,
                              oversized_rejections: 3, **repair }),
      source.call("paused", { resolver_cause: text.call("rc", :tiny), held_ms: 61_000 }),
      source.call("missing", { path: nil }),
      source.call("limited", { unread_files: 4 }),
      source.call("waiting"),
      source.call("broken"),
    ]
    first = variant == :a
    standing = {
      available: first, entries: 1500, ceiling: 100_000, ceiling_setting: text.call("cs", :wide), promotions_waiting: 7, pending: 3,
      text.call("key") => 1,
      load: { name: text.call("ln"), state: "removing", percent: 55 },
    }
    standing[:unavailable_cause] = text.call("uc") unless first
    standing[:sets] = [
      { name: text.call("n"), family: text.call("f"), entries: 700, confirmed: true, confirmed_us: 1_700_000_000_000_000,
        loaded_us: 1_700_000_000_000_000, reload: nil },
      { name: text.call("n"), family: text.call("f"), entries: 800, confirmed: false, confirmed_us: nil, loaded_us: nil,
        reload: { percent: 40 } },
    ] if first
    JSON.generate({
      version: marked.call("v", "NLINJ"), uptime_seconds: 93_784, memory_bytes_used: 52_428_800, memory_bytes_limit: 268_435_456,
      memory_admission_bytes: 134_217_728, active_bans: 12, total_bans: 3456, knowledge: marked.call("kn", "TABINJ"),
      confirmed_at_us: 1_700_000_000_000_000, knowledge_age_ms: 1500, pending_bans: 2, oldest_pending_ms: 900, overdue_removals: 1,
      oldest_overdue_ms: 4000, overdue_bookkeeping: 1, parse_rate: 12.5, protection: first ? "degraded" : text.call("pr", :wide),
      protection_cause: first ? text.call("pc", :wide) : nil, backend: text.call("b", :wide), jails_active: 3,
      generation: text.call("g", :wide), storage: text.call("s", :wide), cause: text.call("ca", :wide), sqlite_code: 10,
      next_retry_ms: 1234, unhealthy_sources: 2, effect_backend: text.call("eb", :wide), effect_stage: text.call("es", :wide),
      effect_cause: text.call("ec", :wide), effect_mutation: text.call("em", :wide), effects_uncertain: true, overdue_effects: 2,
      worker_busy: true, worker_stalled: true, worker_busy_age_ms: 3000, worker_heartbeat_age_ms: 8000, clock_uncertain: true,
      expiry_overdue: true, expiry_uncertain: true, next_committed_expiry_us: 1_700_000_100, paused_sources: 2, missing_sources: 1,
      state_file_bytes: 1_048_576, state_file_pages: 256, state_file_max_pages: 1024, state_file_used_pages: 200,
      state_file_capacity_pages: 900, state_file_owed_pages: 40, intake: text.call("in"), intake_cause: text.call("ic"),
      waiting_sources: 2, host_addresses: text.call("ha", :wide), host_addresses_cause: text.call("hc"), pool_sample_available: true,
      pool_sample_pending: true, pool_sample_as_of_us: 1_700_000_000_000_000, pool_tracked: 120, pool_banned: 12,
      pool_tracking_limit: 4096, pool_ban_limit: 1000, active: { held: 12, cap: 1000 }, standing: standing,
      records: { retention_asked_s: 604_800, retention_held_s: size == :long ? 86_400 : 604_800, records_since_us: 1_699_000_000_000_000 },
      sources: sources, schema_version: 1
    })
  end

  # Does:  Builds the one page of continuity loss events the details view asks for after the status reply.
  def self.loss(size)
    unit = size == :long ? UNIT * 2 : "\e\u202e"
    items = [1, 2].map do |i|
      { sequence: i, jail: "lj#{i}#{unit}", path: "lp#{i}#{unit}", wall_us: 1_700_000_000_000_000 + i, reason: "lr#{i}#{unit}",
        inode: 100 + i, committed_offset: 5000 * i, observed_size: 9000 * i }
    end
    JSON.generate(items: items, next_cursor: nil)
  end

  # Does:  Serves status (tag 0) and the continuity query (tag 7) on a scratch socket, one request a connection, refusing any other.
  # Holds: A reply is a four-byte little-endian length, the tag byte, a four-byte payload length and the payload; refused tags are listed.
  def self.serve(path, status, page)
    unexpected = []
    server = UNIXServer.new(path)
    thread = Thread.new do
      loop do
        connection = server.accept
        begin
          tag = connection.read(connection.read(4).unpack1("V")).getbyte(0)
          body = tag == 0 ? status : page
          unexpected << tag unless [0, 7].include?(tag)
          connection.write([5 + body.bytesize].pack("V") + [0].pack("C") + [body.bytesize].pack("V") + body.b)
        rescue SystemCallError, NoMethodError
          unexpected << "request"
        ensure
          connection.close
        end
      end
    end
    yield
    unexpected
  ensure
    thread&.kill
    server&.close
  end

  # Does:  Names each way the output still carries a raw hostile byte: control, C1, bidirectional, or an injected line or field.
  def self.raw_bytes(output)
    bytes = output.b
    found = []
    found << "C0 control byte" if bytes.match?(/[\x00-\x08\x0b-\x1f\x7f]/n)
    found << "C1 control" if bytes.match?(/\xC2[\x80-\x9F]/n)
    found << "bidirectional control" if bytes.match?(/\xD8\x9C|\xE2\x80[\x8E\x8F\xAA-\xAE]|\xE2\x81[\xA6-\xA9]/n)
    found << "injected line" if bytes.include?("\nNLINJ")
    found << "injected field" if bytes.include?("\tTABINJ")
    found
  end
end

Proof.run "CTL-089" do
  unit = "f2z-proof-escape-#{SecureRandom.hex(4)}.service"
  run_dir = scratch_dir "run", owner: "fail2zig", mode: 0o750
  logs = scratch_dir "logs"
  socket = "#{run_dir}/fail2zig.sock"
  config = "#{run_dir}/config.toml"
  hostile = "#{logs}/a\e[31mb\nc.log"
  plain = "#{logs}/plain.log"

  # Why: The config reader keeps a raw ESC byte and decodes the \n escape in a basic string, so the daemon stores both control bytes.
  hostile_toml = "#{logs}/a\e[31mb\\nc.log"
  File.write config, <<~TOML
    [global]
    native_ingestion = true
    state_file = "#{run_dir}/state.sqlite"
    socket_path = "#{socket}"
    metrics_enabled = false
    [defaults]
    enforce = false
    [jails.hostile]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{hostile_toml}"]
    [jails.ordinary]
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{plain}"]
  TOML

  on_exit do
    command "systemctl", "stop", unit
    command "systemctl", "reset-failed", unit
  end

  accepts "the daemon starts with a configured path holding an escape sequence" do
    command "systemd-run", "--unit=#{unit}", "--property=Type=notify", "--property=NotifyAccess=main",
            "--property=TimeoutStartSec=8", "--property=User=fail2zig", "--property=Group=fail2zig",
            "--property=PrivateNetwork=yes", executable, "--config", config
  end

  plain_output = fail2zig("--socket", socket, "--output", "plain", "config").output

  holds "refused: plain output carries no raw escape byte or embedded newline" do
    line = plain_output.lines.find { |entry| entry.start_with?("jail.hostile.logpath") }.to_s
    [!plain_output.include?("\e") && line.include?("\\x1B[31mb\\nc.log"), line.strip]
  end

  holds "accepted: an ordinary configured path prints unchanged" do
    line = plain_output.lines.find { |entry| entry.start_with?("jail.ordinary.logpath") }.to_s
    [line.strip.end_with?(plain), line.strip]
  end

  holds "accepted: JSON output parses and returns the exact configured bytes" do
    text = fail2zig("--socket", socket, "--output", "json", "config").output
    strings = []
    walk = lambda do |value|
      case value
      when Hash then value.each_value { |inner| walk.call(inner) }
      when Array then value.each { |inner| walk.call(inner) }
      when String then strings << value
      end
    end
    walk.call(JSON.parse(text))
    [strings.any? { |value| value.include?(hostile) } && !text.include?("\e"), "#{text.bytesize} bytes of valid JSON"]
  rescue JSON::ParserError => e
    [false, "invalid JSON: #{e.message[0, 80]}"]
  end

  # Why: A pseudo-terminal is the only way to give the client a width past eighty columns, where the boxed repair row is drawn.
  wide_client = lambda do |socket|
    output = +"".b
    reader, writer, pid = PTY.spawn("timeout", "10", executable, "--no-color", "--socket", socket, "status", "--details")
    reader.winsize = [50, 200]
    reader.raw!
    writer.close
    begin
      loop { output << reader.readpartial(65_536) }
    rescue EOFError, Errno::EIO
      nil
    end
    [output, Process.wait2(pid).last.success?]
  end

  holds "refused: a status reply carrying terminal control bytes reaches the terminal in boxed, narrow, summary or plain form" do
    dir = scratch_dir "status", mode: 0o700
    forms = [["boxed", %w[status --details]], ["summary", %w[status]], ["plain", %w[--output plain status]],
             ["plain details", %w[--output plain status --details]]]
    problems = []
    runs = 0
    %i[short long wide].each do |size|
      %i[a b].each do |variant|
        socket = "#{dir}/#{size}-#{variant}.sock"
        unexpected = StatusFixture.serve(socket, StatusFixture.status(size, variant), StatusFixture.loss(size)) do
          (size == :wide ? [["wide", %w[status --details]]] : forms).each do |form, arguments|
            runs += 1
            label = "#{size}-#{variant} #{form}"
            if size == :wide
              output, success = wide_client.call(socket)
            else
              result = fail2zig("--socket", socket, *arguments)
              output = result.output.b
              success = result.success?
            end
            bordered = output.lines.any? { |line| line.start_with?("+-") }
            problems << "#{label}: exit not zero" unless success
            problems << "#{label}: status text not drawn" unless output.include?("NLINJ")
            problems << "#{label}: #{StatusFixture.raw_bytes(output).join(", ")}" unless StatusFixture.raw_bytes(output).empty?
            problems << "#{label}: layout not as intended" if arguments.include?("--details") && !arguments.include?("plain") &&
                                                               bordered != (size != :long)
          end
        end
        problems << "#{size}-#{variant}: unexpected requests #{unexpected}" unless unexpected.empty?
      end
    end
    [problems.empty?, problems.empty? ? "#{runs} client runs, none with a raw hostile byte" : problems.first(4).join("; ")]
  end
end
