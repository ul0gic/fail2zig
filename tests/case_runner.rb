# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Streams indexed contract and proof cases and reports the result of each script.
# Holds: A script must exit successfully and report every declared case exactly once with a passing verdict.

require "json"
require "open3"
require "rbconfig"
require "yaml"

module CaseRunner
  module_function

  def run(directory, suite, prefix, env = {})
    unless ARGV.empty? || (ARGV.size == 2 && ARGV.first == "--check")
      abort "usage: ruby #{$PROGRAM_NAME} [--check ID]"
    end
    scripts = YAML.safe_load_file(File.join(directory, "index.yaml")).fetch(suite)
    scripts = scripts.select { |row| row.fetch("id") == ARGV.last } unless ARGV.empty?
    abort "no #{suite} selected" if scripts.empty?
    paths = scripts.map { |row| row.fetch("script") }
    abort "duplicate script in #{suite}" unless paths.uniq.size == paths.size
    scripts.each do |row|
      cases = row.fetch("cases")
      unless cases.is_a?(Array) && !cases.empty? && cases.all? { |name| name.is_a?(String) && !name.strip.empty? } && cases.uniq.size == cases.size
        abort "empty, invalid or duplicate case names in #{row.fetch('script')}"
      end
    end

    $stdout.sync = true
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    passed = failed = 0
    failures = []
    timings = scripts.each_with_index.map do |row, index|
      script = row.fetch("script")
      label = "#{row.fetch('id')}  #{script}"
      puts "[#{index + 1}/#{scripts.length}] #{row.fetch('id')}  #{row.fetch('name') { File.basename(script, '.rb').tr('-', ' ') }}"
      began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      good, bad, problems = stream(File.join(directory, script), row.fetch("cases"), prefix, env)
      seconds = Process.clock_gettime(Process::CLOCK_MONOTONIC) - began
      passed += good
      failed += bad
      ok = problems.empty? && bad.zero?
      failures << label unless ok
      problems.each { |problem| puts "    #{problem}" }
      puts "  #{ok ? color('PASS', 32) : color('FAIL', 31)} #{good}/#{good + bad}  #{duration(seconds)}"
      if suite == "proofs"
        elapsed = duration(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
        puts "Totals so far: #{passed} passed, #{failed} failed, #{elapsed} elapsed"
      end
      [seconds, label]
    end

    unless failures.empty?
      puts "\nFailures"
      failures.each { |label| puts "  #{color('FAIL', 31)}  #{label}" }
    end
    puts "\nSlowest scripts"
    timings.max_by(5, &:first).each { |seconds, label| puts "  #{duration(seconds)}  #{label}" }
    elapsed = duration(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
    puts "\nTotal: #{passed} passed, #{failed} failed across #{scripts.length} scripts (#{failures.length} failed), #{elapsed} elapsed"
    exit(failures.empty? ? 0 : 1)
  end

  def stream(path, cases, prefix, env)
    remaining = cases.dup
    problems = []
    failed = 0
    status = Open3.popen2e(env, RbConfig.ruby, path) do |input, output, child|
      input.close
      output.each_line do |line|
        unless line.start_with?(prefix)
          puts "    #{line.chomp}"
          next
        end
        begin
          event = JSON.parse(line.delete_prefix(prefix))
        rescue JSON::ParserError
          problems << "invalid event JSON"
          next
        end
        unless event.is_a?(Hash) && event["name"].is_a?(String) && event["seconds"].is_a?(Numeric) && event["seconds"] >= 0
          problems << "invalid event fields"
          next
        end
        name, seconds, type, passed, observed = event.values_at("name", "seconds", "type", "passed", "observed")
        if type == "wait"
          puts "  … waiting up to #{format('%g', seconds)}s for #{name}"
        elsif type != "case" || ![true, false].include?(passed) || !observed.is_a?(String)
          problems << "invalid case event for #{name.inspect}"
        elsif !remaining.delete(name)
          problems << "unexpected or duplicate case #{name.inspect}"
        elsif passed
          detail = observed.empty? ? "" : " | #{observed.lines.map(&:chomp).join(' ')}"
          puts "  #{color('✓', 32)} #{name}  #{duration(seconds)}#{detail}"
        else
          failed += 1
          puts "  #{color('✗', 31)} #{name}  #{duration(seconds)}"
          observed.each_line.with_index do |observation, index|
            puts "    #{index.zero? ? 'observed: ' : '          '}#{observation.chomp}"
          end
        end
      end
      child.value
    end
    problems << (status.signaled? ? "signal #{status.termsig}" : "exit #{status.exitstatus}") unless status.success?
    remaining.each { |name| problems << "missing case #{name.inspect}" }
    [cases.size - remaining.size - failed, failed, problems]
  end

  def duration(seconds)
    return format("%.1fs", seconds) if seconds < 60

    minutes, remainder = seconds.round.divmod(60)
    format("%dm%02ds", minutes, remainder)
  end

  def color(text, code)
    return text unless $stdout.tty? && ENV["TERM"] != "dumb" && !ENV.key?("NO_COLOR")

    "\e[#{code}m#{text}\e[0m"
  end
end
