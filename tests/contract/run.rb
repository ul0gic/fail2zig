#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Streams indexed contract tests with elapsed times, wait reasons and a failure-first summary.
# Holds: The runner only starts indexed scripts and returns failure if a case or child fails.

require "open3"
require "rbconfig"
require "yaml"
require_relative "contract"

def duration(seconds)
  return format("%.1fs", seconds) if seconds < 60

  minutes, remainder = seconds.round.divmod(60)
  format("%dm%02ds", minutes, remainder)
end

def stream_script(script, color)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  passed = failed = 0
  status = Open3.popen2e(RbConfig.ruby, File.join(__dir__, script.fetch("script"))) do |input, output, child|
    input.close
    output.each_line do |line|
      unless line.start_with?(Contract::EVENT_PREFIX)
        puts "    #{line.chomp}"
        next
      end

      event = JSON.parse(line.delete_prefix(Contract::EVENT_PREFIX))
      name, seconds = event.values_at("name", "seconds")
      if event.fetch("type") == "wait"
        puts "  … waiting up to #{format('%g', seconds)}s for #{name}"
      elsif event.fetch("passed")
        passed += 1
        observed = event.fetch("observed")
        detail = observed.empty? ? "" : " | #{observed.lines.map(&:chomp).join(' ')}"
        puts "  #{color.call('✓', 32)} #{name}  #{duration(seconds)}#{detail}"
      else
        failed += 1
        puts "  #{color.call('✗', 31)} #{name}  #{duration(seconds)}"
        event.fetch("observed").each_line.with_index do |observation, index|
          puts "    #{index.zero? ? 'observed: ' : '          '}#{observation.chomp}"
        end
      end
    end
    child.value
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  ok = status.success? && failed.zero?
  verdict = ok ? color.call("PASS", 32) : color.call("FAIL", 31)
  detail = status.success? ? "" : " (#{status.signaled? ? "signal #{status.termsig}" : "exit #{status.exitstatus}"})"
  puts "  #{verdict} #{passed}/#{passed + failed}  #{duration(elapsed)}#{detail}"
  { id: script.fetch("id"), passed: passed, failed: failed, ok: ok, elapsed: elapsed, detail: detail }
end

abort "contract tests must run without root" if Process.euid.zero?
scripts = YAML.safe_load_file(File.join(__dir__, "index.yaml")).fetch("contracts")
unless ARGV.empty?
  abort "usage: ruby tests/contract/run.rb [--check ID]" unless ARGV.length == 2 && ARGV.first == "--check"

  scripts = scripts.select { |script| script.fetch("id") == ARGV.last }
  abort "no contract with id #{ARGV.last}" if scripts.empty?
end

$stdout.sync = true
terminal = $stdout.tty? && ENV["TERM"] != "dumb" && !ENV.key?("NO_COLOR")
color = ->(label, code) { terminal ? "\e[#{code}m#{label}\e[0m" : label }
started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
results = scripts.each_with_index.map do |script, index|
  puts "[#{index + 1}/#{scripts.length}] #{script.fetch('id')}  #{script.fetch('name')}"
  stream_script(script, color)
end
failures = results.reject { |result| result.fetch(:ok) }
unless failures.empty?
  puts "\nFailures"
  failures.each do |result|
    puts "  #{color.call('FAIL', 31)}  #{result.fetch(:id)}  #{result.fetch(:failed)} failed#{result.fetch(:detail)}"
  end
end
puts "\nSlowest scripts"
results.max_by(5) { |result| result.fetch(:elapsed) }.each do |result|
  puts "  #{duration(result.fetch(:elapsed))}  #{result.fetch(:id)}"
end
elapsed = duration(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
puts "\nTotal: #{results.sum { |r| r.fetch(:passed) }} passed, #{results.sum { |r| r.fetch(:failed) }} failed " \
     "across #{results.length} scripts (#{failures.length} failed), #{elapsed} elapsed"
exit(failures.empty? ? 0 : 1)
