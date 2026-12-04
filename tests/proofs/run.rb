#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs indexed proofs and streams case results, wait messages and elapsed times before printing a run summary.
# Holds: Only scripts named in the index run, and the exit status is non-zero when any case fails or any script cannot run.

require "json"
require "open3"
require "rbconfig"
require "yaml"
require_relative "proof"

ScriptResult = Struct.new(:proof, :passes, :failures, :seconds, :status) do
  def success? = status.success? && failures.zero?

  def failure_detail
    return "signal #{status.termsig}" if status.signaled?

    "exit #{status.exitstatus}"
  end
end

def duration(seconds)
  return format("%.1fs", seconds) if seconds < 60

  minutes, remainder = seconds.round.divmod(60)
  format("%dm%02ds", minutes, remainder)
end

def stream_script(proof, color)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  passes = failures = 0
  status = Open3.popen2e({ Proof::EVENT_ENV => "1" }, RbConfig.ruby, File.join(__dir__, proof.fetch("script"))) do |input, output, child|
    input.close
    output.each_line do |line|
      unless line.start_with?(Proof::EVENT_PREFIX)
        puts "    #{line.chomp}"
        next
      end

      event = JSON.parse(line.delete_prefix(Proof::EVENT_PREFIX))
      name, seconds = event.values_at("name", "seconds")
      if event.fetch("type") == "wait"
        puts "  … waiting up to #{format('%g', seconds)}s for #{name}"
        next
      end

      observed = event.fetch("observed")
      if event.fetch("passed")
        passes += 1
        detail = observed.empty? ? "" : " | #{observed.lines.map(&:chomp).join(' ')}"
        puts "  #{color.call('✓', 32)} #{name}  #{duration(seconds)}#{detail}"
      else
        failures += 1
        puts "  #{color.call('✗', 31)} #{name}  #{duration(seconds)}"
        observed.each_line.with_index do |observation, index|
          puts "    #{index.zero? ? 'observed: ' : '          '}#{observation.chomp}"
        end
      end
    end
    child.value
  end
  ScriptResult.new(proof, passes, failures, Process.clock_gettime(Process::CLOCK_MONOTONIC) - started, status)
end

only = nil
if ARGV.first == "--check"
  only = ARGV[1] or abort("--check needs an id")
end

proofs = YAML.safe_load_file(File.join(__dir__, "index.yaml")).fetch("proofs")
proofs = proofs.select { |proof| proof["id"] == only } if only
abort("no proof with id #{only}") if proofs.empty?

$stdout.sync = true
terminal = $stdout.tty? && ENV["TERM"] != "dumb" && !ENV.key?("NO_COLOR")
color = ->(label, code) { terminal ? "\e[#{code}m#{label}\e[0m" : label }
started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
total_passes = total_failures = 0
results = proofs.each_with_index.map do |proof, index|
  name = File.basename(proof.fetch("script"), ".rb").tr("-", " ")
  puts "[#{index + 1}/#{proofs.length}] #{proof.fetch('id')}  #{name}"
  result = stream_script(proof, color)
  verdict = result.success? ? color.call("PASS", 32) : color.call("FAIL", 31)
  detail = result.status.success? ? "" : " (#{result.failure_detail})"
  puts "  #{verdict} #{result.passes}/#{result.passes + result.failures}  #{duration(result.seconds)}#{detail}"
  total_passes += result.passes
  total_failures += result.failures
  elapsed = duration(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)
  puts "Totals so far: #{total_passes} passed, #{total_failures} failed, #{elapsed} elapsed"
  result
end

failed = results.reject(&:success?)
unless failed.empty?
  puts "\nFailures"
  failed.each do |result|
    puts "  #{color.call('FAIL', 31)}  #{result.proof.fetch('id')}  #{result.passes} passed, #{result.failures} failed, " \
         "#{result.failure_detail}  #{result.proof.fetch('script')}  #{duration(result.seconds)}"
  end
end

puts "\nSlowest scripts"
results.max_by(5, &:seconds).each do |result|
  puts "  #{duration(result.seconds)}  #{result.proof.fetch('id')}  #{result.proof.fetch('script')}"
end
puts "\nTotal: #{total_passes} passed, #{total_failures} failed across #{results.length} scripts (#{failed.length} failed), " \
     "#{duration(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started)} elapsed"
exit(failed.empty? ? 0 : 1)
