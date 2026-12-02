#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Runs every proof listed in index.yaml, or one with --check ID, and prints one line per case and a summary per proof.
# Holds: Only scripts named in the index run, and the exit status is non-zero when any case fails or any script cannot run.

require "open3"
require "yaml"

dir = __dir__
only = nil
if ARGV.first == "--check"
  only = ARGV[1] or abort("--check needs an id")
end

proofs = YAML.safe_load_file(File.join(dir, "index.yaml")).fetch("proofs")
proofs = proofs.select { |proof| proof["id"] == only } if only
abort("no proof with id #{only}") if proofs.empty?

failed = false
summary = proofs.map do |proof|
  output, status = Open3.capture2e("ruby", File.join(dir, proof["script"]))
  output.each_line { |line| puts "#{proof["id"]}\t#{line}" }
  passes = output.lines.count { |line| line.start_with?("PASS") }
  failures = output.lines.count { |line| line.start_with?("FAIL") }
  if status.success? && failures.zero?
    "PASS  #{proof["id"]}  #{passes} passed  #{proof["script"]}"
  else
    failed = true
    "FAIL  #{proof["id"]}  #{passes} passed, #{failures} failed, exit #{status.exitstatus}  #{proof["script"]}"
  end
end

puts
puts summary
exit(failed ? 1 : 0)
