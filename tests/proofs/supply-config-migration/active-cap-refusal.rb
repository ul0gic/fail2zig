# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks the schema-29 active-ban cap at exactly 16,384 and above it through both check and start.
# Holds: All states are disposable prepared copies; refused starts run in transient private-network units.

require "digest"
require_relative "../proof"
require_relative "upgrade-fixtures"

Proof.run "CTL-133" do
  check = lambda do |fixture|
    fail2zig "upgrade-check", "--config", fixture.fetch(:config), "--output", "json"
  end
  firewall_copy = lambda do |name|
    prepared = upgrade_fixture(name)
    daemon = firewall_fixture("nftables", name: "cap-#{name}")
    state = File.join(File.dirname(daemon.fetch(:config)), "state.sqlite")
    FileUtils.cp(prepared.fetch(:state), state, preserve: true)
    FileUtils.chown("fail2zig", "fail2zig", state)
    { state: state, config: daemon.fetch(:config), socket: File.join(File.dirname(daemon.fetch(:config)), "fail2zig.sock"), daemon: daemon }
  end

  holds "accepted: exactly 16,384 temporary bans proceed and permanent bans are excluded" do
    fixture = firewall_copy.call("at-cap")
    result = check.call(fixture)
    document = upgrade_json(result)
    daemon = fixture.fetch(:daemon)
    start_result = daemon.fetch(:launch).call(daemon.fetch(:unit))
    started = start_result.success? && firewall_status(daemon).fetch("protection") == "active"
    stopped_fixture daemon if start_result.success?
    [result.status.exitstatus.zero? && started && document.fetch("verdict") == "proceed" &&
       document.dig("active", "temporary") == 16_384 && document.dig("active", "cap") == 16_384 &&
       document.dig("counts", "permanent_to_standing").positive?,
     "check exit=#{result.status.exitstatus}; start succeeded=#{started}; verdict=#{document['verdict']}; active=#{document['active'].inspect}; permanent=#{document.dig('counts', 'permanent_to_standing')}"]
  end

  { "one-over" => 16_385, "over-cap-57344" => 57_344 }.each do |name, count|
    holds "refused: #{count} temporary bans are refused by check and start without changing the state" do
      fixture = firewall_copy.call(name)
      before = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
      preview = check.call(fixture)
      document = upgrade_json(preview)
      daemon = fixture.fetch(:daemon)
      kernel_before = firewall_peers(daemon)
      launched = daemon.fetch(:launch).call(daemon.fetch(:unit))
      refused, code = fixture_refused_exit(daemon.fetch(:unit), launched)
      log = journal(daemon.fetch(:unit))
      unchanged = before == Digest::SHA256.file(fixture.fetch(:state)).hexdigest
      expected_count = document.dig("active", "temporary") == count
      kernel_unchanged = firewall_peers(daemon) == kernel_before
      [preview.status.exitstatus == 1 && document.fetch("verdict") == "refuse" && document.fetch("refusals").include?("active_cap") &&
         expected_count && refused && unchanged && kernel_unchanged && !upgrade_backup?(fixture) && !File.exist?(fixture.fetch(:socket)) && log.include?(count.to_s),
       "check=#{preview.status.exitstatus}/#{document['verdict']} count=#{document.dig('active', 'temporary')}; start=#{code}; " \
       "state unchanged=#{unchanged}; kernel unchanged=#{kernel_unchanged}; backup absent=#{!upgrade_backup?(fixture)}; socket absent=#{!File.exist?(fixture.fetch(:socket))}; refusal names count=#{log.include?(count.to_s)}"]
    end
  end

  holds "refused: an ended ban whose removal is owed counts toward the cap" do
    fixture = firewall_copy.call("one-over")
    document = upgrade_json(check.call(fixture))
    [document.dig("active", "temporary") == 16_385 && document.dig("active", "removal_owed").positive? &&
       document.fetch("verdict") == "refuse",
     "temporary=#{document.dig('active', 'temporary')}; removal_owed=#{document.dig('active', 'removal_owed')}; verdict=#{document['verdict']}"]
  end
end
