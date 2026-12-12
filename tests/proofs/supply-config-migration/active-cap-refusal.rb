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
  holds "accepted: exactly 16,384 temporary bans proceed and permanent bans are excluded" do
    fixture = upgrade_fixture("at-cap")
    result = check.call(fixture)
    document = upgrade_json(result)
    unit = "f2z-proof-at-cap-#{SecureRandom.hex(4)}.service"
    start_result = start_daemon(unit, fixture.fetch(:config), capabilities: ["CAP_NET_ADMIN"], startup_timeout: 300)
    status = proof_json(fail2zig("--socket", fixture.fetch(:socket), "--output", "json", "status"),
                        "read upgraded protection status") if start_result.success?
    require_success(command("systemctl", "stop", unit), "stop the upgraded candidate") if start_result.success?
    [result.status.exitstatus.zero? && status && status.fetch("protection") == "active" && document.fetch("verdict") == "proceed" &&
       document.dig("active", "temporary") == 16_384 && document.dig("active", "cap") == 16_384 &&
       document.dig("counts", "permanent_to_standing").positive?,
     "check=#{result.status.exitstatus}/#{document['verdict']}; start=#{start_result.status.exitstatus}; " \
     "status=#{status&.slice('protection', 'cause', 'storage', 'active_bans')}; active=#{document['active']}; permanent=#{document.dig('counts', 'permanent_to_standing')}"]
  end

  { "one-over" => 16_385, "over-cap-57344" => 57_344 }.each do |name, count|
    holds "refused: #{count} temporary bans are refused by check and start without changing the state" do
      fixture = upgrade_fixture(name)
      before = Digest::SHA256.file(fixture.fetch(:state)).hexdigest
      preview = check.call(fixture)
      document = upgrade_json(preview)
      daemon = firewall_fixture("nftables", name: "cap-#{name}")
      kernel_before = firewall_peers(daemon)
      launched = daemon.fetch(:launch).call(daemon.fetch(:unit), fixture.fetch(:config))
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
    fixture = upgrade_fixture("one-over")
    document = upgrade_json(check.call(fixture))
    [document.dig("active", "temporary") == 16_385 && document.dig("active", "removal_owed").positive? &&
       document.fetch("verdict") == "refuse",
     "temporary=#{document.dig('active', 'temporary')}; removal_owed=#{document.dig('active', 'removal_owed')}; verdict=#{document['verdict']}"]
  end
end
