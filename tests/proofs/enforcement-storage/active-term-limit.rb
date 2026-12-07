# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that no active ban runs past 7 days: a longer operator's ban is refused and a longer configured one is held and reported.
# Holds: Every ban and configured entry belongs to the proof's private namespace and scratch configuration.

require "timeout"
require_relative "../proof"

Proof.run "CTL-123" do
  daemon = firewall_fixture("nftables", name: "term")
  config = daemon.fetch(:config)
  socket = "#{File.dirname(config)}/fail2zig.sock"
  client = daemon.fetch(:client)
  held = "192.0.2.170"
  week = "192.0.2.171"
  given = "192.0.2.172"
  longer = "192.0.2.173"
  past = "192.0.2.174"
  framed = "192.0.2.175"
  limit = 604_800
  entry = "#{held} 30d"
  warning = "jails.live.banip: '#{entry}' runs for 7 days: an active ban lasts at most 7 days"
  File.write config, File.read(config).sub("[jails.live]\n", "[jails.live]\nbanip = [\"#{entry}\", \"#{week} 7d\"]\n")
  applied = Time.now.to_r
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start the 7-day fixture")
  started = Time.now.to_r
  bans = -> { proof_json(client.call("list"), "read active bans") }
  ends = ->(address) { bans.call.find { |row| row.fetch("ip") == address }&.then { |row| Rational(row.fetch("expiry_us"), 1_000_000) } }

  holds "accepted: a configured entry of exactly 7 days runs as given without a warning" do
    wait_until(15, "the configured bans") { firewall_peers(daemon) == [held, week] }
    due = ends.call(week)
    quiet = !journal(daemon.fetch(:unit)).include?("'#{week} 7d'")
    [due&.between?(applied + limit - 1, started + limit) && quiet, "#{week} ends #{due && (due - applied).to_f.round} s after start; warned=#{!quiet}"]
  end

  holds "accepted: an operator's ban of exactly 7 days runs as given" do
    issued = Time.now.to_r
    reply = proof_json(client.call("ban", given, "--jail", "live", "--duration", "7d"), "place a 7-day ban")
    due = ends.call(given)
    [reply.fetch("outcome") == "applied" && due&.between?(issued + limit - 1, Time.now.to_r + limit),
     "outcome #{reply.fetch('outcome')}; ends #{due && (due - issued).to_f.round} s after the request"]
  end

  { "8 days" => [longer, "8d"], "604,801 s" => [past, "604801"] }.each do |name, (address, duration)|
    holds "refused: the client sends an operator's ban of #{name}" do
      result = fail2zig("--socket", socket, "ban", address, "--jail", "live", "--duration", duration)
      message = "error: a ban lasts at most 7 days; for a permanent ban: fail2zig ban #{address} --permanent"
      absent = bans.call.none? { |row| row.fetch("ip") == address } && !firewall_peers(daemon).include?(address)
      [result.status.exitstatus == 2 && result.output.lines.map(&:chomp).include?(message) && absent,
       "exit #{result.status.exitstatus}: #{result.first_line}; nothing placed=#{absent}"]
    end
  end

  holds "refused: the daemon places a ban of 604,801 s asked without the client" do
    status = firewall_status(daemon)
    body = JSON.generate({ schema_version: 1, kind: "ban", jail: "live", address: framed, duration_s: limit + 1,
                           expected_generation: status.fetch("generation"), expected_mutation_revision: status.fetch("mutation_revision") }).b
    # Why: The frame is the administrative protocol's: kind byte 8, a 32-byte request id, then the little-endian body length and body.
    frame = [8].pack("C") + ("\x23".b * 32) + [body.bytesize].pack("V") + body
    reply = UNIXSocket.open(socket) do |connection|
      Timeout.timeout(7) do
        connection.write([frame.bytesize].pack("V") + frame)
        length = connection.read(4).unpack1("V")
        raise "invalid response frame length #{length}" unless length.between?(1, 1_048_576)

        connection.read(length)
      end
    end
    code = reply.getbyte(0).zero? ? 0 : reply.byteslice(1, 2).unpack1("v")
    absent = bans.call.none? { |row| row.fetch("ip") == framed } && !firewall_peers(daemon).include?(framed)
    stated = reply.include?("duration over 7 days: an active ban lasts at most 7 days; use a permanent ban")
    [code == 400 && stated && absent, "protocol status #{code}; refusal stated=#{stated}; nothing placed=#{absent}"]
  end

  holds "refused: a configured entry of 30 days runs past 7 days, or loses its asked deadline, or goes unreported" do
    due = ends.call(held)
    found = proof_json(client.call("lookup", held), "look up the held entry").fetch("placements").find { |row| row.fetch("origin") == "config" }
    adjusted = found&.fetch("adjusted")
    asked = adjusted && adjusted["original_deadline_us"] && Rational(adjusted.fetch("original_deadline_us"), 1_000_000)
    checked = fail2zig("--test-config", "--config", config)
    [due&.between?(applied + limit - 1, started + limit) && adjusted&.fetch("reason") == "config" &&
       asked&.between?(applied + 30 * 86_400 - 1, started + 30 * 86_400) && journal(daemon.fetch(:unit)).include?(warning) && checked.success? && checked.output.include?(warning),
     "ends #{due && (due - applied).to_f.round} s after start; adjusted #{adjusted.inspect}; warned at start and in --test-config"]
  end
end
