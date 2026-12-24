# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that the client refuses a page of active bans with a missing part instead of listing fewer bans or none.
# Holds: Every altered page is a page captured from a running daemon with one part removed, replayed by a private scratch listener.

require_relative "../proof"

Proof.run "CTL-134" do
  outputs = %w[json plain table]
  daemon = firewall_fixture("nftables", name: "ban-page")
  require_success(daemon.fetch(:launch).call(daemon.fetch(:unit)), "start ban page fixture")
  peers = %w[192.0.2.31 192.0.2.32]
  peers.each do |peer|
    require_success(daemon.fetch(:client).call("ban", peer, "--jail", "live", "--duration", "1h"), "ban #{peer}")
  end
  captured = JSON.generate(query_request(daemon, "scopes", jail: "live", limit: 256).body)
  status = JSON.generate(firewall_status(daemon))

  path = File.join(scratch_dir("ban-page-peer", mode: 0o700), "peer.sock")
  server = UNIXServer.new(path)
  page = captured
  replay = Thread.new do
    loop do
      connection = server.accept
      request = connection.read(connection.read(4).unpack1("V"))
      # Why: A status request is its command byte alone, and table output reads status before the first page.
      payload = request.bytesize == 1 ? status : page
      connection.write([payload.bytesize + 5, 0, payload.bytesize].pack("VCV"), payload)
      connection.close
    end
  end
  on_exit do
    replay.kill
    server.close
  end

  without = lambda do |name, &part|
    altered = JSON.parse(captured)
    target = part.call(altered)
    raise "the running daemon sent no #{name}" unless target.key?(name)

    target.delete(name)
    page = JSON.generate(altered)
    outputs.all? do |output|
      result = fail2zig("--socket", path, "list", "--output", output)
      result.status.exitstatus == 1 && result.output == "error: malformed scopes response from daemon at page 1\n"
    end
  end

  holds "accepted: complete pages from the running daemon list both bans, and a complete empty page reports none" do
    live = proof_json(daemon.fetch(:client).call("list"), "list from the running daemon").map { |row| row.fetch("ip") }
    replayed = proof_json(fail2zig("--socket", path, "list", "--output", "json"), "list the captured page").map { |row| row.fetch("ip") }
    page = JSON.generate(JSON.parse(captured).merge("items" => []))
    empty = fail2zig("--socket", path, "list")
    [live.sort == peers && replayed == live && empty.status.success? && empty.output == "No active bans.\n",
     "daemon=#{live.inspect}; replayed=#{replayed.inspect}; empty page=#{empty.output.inspect}"]
  end

  holds "refused: a page without its generation, items or next cursor" do
    refused = %w[generation items next_cursor].to_h { |name| [name, without.call(name) { |altered| altered }] }
    [refused.values.all?, "refused in #{outputs.join(', ')}: #{refused.inspect}"]
  end

  holds "refused: a ban without any part the daemon always sends" do
    fields = %w[jail scope lease deadline_us confirmed origin expired id strike held]
    refused = fields.to_h { |name| [name, without.call(name) { |altered| altered.fetch("items").last }] }
    %w[address prefix subject_kind].each do |name|
      refused["scope.#{name}"] = without.call(name) { |altered| altered.fetch("items").last.fetch("scope") }
    end
    [refused.values.all?, "refused in #{outputs.join(', ')}: #{refused.inspect}"]
  end
end
