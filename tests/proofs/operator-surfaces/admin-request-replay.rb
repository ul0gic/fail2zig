# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks recorded applied outcomes and refusal of a stale admin revision.
# Holds: Only well-formed fixture mutations use the isolated administrative socket.

require_relative "../proof"

Proof.run "CTL-117" do
  daemon = operator_fixture
  request = lambda do |id, body|
    json = JSON.generate(body).b
    frame = [8].pack("C") + id + [json.bytesize].pack("V") + json
    UNIXSocket.open(daemon.fetch(:socket)) do |socket|
      socket.write([frame.bytesize].pack("V") + frame)
      raise "missing request response" unless IO.select([socket], nil, nil, 5)

      response = socket.read(socket.read(4).unpack1("V"))
      if response.getbyte(0).zero?
        [0, JSON.parse(response.byteslice(5..))]
      else
        [response.byteslice(1, 2).unpack1("v"), JSON.parse(response.byteslice(7..))]
      end
    end
  end
  initial = firewall_status(daemon)
  peer = "192.0.2.117"
  payload = { schema_version: 1, kind: "ban", jail: "live", address: peer, duration_s: 300,
              expected_generation: initial.fetch("generation"), expected_mutation_revision: initial.fetch("mutation_revision") }
  id = "\x11".b * 32
  recorded = nil
  holds "accepted: first admin request applies one owner" do
    code, recorded = request.call(id, payload)
    [code.zero? && recorded.fetch("outcome") == "applied" && recorded.fetch("request_id") == id.unpack1("H*") &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "applied once with the fixture request id"]
  end
  holds "refused: replay repeats a previously applied mutation" do
    before = firewall_status(daemon)
    code, replay = request.call(id, payload)
    after = firewall_status(daemon)
    [code.zero? && %w[request_id outcome mutation_revision].all? { |key| replay.fetch(key) == recorded.fetch(key) } &&
       %w[mutation_revision total_bans].all? { |key| after.fetch(key) == before.fetch(key) } &&
       firewall_peers(daemon) == [peer] && firewall_owners(daemon) == [peer], "recorded outcome returned; ownership, history and revision unchanged"]
  end
  holds "refused: a fresh request uses a stale expected revision" do
    code, reply = request.call("\x12".b * 32, payload.merge(address: "192.0.2.118"))
    [code == 409 && reply.fetch("outcome") == "rejected" && firewall_peers(daemon) == [peer] &&
       firewall_owners(daemon) == [peer], "protocol status=#{code}; previous owner preserved"]
  end
end
