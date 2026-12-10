# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks monitor redaction and administrator-only socket queries.
# Holds: Redaction checks use distinct fixture paths and an address planted by the proof.

require_relative "../proof"

Proof.run "CTL-048" do
  peer = "192.0.2.148"
  daemon = operator_fixture(ignore: peer, missing: true)
  monitor = { as: "nobody", group: "fail2zig" }
  query = ->(*args, **identity) { fail2zig "--socket", daemon.fetch(:socket), "--output", "json", *args, **identity }
  holds "accepted: the monitor reads shared views with sensitive values redacted" do
    views = [["status"], ["ignore", "list"]]
    names = [daemon.fetch(:short), peer]
    paired = views.zip(names).map do |args, name|
      admin = proof_json(query.call(*args), "admin #{args.join(' ')}")
      shared = proof_json(query.call(*args, **monitor), "monitor #{args.join(' ')}")
      JSON.generate(admin).include?(name) && !JSON.generate(shared).include?(name)
    end
    [paired.all?, "path redacted=#{paired.first}; address redacted=#{paired.last}"]
  end
  {
    "list" => ["list"], "history" => ["history"], "firewall" => ["firewall", "show"], "lookup" => ["lookup", peer], "standing" => ["standing"],
    "activity" => ["activity"], "blocklists" => ["blocklist", "list"]
  }.each do |name, args|
    holds "refused: a monitor reads #{name}" do
      proof_json(query.call(*args), "administrator #{name}")
      result = query.call(*args, **monitor)
      error = JSON.parse(result.output).fetch("error")
      [result.status.exitstatus == 1 && error.fetch("code") == 403, "exit=#{result.status.exitstatus}; code=#{error.fetch('code')}"]
    end
  end

  # Why: The frame is the protocol's query frame (tag 7, little-endian body length, body); a 403 is read from the reply's status bytes.
  raw_query = <<~'RUBY'
    body = ARGV.fetch(1).b
    frame = [7].pack("C") + [body.bytesize].pack("V") + body
    UNIXSocket.open(ARGV.fetch(0)) do |connection|
      connection.write([frame.bytesize].pack("V") + frame)
      reply = connection.read(connection.read(4).unpack1("V"))
      puts reply.getbyte(0).zero? ? 0 : reply.byteslice(1, 2).unpack1("v")
    end
  RUBY
  {
    "the plan of a list load" => { kind: "blocklist_plan", name: "probe-list", hosts_v4: 1, nets_v4: 0, hosts_v6: 0, nets_v6: 0 },
    "the entries of a list" => { kind: "blocklist_entries", name: "probe-list" },
    "the ban records of an export" => { kind: "records", since_us: 0, until_us: 4_102_444_800_000_000, limit: 16 },
    "the offenders of the activity view" => { kind: "activity_offenders", limit: 16 },
    "the candidates of the activity view" => { kind: "activity_candidates", limit: 16 }
  }.each do |name, fields|
    holds "refused: a monitor reads #{name}, and an administrator is answered" do
      body = JSON.generate({ schema_version: 1 }.merge(fields))
      admin = command "ruby", "-rsocket", "-e", raw_query, daemon.fetch(:socket), body
      shared = command "ruby", "-rsocket", "-e", raw_query, daemon.fetch(:socket), body, **monitor
      [%w[0 404].include?(admin.output.strip) && shared.output.strip == "403", "administrator protocol status #{admin.output.strip}; monitor #{shared.output.strip}"]
    end
  end

  holds "refused: a monitor reads the name of the list a load is building, from status" do
    name = "privatelist"
    id = load_begin(daemon, name, 1).body.fetch("load_id")
    admin = JSON.parse(query.call("status").output)
    shared = JSON.parse(query.call("status", **monitor).output)
    load_abort(daemon, id)
    shown = admin.dig("standing", "load", "name")
    redacted = shared.dig("standing", "load", "name")
    [shown == name && redacted == "<redacted>" && !JSON.generate(shared).include?(name), "administrator sees #{shown.inspect}; monitor sees #{redacted.inspect}"]
  end

  holds "refused: monitor config discloses a private address or path" do
    admin = query.call("config")
    shared = query.call("config", **monitor)
    private_values = [peer, daemon.fetch(:live)]
    admin_values = private_values.map { |value| admin.output.include?(value) }
    shared_values = private_values.map { |value| shared.output.include?(value) }
    checks = [admin.success?, shared.success?, admin_values.all?, shared_values.none?]
    [checks.all?, "config admin exit=#{admin.status.exitstatus}, address/path present=#{admin_values.inspect}; " \
                  "monitor exit=#{shared.status.exitstatus}, address/path present=#{shared_values.inspect}"]
  end

  holds "refused: monitor stats contains the confirmed fixture's private values" do
    marker = "192.0.2.149"
    require_success(query.call("ban", marker, "--jail", "live", "--force"), "install private stats fixture peer")
    admin = query.call("stats")
    shared = query.call("stats", **monitor)
    values = [marker, daemon.fetch(:live)]
    admin_values = values.map { |value| admin.output.include?(value) }
    shared_values = values.map { |value| shared.output.include?(value) }
    kernel = firewall_peers(daemon)
    checks = [admin.success?, shared.success?, kernel == [marker], shared_values.none?]
    [checks.all?, "stats admin exit=#{admin.status.exitstatus}, address/path present=#{admin_values.inspect}; " \
                  "monitor exit=#{shared.status.exitstatus}, address/path present=#{shared_values.inspect}; kernel=#{kernel.inspect}"]
  end

  holds "refused: monitor continuity details disclose the rotated source path" do
    fixture = firewall_fixture("nftables", name: "continuity-private")
    config = fixture.fetch(:config)
    # Why: The monitor peer reaches the socket through the fail2zig group, which the firewall fixture's run directory does not grant.
    FileUtils.chown "fail2zig", "fail2zig", File.dirname(config)
    File.write config, File.read(config).sub("[jails.live]\n", "[jails.live]\non_truncation = \"restart\"\n")
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start continuity fixture")
    path = fixture.fetch(:live)
    socket = File.join(File.dirname(config), "fail2zig.sock")
    admin_peer = "192.0.2.150"
    firewall_failures path, [admin_peer]
    wait_until(12, "a committed continuity checkpoint") { firewall_peers(fixture) == [admin_peer] }
    File.truncate path, 0
    admin = nil
    wait_until(15, "a recorded truncation continuity event") do
      admin = fail2zig "--socket", socket, "--output", "json", "status", "--details"
      sources = proof_json(admin, "read continuity events").fetch("sources")
      sources.any? { |source| source["jail"] == "live" && source.fetch("loss_events", 0).positive? }
    end
    shared = fail2zig "--socket", socket, "--output", "json", "status", "--details", **monitor
    admin_path = admin.output.include?(path)
    monitor_path = shared.output.include?(path)
    checks = [admin.success?, shared.success?, admin_path, !monitor_path]
    [checks.all?, "continuity admin exit=#{admin.status.exitstatus}, source path present=#{admin_path}; " \
                  "monitor exit=#{shared.status.exitstatus}, source path present=#{monitor_path}"]
  end
end
