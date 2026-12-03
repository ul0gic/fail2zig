# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks monitor redaction and administrator-only socket queries.
# Holds: Only a known fixture address and path are used as the redaction oracles.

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
  { "list" => ["list"], "history" => ["history"], "firewall" => ["firewall", "show"] }.each do |name, args|
    holds "refused: a monitor reads #{name}" do
      proof_json(query.call(*args), "administrator #{name}")
      result = query.call(*args, **monitor)
      error = JSON.parse(result.output).fetch("error")
      [result.status.exitstatus == 1 && error.fetch("code") == 403, "exit=#{result.status.exitstatus}; code=#{error.fetch('code')}"]
    end
  end
end
