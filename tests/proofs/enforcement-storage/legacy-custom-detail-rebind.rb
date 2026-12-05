# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Restarts two copies of a release-written custom binding, adding one old retry detail to the second.
# Holds: All state and the log-only jail belong to the proof.

require_relative "../proof"

Proof.run "CTL-009" do
  holds "refused: startup preserves a legacy retry detail that is the only evidence of a used custom jail" do
    legacy = ENV.fetch("FAIL2ZIG_LEGACY_CUSTOM_BIN", "/usr/local/bin/fail2zig-0.4.8")
    version = require_success(command(legacy, "--version"), "identify the legacy fixture writer")
    raise "expected fail2zig 0.4.8, got #{version.strip}" unless version.match?(/\b0\.4\.8\b/)
    inputs = scratch_dir "custom-inputs"
    run = scratch_dir "custom-run", mode: 0o750, owner: "fail2zig"
    dir = scratch_dir "custom-state", mode: 0o700, owner: "fail2zig"
    paired = scratch_dir "custom-paired", mode: 0o700, owner: "fail2zig"
    state = "#{dir}/state.sqlite"
    socket = "#{run}/control.sock"
    config = "#{inputs}/config.toml"
    # Why: The released daemon checkpoints the first open of an empty file. An unmatched glob keeps the binding unopened.
    log = "#{inputs}/unopened-*.log"
    rule = "#{inputs}/app.json"
    File.write rule, JSON.generate(id: "login", source: "app", format: "template",
                                   template: "login failed for {peer:ip} user {user:word}", subject: "peer",
                                   conditions: [{ field: "user", text: "root" }])
    File.write config, <<~TOML
      [global]
      native_ingestion = true
      state_file = "#{state}"
      socket_path = "#{socket}"
      metrics_enabled = false
      [defaults]
      enforce = false
      [jails.app]
      filter = "app"
      source = "file"
      timestamp = "undated"
      logpath = ["#{log}"]
      rule_files = ["#{rule}"]
      ignoreip = ["192.0.2.47"]
    TOML
    token = File.basename(File.dirname(run)).delete_prefix("f2z-proof.")
    old, clean, used = %w[old clean used].map { |name| "f2z-proof-#{token}-#{name}.service" }
    start = ->(unit, binary) { start_daemon(unit, config, capabilities: ["CAP_NET_ADMIN"], binary: binary) }
    stop = ->(unit) { require_success(command("systemctl", "stop", unit), "stop #{unit}") }
    read = ->(query) { fixture_sql(state, query).strip }
    write = lambda do |query|
      require_success(command("sqlite3", "-batch", "-bail", state, query, as: "fail2zig"), "prepare stopped private state")
    end
    require_success(start.call(old, legacy), "start 0.4.8 custom jail")
    stop.call(old)
    generation = "SELECT hex(generation) FROM retry_policies WHERE jail='app';"
    prior = read.call(generation)
    snapshot = read.call(<<~SQL)
      SELECT hex(substr(allowlist_snapshot,1,6)) FROM config_generation_jails
      JOIN config_generations USING(generation) WHERE jail='app' AND published=1;
    SQL
    raise "missing release binding or published v1 snapshot" unless prior.match?(/\A[0-9A-F]{64}\z/) &&
                                                                    snapshot == "46324E490100" && read.call("PRAGMA user_version;") == "26"
    tables = %w[checkpoints records pending_receipts source_cursors source_maintenance consumer_manifests consumer_checkpoints
                action_intents retry_states retry_retired retry_retired_totals retry_decisions retry_decision_details
                retry_decision_escalations effect_owners]
    counts = tables.map { |table| "SELECT '#{table}',count(*) FROM #{table} WHERE jail='app'" }
    counts << "SELECT 'consumer_requirements',count(*) FROM consumer_requirements WHERE manifest_jail='app' OR jail='app'"
    activity = -> { read.call(counts.join(" UNION ALL ")).lines.map { |line| line.strip.split("|") }.to_h.reject { |_, count| count == "0" } }
    existing = activity.call
    raise "unopened binding has operational rows: #{existing.inspect}" unless existing.empty?
    require_success(command("cp", "-a", "#{dir}/.", paired), "copy closed release state")

    require_success(start.call(clean, executable), "restore the empty legacy binding")
    changed = read.call(generation)
    raise "empty binding did not rebind" unless changed.match?(/\A[0-9A-F]{64}\z/) && changed != prior
    stop.call(clean)
    File.rename(dir, "#{dir}-converted")
    File.rename(paired, dir)
    write.call(<<~SQL)
      INSERT INTO retry_decision_details(jail,source,occurrence,family,subject,ordinal,decided_us,effect_decision_id,evidence)
      VALUES('app','proof','sole-detail',4,x'C0000217',1,123456789,NULL,NULL);
    SQL
    detail = "SELECT jail,source,occurrence,family,hex(subject),ordinal,decided_us,effect_decision_id IS NULL,evidence IS NULL FROM retry_decision_details WHERE jail='app';"
    before = read.call(detail)
    existing = activity.call
    raise "paired state differs from its one-detail precondition: #{existing.inspect}" unless read.call(generation) == prior &&
      existing == { "retry_decision_details" => "1" } && before == "app|proof|sole-detail|4|C0000217|1|123456789|1|1"
    refused, exit_code = fixture_refused_exit(used, start.call(used, executable))
    preserved = read.call(detail) == before && read.call(generation) == prior
    reason = journal(used).lines.find { |line| line.include?("startup failed: ConsumerManifestMismatch") }
    [refused && reason && preserved, "clean generation changed, used exit=#{exit_code}, refusal=#{reason.to_s.strip.inspect}, old binding and detail preserved=#{preserved}"]
  end
end
