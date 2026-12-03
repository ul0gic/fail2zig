# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Checks that the installer reports grants for custom persistent runtime directories.
# Holds: The installer only reads the isolated configuration and makes no install changes.

require_relative "../proof"

Proof.run "CTL-018" do
  configs = scratch_dir "config"
  runtime = installer_runtime_root
  state = "#{runtime}/state"
  socket = "#{runtime}/control"
  [state, socket].each { |dir| Dir.mkdir(dir, 0o700) }
  target = scratch_dir "destination"
  run = local_installer_dry_run(configs, target)
  File.write "#{configs}/config.toml", <<~TOML
    [global]
    native_ingestion = true
    metrics_enabled = false
    state_file = "#{state}/state.sqlite"
    socket_path = "#{socket}/control.sock"
    [jails.live]
    enforce = false
    filter = "sshd"
    source = "file"
    timestamp = "undated"
    logpath = ["#{configs}/auth.log"]
  TOML
  File.write "#{configs}/auth.log", ""
  holds "accepted: custom state and socket parents appear in the required unit grant" do
    result = run.call
    raise "installer dry run exit #{result.status.exitstatus}: #{result.output.lines.last(4).join}" unless result.success?

    output = result.output
    grant = output.lines.find { |line| line.strip.start_with?("ReadWritePaths=") && line.include?(state) }
    [grant && grant.include?(socket) && Dir.empty?(target) && Dir.empty?(state) && Dir.empty?(socket),
     "state and socket parents named; destination untouched"]
  end

  File.chmod 0o711, runtime
  chown "fail2zig", state, socket
  prefix = "f2z-proof-custom-#{File.basename(runtime)}"
  config = "#{configs}/config.toml"
  holds "refused: a strict unit starts without grants for custom parents" do
    unit = "#{prefix}-denied.service"
    result = start_daemon(unit, config, extra: ["ProtectSystem=strict"])
    refused, code = fixture_refused_exit(unit, result)
    log = require_success(command("journalctl", "-u", unit, "--no-pager", "-o", "cat"), "read custom-path startup journal")
    [refused && log.include?(state) && Dir.empty?(state) && Dir.empty?(socket),
     "exit=#{code}; blocked directory named; no state or socket"]
  end
  holds "accepted: unit grants allow the configured runtime paths" do
    result = start_daemon("#{prefix}-granted.service", config,
                          extra: ["ProtectSystem=strict", "ReadWritePaths=#{state} #{socket}"])
    require_success(result, "start with documented unit grants")
    status = proof_json(fail2zig("--socket", "#{socket}/control.sock", "--output", "json", "status"), "read granted socket")
    [status.fetch("storage") == "healthy" && File.file?("#{state}/state.sqlite"), "custom socket served and state created"]
  end
end
