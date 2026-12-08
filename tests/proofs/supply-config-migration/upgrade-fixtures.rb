# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Copies prepared schema-29 state fixtures into private scratch directories for upgrade proofs.
# Holds: Each fixture copy and socket path belongs to one proof case and is removed with the proof.

def upgrade_fixture(name)
  root = ENV.fetch("FAIL2ZIG_UPGRADE_FIXTURES")
  source = File.join(root, name)
  raise "missing prepared upgrade fixture #{source}" unless File.directory?(source)

  @upgrade_fixture_sequence = (@upgrade_fixture_sequence || 0) + 1
  path = scratch_dir "upgrade-#{name}-#{@upgrade_fixture_sequence}"
  FileUtils.cp_r(File.join(source, "."), path, preserve: true)
  state = File.join(path, "state.sqlite")
  config = File.join(path, "config.toml")
  raise "fixture needs state.sqlite and config.toml: #{source}" unless File.file?(state) && File.file?(config)

  text = File.read(config)
  raise "fixture config needs {{STATE_FILE}} and {{SOCKET_PATH}} placeholders: #{config}" unless text.include?("{{STATE_FILE}}") && text.include?("{{SOCKET_PATH}}")
  text = text.gsub("{{STATE_FILE}}", state).gsub("{{SOCKET_PATH}}", File.join(path, "fail2zig.sock"))
  text = text.gsub("{{FIXTURE_DIR}}", path) if text.include?("{{FIXTURE_DIR}}")
  File.write(config, text)
  FileUtils.chown_R("fail2zig", "fail2zig", path)
  { path: path, state: state, config: config, socket: File.join(path, "fail2zig.sock") }
end

def upgrade_json(result)
  line = result.output.lines.find { |entry| entry.lstrip.start_with?("{") }
  raise "upgrade-check emitted no JSON: #{result.output.lines.first(4).join}" unless line
  JSON.parse(line)
end

def upgrade_backup?(fixture)
  Dir.glob("#{fixture.fetch(:state)}.pre*-backup").any? || Dir.glob("#{fixture.fetch(:state)}.upgrade*-backup").any?
end
