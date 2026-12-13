#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the admin client talks to the installed daemon and refuses sockets another user could have replaced or answered.
# Holds: Every refusal case uses a stand-in listener, so no request ever reaches the installed daemon from a refused path.

require_relative "../proof"

Proof.run "CTL-082" do
  require_installed_candidate!
  socket = "/run/fail2zig/fail2zig.sock"

  accepts "root client to the installed daemon" do
    fail2zig "--socket", socket, "status"
  end

  accepts "fail2zig group member to the installed daemon" do
    fail2zig "--socket", socket, "status", as: "nobody", group: "fail2zig"
  end

  refuses "user outside the fail2zig group", exit_code: 3, with: "requires group 'fail2zig' membership" do
    fail2zig "--socket", socket, "status", as: "nobody"
  end

  refuses "socket in a directory other users can write", exit_code: 3, with: "writable by other users" do
    dir = scratch_dir "shared", mode: 0o777
    listen "#{dir}/s.sock", as: "nobody"
    fail2zig "--socket", "#{dir}/s.sock", "status"
  end

  refuses "symbolic link to the real socket", exit_code: 3, with: "symbolic link" do
    dir = scratch_dir "link"
    File.symlink socket, "#{dir}/s.sock"
    fail2zig "--socket", "#{dir}/s.sock", "status"
  end

  refuses "directory owned by another user", exit_code: 3, with: "not root or the socket's owner" do
    dir = scratch_dir "foreign", owner: "nobody"
    listen "#{dir}/s.sock", as: "root"
    fail2zig "--socket", "#{dir}/s.sock", "status"
  end

  # Why: The socket and its directory are handed to the service account, so only the listener's credentials differ.
  refuses "listener is not the socket's owner", exit_code: 3, with: "its listener runs as uid #{uid "nobody"}" do
    dir = scratch_dir "swapped", owner: "nobody"
    listen "#{dir}/s.sock", as: "nobody"
    chown "fail2zig", dir, "#{dir}/s.sock"
    fail2zig "--socket", "#{dir}/s.sock", "status"
  end
end
