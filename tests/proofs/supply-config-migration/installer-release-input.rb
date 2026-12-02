#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves the installer refuses a malformed release tag, an ambiguous checksum manifest, and a download past its size or time bound.
# Holds: Every download goes to a loopback server the proof starts and stops, so no release, network or installed file is involved.

require "digest"
require_relative "../proof"

Proof.run "CTL-092" do
  installer = File.expand_path("../../../scripts/install.sh", __dir__)
  work = scratch_dir "work"
  port_file = "#{work}/port"

  # Why: A real install would replace the host's installation, so the proof loads the shipped installer functions it exercises.
  shipped = lambda do |call|
    command "bash", "-c", <<~SH
      WORKDIR=#{work}
      eval "$(sed -n '/^log()/p; /^die()/p; /^download() {/,/^}/p; /^check_release_tag() {/,/^}/p; /^verify_sha() {/,/^}/p' #{installer})"
      #{call} && echo "installer check passed"
    SH
  end

  # Why: Each path answers one way: a body past its announced size, a body with no announced size, or headers then silence.
  background "ruby", "-rsocket", "-e", <<~RUBY, port_file
    server = TCPServer.new("127.0.0.1", 0)
    File.write(ARGV[0], server.addr[1].to_s)
    loop do
      client = server.accept
      path = client.gets.to_s.split[1].to_s
      nil until client.gets.to_s.strip.empty?
      case path
      when "/announced" then client.write("HTTP/1.1 200 OK\\r\\nContent-Length: 2000\\r\\nConnection: close\\r\\n\\r\\n" + "a" * 2000)
      when "/unannounced" then client.write("HTTP/1.1 200 OK\\r\\nConnection: close\\r\\n\\r\\n" + "a" * 2000)
      when "/stall" then client.write("HTTP/1.1 200 OK\\r\\nContent-Length: 2000\\r\\n\\r\\n"); sleep 30
      end
      client.close
    end
  RUBY
  wait_until(5, "the loopback server") { File.exist?(port_file) && !File.read(port_file).empty? }
  base = "http://127.0.0.1:#{File.read(port_file)}"

  accepts("a release tag of the published form", with: "installer check passed") { shipped.call("check_release_tag v0.4.12") }
  refuses("a pre-release tag", with: "release tag must have the form vMAJOR.MINOR.PATCH") { shipped.call("check_release_tag v0.4.12-rc1") }
  refuses("a tag carrying shell syntax", with: "release tag must have the form vMAJOR.MINOR.PATCH") { shipped.call("check_release_tag 'v1.2.3;id'") }

  File.write "#{work}/a.b", "release asset\n"
  digest = Digest::SHA256.file("#{work}/a.b").hexdigest

  accepts "a manifest naming the asset exactly once", with: "installer check passed" do
    File.write "#{work}/SHA256SUMS", "#{digest}  a.b\n"
    shipped.call("verify_sha a.b")
  end

  refuses "a manifest whose only near match differs by a regular-expression character", with: "no SHA256SUMS entry for a.b" do
    File.write "#{work}/SHA256SUMS", "#{digest}  axb\n"
    shipped.call("verify_sha a.b")
  end

  refuses "a manifest naming the asset twice", with: "SHA256SUMS lists a.b 2 times" do
    File.write "#{work}/SHA256SUMS", "#{digest}  a.b\n#{digest}  ./a.b\n"
    shipped.call("verify_sha a.b")
  end

  refuses "a download larger than its announced size bound", with: "exceeds its 1000-byte bound" do
    shipped.call("download #{base}/announced #{work}/out1 asset 1000 10 'its 1000-byte bound'")
  end

  refuses "a download larger than its bound with no announced size", with: "exceeds its 1000-byte bound" do
    shipped.call("download #{base}/unannounced #{work}/out2 asset 1000 10 'its 1000-byte bound'")
  end

  refuses "a download that stalls past its time bound", with: "timed out at its 2-second per-attempt time bound" do
    command "bash", "-c", <<~SH, seconds: 60
      WORKDIR=#{work}
      eval "$(sed -n '/^log()/p; /^die()/p; /^download() {/,/^}/p' #{installer})"
      download #{base}/stall #{work}/out3 asset 100000 2 'its bound'
    SH
  end
end
