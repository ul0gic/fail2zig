# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves a confirmed ban on each backend drops the banned address's new TCP connections and an unban lets them through again.
# Holds: Reachability is judged only by a real connect from the banned source address, never by reading daemon or kernel state.

require_relative "../proof"

PORT = 47_123
# Why: A dropped SYN gets no answer, so a connect still pending after this long counts as blocked.
CONNECT_SECONDS = 1.5
FAMILIES = {
  "IPv4" => { host: "192.0.2.1", banned: "192.0.2.142", other: "192.0.2.143", prefix: 24 },
  "IPv6" => { host: "2001:db8::1", banned: "2001:db8::142", other: "2001:db8::143", prefix: 64 }
}.freeze
LISTENER = <<~RUBY
  servers = [TCPServer.new("192.0.2.1", #{PORT}), TCPServer.new("2001:db8::1", #{PORT})]
  loop { IO.select(servers).first.each { |server| server.accept.close } }
RUBY
PROBE = <<~'RUBY'
  source, target, port, seconds = ARGV
  socket = Socket.new(target.include?(":") ? :INET6 : :INET, :STREAM)
  socket.bind(Addrinfo.ip(source))
  address = Addrinfo.tcp(target, port.to_i)
  begin
    socket.connect_nonblock(address)
    puts "open"
  rescue IO::WaitWritable
    if IO.select(nil, [socket], nil, seconds.to_f)
      begin
        socket.connect_nonblock(address)
        puts "open"
      rescue Errno::EISCONN
        puts "open"
      rescue SystemCallError => e
        puts "refused #{e.class.name.split("::").last}"
      end
    else
      puts "blocked"
    end
  rescue SystemCallError => e
    puts "refused #{e.class.name.split("::").last}"
  end
RUBY

Proof.run "CTL-120" do
  %w[nftables ipset iptables].each do |backend|
    fixture = firewall_fixture(backend, name: "traffic-#{backend}")
    namespace = fixture.fetch(:unit_prefix)
    # Why: The peer is a second namespace behind a veth pair, so probes cross a real interface from addresses that are not the host's.
    peer = "#{namespace}-peer"
    require_success(command("ip", "netns", "add", peer), "create the peer namespace")
    on_exit { require_success(command("ip", "netns", "delete", peer), "delete the peer namespace") }
    require_success(command("ip", "-n", namespace, "link", "add", "f2z-host", "type", "veth", "peer", "name", "f2z-peer", "netns", peer),
                    "link the fixture and peer namespaces")
    FAMILIES.each_value do |family|
      require_success(command("ip", "-n", namespace, "address", "add", "#{family.fetch(:host)}/#{family.fetch(:prefix)}", "dev", "f2z-host", "nodad"),
                      "address the fixture side")
      [family.fetch(:banned), family.fetch(:other)].each do |address|
        require_success(command("ip", "-n", peer, "address", "add", "#{address}/#{family.fetch(:prefix)}", "dev", "f2z-peer", "nodad"),
                        "address the peer side")
      end
    end
    [[namespace, "f2z-host"], [peer, "f2z-peer"], [peer, "lo"]].each do |space, link|
      require_success(command("ip", "-n", space, "link", "set", link, "up"), "bring up #{link}")
    end
    background "ip", "netns", "exec", namespace, "ruby", "-rsocket", "-e", LISTENER, out: File::NULL, err: File::NULL
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start #{backend} fixture")
    reach = lambda do |source, target|
      command("ip", "netns", "exec", peer, "ruby", "-rsocket", "-e", PROBE, source, target, PORT, CONNECT_SECONDS).output.strip
    end
    wait_until(10, "the fixture listener on #{backend}") do
      FAMILIES.each_value.all? { |family| reach.call(family.fetch(:other), family.fetch(:host)) == "open" }
    end

    FAMILIES.each do |label, family|
      banned = family.fetch(:banned)
      other = family.fetch(:other)
      target = family.fetch(:host)

      holds "accepted: before any ban both #{label} sources connect on #{backend}" do
        seen = [reach.call(banned, target), reach.call(other, target)]
        [seen == %w[open open], "banned source #{seen[0]}, other source #{seen[1]}"]
      end

      holds "refused: a confirmed #{backend} ban lets the banned #{label} source connect" do
        require_success(fixture.fetch(:client).call("ban", banned, "--jail", "live", "--force"), "ban #{banned}")
        wait_until(8, "the #{label} ban on #{backend}") { firewall_owners_match?(fixture, [banned]) }
        seen = reach.call(banned, target)
        [seen == "blocked", "banned source #{seen}"]
      end

      holds "accepted: while #{banned} is banned on #{backend}, #{other} still connects" do
        seen = reach.call(other, target)
        [seen == "open", "other source #{seen}"]
      end

      holds "accepted: unban on #{backend} lets the #{label} source connect again" do
        require_success(fixture.fetch(:client).call("unban", banned, "--jail", "live"), "unban #{banned}")
        wait_until(8, "the #{label} unban on #{backend}") { firewall_owners_match?(fixture, []) }
        seen = reach.call(banned, target)
        [seen == "open", "banned source after unban #{seen}"]
      end
    end
  end

  holds "refused: with 210 offenders arriving at 4 per second, a ban takes over 10 seconds to reach the kernel or health drops" do
    fixture = firewall_fixture("nftables", name: "steady")
    require_success(fixture.fetch(:launch).call(fixture.fetch(:unit)), "start steady fixture")
    offenders = Array.new(210) { |n| "198.18.0.#{n + 1}" }
    appended = {}
    seen = {}
    unhealthy = []
    clock = -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
    observe = lambda do
      now = clock.call
      (firewall_peers(fixture) & offenders).each { |peer| seen[peer] ||= now }
      state = firewall_status(fixture)
      unhealthy << state.values_at("storage", "knowledge") unless state.values_at("storage", "knowledge") == %w[healthy fresh]
    end
    offenders.each do |peer|
      firewall_failures fixture.fetch(:live), [peer]
      appended[peer] = clock.call
      observe.call if appended.size % 4 == 0
      sleep 0.25
    end
    wait_until(15, "every steady-arrival ban in the kernel") do
      observe.call
      seen.size == offenders.size
    end
    worst = offenders.map { |peer| seen.fetch(peer) - appended.fetch(peer) }.max
    [worst <= 10 && unhealthy.empty?, format("%d of 210 installed; slowest observed %.2f s after its log line; unhealthy samples %s",
                                             seen.size, worst, unhealthy.first(3).inspect)]
  end
end
