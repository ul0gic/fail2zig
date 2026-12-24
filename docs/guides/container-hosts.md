---
title: 'Hosts with containers'
description: 'Make a ban reach the ports that Docker, Swarm, Podman or a port forward publishes, and make the log name the real client.'
sidebar_position: 9
category: Getting Started
audience: operator
last_verified: 2026-12-23
---

By default a ban does not stop a client at a port that Docker, Swarm or Podman
publishes. The container tool rewrites the destination of the connection, the kernel
forwards it, and a ban checks only traffic addressed to this host. One setting,
`protect_published_ports`, closes that gap. This page turns it on, checks it and says
what it leaves out.

## Before you start

- fail2zig must use nftables. `sudo fail2zig status` shows `Backend: nftables`. An
  installation recorded on ipset or iptables cannot change its backend, so it cannot
  use the setting.
- This host must publish ports. On any other host the setting adds cost and
  [gives you nothing](../reference/config.md#published-ports).
- A jail must read a log that names the real client. The next section shows how to
  check that.

## Make the log name the client

fail2zig bans the address that the log names. Behind a proxy that can be the wrong
one, and a wrong ban now also closes your published ports to that address.

1. **Read the right log.** When a proxy in a container passes requests to an
   application in another container, the application often logs the proxy's address.
   Read the proxy's log, or an application log that records the client. The file must
   be on this host, so mount the container's log directory.

2. **Set the proxy's trusted addresses.** A proxy can take the client's address from a
   header such as `X-Real-IP`. If it believes that header from any private address, a
   visitor from the LAN or a VPN can write any address into your log, and the ban lands
   on someone else. Trust only the proxy in front of yours. If there is none, trust no
   address.

   In nginx the directive is `set_real_ip_from`. Nginx Proxy Manager 2.17.1 trusts the
   private ranges as shipped. This line in `/data/nginx/custom/server_proxy.conf`, in
   the container, replaces that list for its proxy hosts:

   ```nginx
   set_real_ip_from unix:;
   ```

   It trusts only Unix sockets, so no client that connects over IP can choose the
   address. If another proxy stands in front, write that proxy's address instead of
   `unix:`. Redirection hosts, 404 hosts and the default site do not read this file.

3. **Turn on IPv6 for the Docker network** if clients reach you over IPv6. Without it,
   Docker's proxy process answers them, and the container logs every IPv6 client as the
   network's gateway, for example `172.18.0.1`.

4. **Look at the log.** Fail one login from a second device. The log line must show that
   device's address, not a container or a gateway.

With Swarm, the log can name an internal address instead of the client. Such a log
cannot be used for bans.

## Turn it on

1. Add the key to `[global]` in `/etc/fail2zig/config.toml`:

   ```toml
   [global]
   protect_published_ports = true
   ```

   If the file already has a `[global]` section, add only the second line to it.

2. Validate the file:

   ```bash
   sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
   ```

3. Restart the daemon. `reload` does not apply this setting.

   ```bash
   sudo systemctl restart fail2zig
   ```

4. Check what a ban covers:

   ```bash
   sudo fail2zig status
   ```

   The output includes this line:

   ```text
   Covers: this host and its published ports
   ```

   If it shows anything else, see
   [troubleshooting](troubleshooting.md#the-rules-for-published-ports-were-not-changed).

5. Test it with a second device, never with the one you administer the host from. Ban
   the device for a short time, try a published port from it, and lift the ban. Replace
   the address and the jail name with yours:

   ```bash
   sudo fail2zig ban 192.0.2.10 --jail sshd --duration 10m
   sudo fail2zig unban 192.0.2.10 --jail sshd
   ```

## What a ban reaches

| Path of a banned client | Setting off | Setting on |
| --- | --- | --- |
| A service on this host | Stopped | Stopped |
| A port published by Docker, Swarm or Podman | Open | Stopped |
| A port forward written by hand, to a container, a virtual machine or another machine | Open | Stopped |
| A container reached at its own address | Open | Open |
| Traffic that this host only routes, such as VPN transit | Open | Open |
| A neighbour on the same bridge, or a macvlan container | Open | Open |

**A container's own address is not covered.** Docker refuses such connections from
outside by default since version 28. They are possible with Podman, with Docker's routed
mode, and when you told Docker to allow them. A client needs a route through this host
to use that path, for example a neighbour on the same network or a VPN client. Close it
in the container tool or in your own firewall.

Answers to connections that a container opens itself are never stopped, so a container
can still contact a banned address.

Rootless Docker, Kubernetes and Docker before version 28 are untested.

## Keep it working

- **Reload fail2zig after you add a Docker network.** Each new network gives this host
  one more address, the network's gateway. `ignoreself` keeps this host's own addresses
  from being banned, and the daemon reads them at start and at each reload:

  ```bash
  sudo fail2zig reload
  ```

- **Prefer permanent bans to many timed bans of networks.** Each timed ban of a network
  is a firewall rule of its own, and the kernel checks those rules one after another.
  Permanent bans of networks are held in sets, so more of them add no rules. Single
  addresses are in a set either way. For a long list of networks, use a
  [blocklist](../reference/cli-fail2zig-client.md#blocklists).
- **List the addresses you depend on** in
  [`ignoreip`](../reference/config.md#ignoreip). A mistaken ban now also cuts a container
  that reaches another one through a published port.

## Turn it off

Delete the line, or set it to `false`, and restart the daemon. `status` then shows
`Covers: this host only`. Before you install release 0.5.5 or older, delete the line and
follow
[these steps](upgrading.md#return-to-a-release-without-protect_published_ports).
