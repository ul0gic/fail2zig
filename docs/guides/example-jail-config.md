---
title: Example jail configuration
description: A configuration for Debian SSH journal input and an optional file jail.
sidebar_position: 1
category: Getting Started
audience: operator
last_verified: 2026-10-22
---

Start with the [shipped example](../../deploy/fail2zig.toml.example).
To add scan detection, follow the [PortSentry v2.0.7 setup guide](portsentry.md).
This version makes the source and duration choices explicit. Adjust paths and
policy for your host, then validate before starting the service.

## Configuration

```toml
[global]
log_level = "info"
socket_path = "/run/fail2zig/fail2zig.sock"
state_file = "/var/lib/fail2zig/state.bin"
memory_ceiling_mb = 64
metrics_enabled = true
metrics_bind = "127.0.0.1"
metrics_port = 9100
firewall = "auto"
on_no_backend = "fail-closed"

[defaults]
findtime = "10m"
maxretry = 5
enforce = true
ignoreip = ["127.0.0.1/8", "::1"]

[jails.sshd]
enabled = true
filter = "sshd"
source = "journald"
maxretry = 3

[jails.nginx-http-auth]
enabled = false
filter = "nginx-http-auth"
source = "file"
timestamp = "undated"
logpath = ["/var/log/nginx/error.log"]
```

## Why these settings

The `sshd` jail leaves out `journal_executables`, so fail2zig finds the standard
SSH programs itself and accepts journal records only from them. If your existing
jail sets it, keep that line: removing it makes the next start fail with
`RetryGenerationMismatch` until you restore it. A nonstandard SSH installation
needs [the explicit list](../reference/config.md#source-and-time-contracts).

The optional nginx jail stays disabled until you verify its source and matcher.
For enforcement, the source must preserve [nginx event boundaries](../reference/filters.md#which-address-counts).
`undated` explicitly uses the undated input contract; choose a supported dated
contract when your format supplies usable event timestamps. Test representative
records with `fail2zig rule-test` before enabling enforcement.

Detection bans follow the fixed strike ladder across jails. Use quoted durations
for `findtime` and timed entries. The command line also accepts durations on
`ban --duration` and `ignore add --for`.

Keep loopback ignores, including when replacing `ignoreip` in an individual jail.
`ignoreself` (default `true`) adds the host's own addresses as well. Add
management addresses only when your trust policy requires it; do not blindly
ignore broad networks. A `banip` list bans addresses while they are listed; an
address may not appear in both lists of one jail.

## Validate and inspect

```bash
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
sudo fail2zig status
sudo fail2zig jails
```

Validation does not start the service. Status/jails require a running daemon and
show the actual storage, source and protection state. The SQLite parent and
store must belong to the service UID, and systemd must permit writes there.
See [upgrading](upgrading.md) before reusing an older state path.

`firewall` chooses the global backend; `enforce` selects jail policy. To observe
only, set `enforce = false` and check all jail overrides. To disable HTTP
while retaining socket monitoring, set `metrics_enabled = false`.

See the [configuration reference](../reference/config.md) for other settings and
[administration](../reference/cli-fail2zig-client.md#reload) for reload/restart boundaries.
