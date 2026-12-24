<div align="center">

# fail2zig

**A Linux intrusion prevention daemon written in Zig.**

[![CI](https://img.shields.io/github/actions/workflow/status/ul0gic/fail2zig/ci.yml?branch=main&label=CI&logo=github)](https://github.com/ul0gic/fail2zig/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](LICENSE)
[![Zig](https://img.shields.io/badge/zig-0.17.1-F7A41D?logo=zig&logoColor=white)](https://ziglang.org/download/)
[![Platform](https://img.shields.io/badge/platform-Debian%2013%20x86__64-lightgrey)](#platform-and-support)
[![Version](https://img.shields.io/github/v/release/ul0gic/fail2zig?label=version&color=orange)](https://github.com/ul0gic/fail2zig/releases/latest)

</div>

fail2zig watches file and journal logs, detects abusive activity with bounded native
parsers, and enforces bans through nftables, ipset or iptables. One executable
contains the daemon, administrative commands, rule testing and fail2ban migration
tools. It uses statically embedded SQLite for durable source progress, detection
state and protection ownership. It needs no Python or shared SQLite library at
runtime; journal and legacy firewall backends still use their documented host tools.

## Quick start

You can upgrade directly from v0.5.0 or later. From v0.4.14, install and
start v0.5.5 first. From v0.4.7 through v0.4.13, start v0.4.14 before
v0.5.5. Earlier versions require a fresh state. Follow the
[upgrade guide](docs/guides/upgrading.md) before installing.

```bash
# Download the installer once and read it.
curl -fsSLO https://github.com/ul0gic/fail2zig/raw/main/scripts/install.sh
less install.sh

# Run the copy you read. It installs the latest release, verifies downloaded assets and does not start the service.
sudo bash install.sh

# Review /etc/fail2zig/config.toml, then validate and start protection.
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
sudo systemctl enable --now fail2zig
sudo fail2zig status
```

The installer creates a dedicated `fail2zig` service account, preserves existing
configuration and installs the unit, man pages and example config. See the
[installation guide](docs/operations/installation.md) for dry runs, manual
installation and source builds.

## Why fail2zig

- **Bounded detection.** Built-in filters compile into specialized parsers with
  explicit input and memory limits. Protection-critical receipts, retry state and
  firewall ownership are retained rather than evicted to satisfy a ceiling.
- **Durable protection.** SQLite transactions preserve source progress and
  detection state; firewall effects are reconciled with observed kernel state
  across restarts. Storage failures pause affected ingestion and report degraded
  health while existing protection remains in place.
- **Scoped enforcement.** nftables uses netlink directly. ipset and iptables use
  fixed-argument host tools. An unavailable backend fails closed unless an operator
  explicitly chooses `on_no_backend = "log-only"`.
- **Operator visibility.** `status`, `stats`, `jails`, `list`, `history` and the read-only
  `firewall show` command expose protection and its last sampled firewall
  observation. Optional loopback HTTP serves Prometheus metrics, redacted status and health; it has no event stream.
- **Controlled migration.** The fail2ban importer reports unsupported settings;
  the supported migration workflow plans and validates an offline state projection
  before journaled cutover. Exact fail2ban compatibility is not promised.

The [runtime architecture](docs/architecture.md) describes state, privilege and
backend boundaries. The [parser engine](https://fail2zig.com/docs/architecture/parser-engine/)
and [memory model](https://fail2zig.com/docs/architecture/memory-model/) explain
the bounded paths.

## Configuration

The installer places an example at `/etc/fail2zig/config.toml`. Edit it for the
services and log sources on the host, then run `fail2zig --validate-config` before
starting or restarting the daemon. Unknown or duplicate keys are rejected. The
shipped unit runs as the `fail2zig` user; the configuration and state paths must
remain accessible under that service identity.

```toml
[global]
firewall = "auto"

[defaults]
findtime = "10m"
maxretry = 5

[jails.sshd]
enabled = true
filter = "sshd"
source = "journald"
banip = ["203.0.113.4", "198.51.100.0/24 7d"]
ignoreip = ["192.0.2.20 2h"]
```

`banip` bans listed addresses and networks from the configuration with origin
`config`, and `ignoreip` excludes addresses from detection. Either entry may carry a
duration after the address; its period starts when the entry is first applied, is
stored in the state file, and runs out once, across reloads and restarts. `ignoretime`
gives undated exclusions a default life. `ignoreself` (on by default) excludes the
host's own addresses, re-read at start and at every reload.

fail2zig holds two kinds of ban. An **active ban** is temporary and lasts at
most seven days. A **standing ban** is permanent: it has no end and stays until
you release it.

Strikes count across jails for each address. The first three detection bans
last 1 hour, 1 day and 7 days. A new detection advances the strike count
if it qualifies within 30 days after the previous ban ends. The fourth
strike triggers a standing ban if there is room. If standing protection
is full or unavailable, fail2zig applies another 7-day active ban and
reports why. These durations are fixed.

The daemon holds up to 16,384 active bans and, separately, 1,048,576 standing
entries by default (`standing_ceiling`). See the
[strike ladder](docs/reference/cli-fail2zig-client.md#active-bans-standing-bans-and-strikes).
Use `sudo fail2zig ban 203.0.113.7 --permanent` to add a standing ban
manually and `sudo fail2zig release 203.0.113.7` to end it. To see which active
and standing bans cover an IP, use [`fail2zig lookup`](docs/reference/cli-fail2zig-client.md#look-up-an-ip-address).

`sudo fail2zig blocklist load <file> --name <name>` loads a file of addresses
and networks as a [standing list](docs/reference/cli-fail2zig-client.md#blocklists).
`sudo fail2zig activity` shows the bans placed over the last hour, day, week and
30 days, by jail, and how long they took to reach the kernel; see
[ban activity](docs/reference/cli-fail2zig-client.md#ban-activity-and-export).

`firewall = "auto"` selects a usable backend on first installation and retains
the recorded backend thereafter. Changing the backend or its network namespace
selector does not migrate existing ownership. Do not delete the state database to
switch backends. The full [example configuration](deploy/fail2zig.toml.example),
[config reference](docs/man/fail2zig.toml.5) and
[online guide](https://fail2zig.com/docs/reference/config/) cover jail settings,
source validation, durations, reload limits and firewall selection.

Use `enforce = true` or `false` in defaults or a jail to express protection
intent. `jails` reports that configured mode separately from observed protection;
`active` means the daemon's existing protection criteria are met, not an independent
per-jail kernel verification. The older `banaction` setting remains accepted as a
deprecated compatibility input.

`reload` can add and remove jails while the daemon runs. When you remove
a jail, the reload can succeed before fail2zig finishes
[retiring its bans](docs/architecture.md#reload-and-jail-retirement).
The daemon removes the jail's active bans and configured standing bans.
Standing bans from detections and the jail's history survive. Another ban
can keep the same address blocked.

`stats` reports one retained worker snapshot. Its ages and knowledge state make
staleness visible; it does not trigger a firewall readback. Use `status` for the
current protection and health decision. Snapshot counters start at zero when the
daemon starts and last for that daemon process.

## Commands and operations

```bash
sudo fail2zig status                       # protection, storage and source health
sudo fail2zig stats                        # retained enforcement-manager snapshot
sudo fail2zig jails --details              # per-jail state and diagnostic detail
sudo fail2zig list --sort                  # active bans in numeric address order
sudo fail2zig firewall show --details      # last sampled owned firewall state
sudo fail2zig list --origin config         # bans that come from banip
sudo fail2zig ignore add 192.0.2.30 --jail sshd --for 2h   # exclusion that lapses
sudo fail2zig rule-test --file /var/log/auth.log --service sshd --output table
```

Use `list` for active bans and `standing` for permanent bans and blocklists.
[Ban origins](docs/reference/cli-fail2zig-client.md#ban-origins) include
`detection`, `manual`, `config`, `import` and `list`.

By default, `list` shows imports without a jail first, then groups bans by
jail name. Within each jail, live bans appear in address scope order, with
ties broken by ban ID. Expired entries follow in configuration order.
Use `list --sort` for numeric address order across jails, IPv4 before IPv6.
Both views keep separate bans on the same address.

If a firewall read fails, `status` marks the last known kernel count as
stale. An enforcing jail shows `-` in `jails` until a fresh read succeeds.
In JSON, `jails`, `list` and `ignore add` use `null` for unknown ban counts
or confirmations.
Check [JSON compatibility](docs/reference/api.md#what-may-change-between-releases)
before upgrading.

`firewall show` is a bounded, read-only snapshot from the daemon's last complete
readback; it does not refresh the kernel on demand or prove end-to-end packet
reachability. Check its observation age and latest attempt when diagnosing
protection. `ban` refuses loopback, the host's addresses and your SSH client address
unless you add `--force`. `repair-source` acknowledges a lost log while the daemon
keeps running, and runs offline when the daemon is stopped. A degraded or intervention state needs investigation of the reported
cause; deleting state or blindly repeating an uncertain mutation is not a recovery
step. See the [CLI manual](docs/man/fail2zig.1),
[command migration guide](docs/operations/command-migration.md) and
[persistence recovery guidance](docs/operations/migration-continuity.md).

For fail2ban migration, start with a configuration projection and review its
compatibility report:

```bash
sudo fail2zig --import-config /etc/fail2ban \
  --import-output /tmp/fail2zig-review.toml
sudo fail2zig --validate-config --config /tmp/fail2zig-review.toml
```

Write the projection to a review path: `--import-output` replaces an existing
file without a backup.

The [migration guide](https://fail2zig.com/docs/guides/migration-from-fail2ban/)
covers the inspect, snapshot, plan, validate, cutover and rollback workflow.
Unsupported enabled protection, custom executable actions and unsafe continuity
block activation before mutation. The fail2ban converter does not convert a
fail2zig legacy binary state file.

## Filters and integrations

The built-in filters cover SSH, nginx, Apache, mail, DNS, FTP, MySQL,
PortSentry. See the
[filter reference](https://fail2zig.com/docs/reference/filters/) for exact names
and matching behavior. Native custom rules are bounded; arbitrary runtime regexes
and shell-script ban actions are not supported.

PortSentry support targets **v2.0.7 history files**, with qualified IPv4 and IPv6
TCP-connect operation on Debian 13, and in stealth mode TCP SYN, FIN, NULL and XMAS
scans and UDP. PortSentry acts as the sensor; leave its own response actions disabled
so fail2zig owns enforcement. PortSentry 1.2 is outside that qualification. Follow the
[PortSentry setup guide](https://fail2zig.com/docs/guides/portsentry/) before
enabling a jail.

## Platform and support

Releases ship static musl executables for x86_64 and AArch64. Debian 13 x86_64
has selected live qualification. The AArch64 executable is cross-built and checked
to be a static, stripped AArch64 binary; nothing runs it, so it has no runtime or
live kernel enforcement qualification. Isolated Ubuntu 24.04 SSH log-source checks do not establish
full Ubuntu platform support. See [installation and upgrades](docs/operations/installation.md)
for the release targets and validation limits.

The service is Linux-only. It runs under a dedicated non-login UID with declared
capabilities, not as a root daemon. Journald ingestion requires `journalctl`;
iptables and ipset backends require those tools. The nftables backend uses kernel
netlink without an `nft` executable. The [security policy](SECURITY.md) and
[architecture](docs/architecture.md) describe the privilege and dependency
boundaries.

## Testing

fail2zig is tested from the outside, against what its documentation says. Every
behaviour test is a Ruby script that drives the real executable through its real
interfaces: commands, the admin socket, configuration files, logs and the kernel
firewall. Expected results come from the docs, never from the code. The
[test layout](tests/README.md) lists every suite and where it runs.

- [Contract tests](tests/contract/) check configuration diagnostics, commands,
  exit classes, status fields, signals and saved state. Run them without root
  with `zig build test -Doptimize=ReleaseSafe`.
- [Control proofs](tests/proofs/) exercise an installed fail2zig on a
  disposable Debian 13 host. The [control register](docs/security/control-register.md)
  distinguishes repeatable proofs, release workflow checks and one-time
  observations. It also records what each check leaves unverified.
- [Pull request checks](docs/operations/releases.md#pull-request-checks)
  always cover formatting, the installer and workflow files. The full checks
  verify static linking on both release targets and run the contract tests on
  x86_64. Changes confined to the website or designated documentation files
  skip the builds and contract tests.

### Why Ruby

- **A different runtime.** The tests share no code with the Zig they test, so they
  can only reach fail2zig the way an operator or an attacker does. A bug in shared
  code cannot hide in the test meant to find it.
- **Readable.** A proof reads close to the behaviour it checks (`accepts`, then
  `refuses ... with:` the refusal text), so it can be held against the docs line by
  line.
- **Familiar to security researchers.** Ruby is the language of Metasploit, so many
  people who review or extend the proofs already know it.
- **Standard library only.** No gems: `apt install ruby` on Debian is all a proof
  host needs, and GitHub's runners already ship Ruby.

## Documentation and contributing

- [Documentation index](docs/README.md): guides, reference and architecture
- [Installation and upgrades](docs/operations/installation.md) and the [upgrade guide](docs/guides/upgrading.md)
- [Protect ports published by Docker, Swarm and Podman](docs/guides/container-hosts.md) with nftables
- [Configuration reference](docs/reference/config.md) and [command reference](docs/reference/cli-fail2zig-client.md); the manuals are [fail2zig.toml(5)](docs/man/fail2zig.toml.5) and [fail2zig(1)](docs/man/fail2zig.1)
- [Runtime architecture](docs/architecture.md), [threat model](docs/security/threat-model.md) and [operations guides](docs/operations/)
- [Changelog](CHANGELOG.md) and [release notes](RELEASE_NOTES.md)
- [Online documentation](https://fail2zig.com/docs/)
- [Contributing](CONTRIBUTING.md), [issues](https://github.com/ul0gic/fail2zig/issues) and [discussions](https://github.com/ul0gic/fail2zig/discussions)

Contributions to filters, tests, documentation and core code are welcome. Include
representative positive and negative log lines for filter proposals. Use a private
[security advisory](https://github.com/ul0gic/fail2zig/security/advisories/new)
for vulnerabilities.

## License

fail2zig is free and open source software licensed under the
[GNU Affero General Public License v3.0 or later](LICENSE).

Everyone is welcome to use, modify and contribute to fail2zig, including
individuals, businesses and enterprises, under the terms of the license.
