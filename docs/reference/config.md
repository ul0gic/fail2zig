---
title: Configuration reference
description: Native TOML settings, durations, timed entries, sources, storage, enforcement and reload boundaries.
sidebar_position: 1
category: Reference
audience: operator
last_verified: 2026-11-16
---

<span id="a-complete-worked-example"></span>

The default file is `/etc/fail2zig/config.toml`. Use the
[worked example](../guides/example-jail-config.md) as a starting point and validate
before starting or reloading.

<span id="file-format"></span>
<span id="file-permissions"></span>

## File format and permissions

The parser accepts a strict TOML subset: `[global]`, `[defaults]` and
`[jails.<name>]`. Unknown keys/sections, duplicate keys, mixed array types and
invalid values are rejected. Use section headers, not dotted keys on the left.
Comments begin with `#`; strings must be quoted and accept only the escapes `\"`,
`\\`, `\n` and `\t`. Arrays hold strings only, may span lines and may contain
comments. A jail's name is the header text after `jails.` up to `]`, with
surrounding spaces trimmed. A name written as a quoted key, `[jails."my jail"]` or
`[jails.'my jail']`, is the text between the quotes; a double-quoted name may not
contain a backslash. Validation accepts any name
of 1 to 64 bytes and checks no character set; names of ASCII letters, digits,
hyphens and underscores are the ones that need no quoting in commands.

| Limit                         | Value                                   |
| ----------------------------- | --------------------------------------- |
| Configuration file size       | 16 MiB                                  |
| `[jails.<name>]` sections     | 256 (`TooManyJails`)                    |
| Enabled jails                 | At least 1, at most 64 (`NativeJailLimit`) |

Keep configuration administrator-owned and readable by the service. The daemon
applies the same admission rules to the configuration file at start and at every
reload, and reads the file only after it passes them:

- The path must not end in a symbolic link (`ConfigSymlink`). Point `--config`
  at the link's target instead.
- It must be a regular file (`ConfigNotRegularFile`). A FIFO, device or socket
  is refused without waiting for a writer.
- It must not be writable by other users (`ConfigWorldWritable`), or by its
  group when that group is not root (`ConfigGroupWritable`). A group-writable
  file whose group is root is accepted.
- It must be at most 16 MiB (`FileTooLarge`).
- A file not owned by root is accepted with the warning
  `config: <path> is owned by uid <uid>, not root`.

The installer installs `config.toml` as `root:fail2zig` with mode `0640`, which
passes every rule. It preserves existing operator configuration and resets that
owner and mode on upgrade; check them when changing the service group.

## Duration strings

`findtime` and `ignoretime` accept seconds or a quoted duration such as `"1h30m"`.
Use `s`, `m`, `h`, `d`, `w`, `mo` and `y` for seconds, minutes, hours, days,
weeks, months and years. A month is 30 days and a year is 365 days. `findtime`
must be positive. Unset or zero `ignoretime` makes exclusions permanent. Its
maximum is 100 × 366 days.

### Durations inside entries and on the command line

The duration of a `banip` or `ignoreip` entry is one word after the address, for
example `"198.51.100.0/24 1d"`. `ban --duration` and `ignore add --for` take the
same form. This form is wider than the key syntax above: besides the units in the
table it accepts a bare number of seconds (`"198.51.100.1 3600"`), longer unit
names such as `sec`, `minute`, `hour`, `day`, `week`, `month` and `year` in any
case, and fail2ban-style arithmetic. The result must be a whole number of seconds,
at least 1 and at most 100 × 366 days. `--timeout` and migration window arguments
remain plain integers.

## `[global]`

### Logging and administration

| Key                                         | Type / default                          | Meaning                                                                                                          |
| ------------------------------------------- | --------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| <span id="log_level"></span>`log_level`     | String, `"info"`                        | `debug`, `info`, `warn` or `err`. Live reload supported.                                                         |
| `log_target`                                | String, `"stderr"`                      | Stderr or an absolute log-file path. The file must not be the socket, the state database, its `-wal`, `-shm` or `-journal` file, or any jail's `logpath` ([path collisions](#path-collisions)). Changing the target requires restart; SIGUSR1 reopens it after rotation. |
| <span id="log_format"></span>`log_format`   | String, `"text"`                        | `"json"` writes every daemon log line as one JSON object (`ts`, `level`, `scope`, message fields). Restart-only. |
| <span id="socket_path"></span>`socket_path` | String, `"/run/fail2zig/fail2zig.sock"` | Local administration and monitoring socket. Absolute path shorter than 108 bytes.                                |
| <span id="pid_file"></span>`pid_file`       | String, `"/run/fail2zig/fail2zig.pid"`  | Deprecated compatibility key; warns when explicitly set and is not written. Use systemd MainPID.                 |

The socket is mode `0660`. Members of the configured service/monitor group can
read aggregate status, metrics and the redacted configuration. Ban lists, history,
firewall inventory and every mutation require uid 0 or the daemon UID, verified
with peer credentials. Every mutation writes one `audit` line to the daemon log
with the command, target, caller UID and outcome.

The administrative commands and `migrate` read `socket_path` from
`/etc/fail2zig/config.toml` when `--socket` is not given, so a custom socket needs
no extra flag. Under the shipped systemd unit a custom `socket_path` or
`state_file` directory also needs a unit override; see the
[custom state directory procedure](../operations/installation.md#custom-state-directory-under-systemd).

### State and resource limits

| Key                                                     | Type / default                                 | Meaning                                                                                                                        |
| ------------------------------------------------------- | ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ |
| <span id="state_file"></span>`state_file`               | Absolute path, `"/var/lib/fail2zig/state.bin"` | Native SQLite store for receipts, checkpoints, policy, retries, owners, effect intent, origins and confirmed history.          |
| <span id="memory_ceiling_mb"></span>`memory_ceiling_mb` | Integer, `64`, minimum `16`                    | Accepted and range-checked; nothing at startup or runtime reads it. `native_memory_ceiling_mb` is the budget the daemon enforces. |
| `native_memory_ceiling_mb` | Positive integer, `512` | Native admission budget in MiB. |
| `native_fd_ceiling`                                     | Positive integer, `8192`                       | Most file descriptors the native plan may use; the default is enough for 64 file jails.                                        |
| `history_retention` | Seconds, `7776000` (90 days) | Closed ban records are eligible for removal after this time. Values outside 30–365 days use the nearest bound and emit a warning. State-file pressure can shorten the retained window. |
| `standing_ceiling` | Integer, `1048576` | Standing entries admitted across all jails and lists. Range 0–16,777,216. Lowering it keeps existing entries and refuses new ones until there is room. |
| <span id="history_max_matches"></span>`history_max_matches` | Integer `0–1024`, `10`                    | Matched log lines kept per address across all jails. A jail can lower its own share.                                           |

The database and its parent must belong to the daemon UID. The historical
`.bin` extension does not make it the legacy binary format.

The daemon trusts history that is consistent with itself: anyone who can write as
the daemon UID can change bans and history in a way the daemon cannot detect. Keep
that account and the state directory restricted to the service, and keep backups
where that account cannot write if you need to check history independently. Native
startup refuses corrupt, incompatible or inaccessible required state instead of
starting empty.

The state file's size is bounded, and there is no setting for its capacity (see the
[resource boundaries](../architecture.md#resource-boundaries)):

- New work (log records, manual bans, `banip` additions, `ignore add`, a new reload)
  is admitted only while the file's used pages, plus the pages owed to work already
  admitted, fit in 262,144 pages (1 GiB). At that line sources wait with
  `StorageCapacity`, the manual commands are rejected with it, and expiry, unban and
  cleanup keep writing; intake resumes by itself when room returns.
- SQLite's own limit is 16,384 pages higher, so the file can reach 1 GiB plus 64 MiB;
  a file past that is refused at startup.
- A full filesystem pauses ingestion with `StorageFull` and retries while rules
  already in the kernel stay enforced.
- The file never shrinks; rows removed by cleanup and retention free pages for reuse
  inside it, and `status` shows allocated and used pages.

A configuration whose resource plan exceeds its memory budget fails with
`NativeMemoryAdmission`. Check `status --details` for the plan of a running
configuration.

Storage failure pauses affected ingestion and reports degraded health while
retaining protection. Preserve the database and WAL/SHM coherently; do not delete
them to clear an error.
See [upgrades](../guides/upgrading.md) and the
[memory model](../architecture/memory-model.md).

At start the daemon raises its soft open-file limit to `native_fd_ceiling`, never
past the hard limit the service grants, then admits its plan against the lower of
the two. Each file jail is charged for eight sources; a plan that does not fit
refuses startup with `NativeFdAdmission`.

### Matched lines in history

Every confirmed event keeps the log line that triggered it, up to
`history_max_matches` lines per address across all jails. `history --details` and
`list --details` show them. A jail can set its own `history_max_matches`, listed
with the jail keys below, to keep fewer; its effective value is capped by the global
total. With global `10` and a jail value of `2`, that jail keeps at most two lines
for an address and all jails together keep at most ten.

`0` hides matched lines at once, and bounded cleanup removes the stored text
afterwards. Decisions and confirmed events stay. Raising the value later cannot
bring deleted lines back. A change applies on `reload` without resetting retry
state or source positions.

### HTTP listener

| Key                                                             | Type / default            | Meaning                                                                        |
| --------------------------------------------------------------- | ------------------------- | ------------------------------------------------------------------------------ |
| <span id="metrics_enabled"></span>`metrics_enabled`             | Boolean, `true`           | `false` removes the HTTP listener; the socket and protection remain available. |
| <span id="metrics_bind"></span>`metrics_bind`                   | IPv4 string, `"127.0.0.1"` | Listen address, IPv4 only. Loopback is not authentication.                     |
| <span id="metrics_port"></span>`metrics_port`                   | Integer `1–65535`, `9100` | Port remains validated even when disabled. Zero does not disable HTTP.         |
| <span id="websocket_max_clients"></span>`websocket_max_clients` | Integer                   | Deprecated: accepted and ignored with a warning. Remove it from the file.      |

Endpoints are `/metrics`, `/api/status` and `/api/health`. Health reports
readiness with HTTP 200/503. `/api/bans` returns 403: ban details are served only
to administrators through the local socket. The
[monitoring API reference](api.md) lists every endpoint, field and metric. HTTP shares the privileged daemon
process. Keep external access controlled or disable it if unused.

### Firewall

`firewall` is a global string, default `"auto"`.

| Value        | Selection behavior                                                                                          |
| ------------ | ----------------------------------------------------------------------------------------------------------- |
| `"auto"`     | Reuse the backend recorded for an existing installation; otherwise probe nftables, then ipset and iptables. |
| `"nftables"` | Probe only nftables; direct netlink.                                                                        |
| `"ipset"`    | Probe only ipset; needs both ipset and iptables tools.                                                      |
| `"iptables"` | Probe only iptables.                                                                                        |

An explicit backend never silently switches to another. With existing state,
`auto` keeps the recorded backend across restarts, including when no bans are active.
An explicit backend or namespace selector that conflicts with the saved installation
is rejected rather than migrating ownership. Restore the recorded setting or use
`auto`; do not delete the database to switch backends. Jail `enforce` selects
enforcement policy, not a backend. If every enabled jail is log-only, enforcement
backend detection is skipped.

The tool backends use fixed paths under `/usr/sbin`. Changing `PATH` has no
effect on selection or standing support. Both need `iptables` and `ip6tables`.
A fresh installation also runs both `-legacy-save` programs to check ownership.
The `iptables` backend requires `iptables-restore` and `ip6tables-restore` before
accepting new bans, even if you currently see traffic from only one family.
It can enforce temporary bans without `ipset`. Standing bans require `ipset`.
The `ipset` backend uses its own restore command.

<span id="on_no_backend"></span>

`on_no_backend` is `"fail-closed"` by default: unusable required enforcement causes
startup refusal. `"log-only"` explicitly permits degraded observe-only operation;
status reports the cause. It does not install protection.

`firewall_namespace` (default `/proc/self/ns/net`) is an ownership anchor, not a
request to enter another namespace. An explicit value must be an absolute path of
at most 256 bytes and may not contain `/self/` or `/thread-self/`, so the default
cannot be written out. Effects remain in the daemon's current network namespace. Custom
selectors and unit overrides that move the daemon between namespaces are
unsupported; leave this setting at its built-in default.

<span id="protect_published_ports"></span>

### Published ports

`protect_published_ports` is a global Boolean, default `false`. It decides whether a
ban also stops the client at ports that this host publishes by rewriting the
destination of a connection. The kernel forwards those connections, so a ban that
checks only traffic addressed to this host does not see them.

| Value | What a ban stops |
| --- | --- |
| `false` | The client's traffic to this host. A published port stays open to the client. |
| `true` | The client's traffic to this host and to every port it publishes. |

Published ports are the ports that Docker, Swarm and Podman publish. **Port forwards
that you wrote by hand are included**, whether they lead to a container, a virtual
machine or another machine. So is routed or VPN traffic whose destination this host
rewrites. The setting covers all of them or none; you cannot choose single ports.

These paths stay open to a banned client with either value:

- a container reached at its own address instead of a published port. Docker closes
  this path by default since version 28. It is open in Podman and in Docker's routed
  mode;
- traffic that this host only routes, VPN transit included;
- neighbours on a bridge, and macvlan containers, which have their own address on the
  network.

Before you turn it on:

- **It needs the nftables backend.** With ipset or iptables the daemon
  [refuses to start](../guides/troubleshooting.md#firewall), or runs without enforcing
  if `on_no_backend` is `"log-only"`. An installation recorded on ipset or iptables
  cannot change its backend, so it cannot use this setting.
- **It needs a restart.** `reload` answers `restart_required`.
- **Turn it on only where this host publishes ports.** The rule uses the kernel's
  connection tracking. A host that publishes ports already runs it. On any other host
  the rule starts it, which costs 256 bytes for each connection and some time for each
  packet, and a client that holds enough connections open can fill the tracking table
  and lock others out.
- **A wrong ban reaches further.** Put the addresses that you depend on in
  [`ignoreip`](#ignoreip).

A ban also cuts connections that are already open. There is one exception: if the
kernel loses its tracking entry for an open connection and the container sends first,
that connection can continue. New connections are refused.

If the kernel refuses the rule, bans keep working for this host. `status` then shows
DEGRADED with the cause `FirewallLayoutNotApplied`, and the daemon tries again at its
next start. [`Covers`](cli-fail2zig-client.md#what-a-ban-covers) in `status` and
`lookup` shows what a ban reaches now. For the steps on a host that runs containers,
see [Hosts with containers](../guides/container-hosts.md).

Releases up to 0.5.5 do not know this key and refuse a file that contains it. Before
a downgrade, follow
[Return to a release without this setting](../guides/upgrading.md#return-to-a-release-without-protect_published_ports).

### DNS and timezone data

`dns_server` is an optional resolver IP literal; `dns_port` defaults to `53`,
accepts `1–65535` and must stay `53` unless `dns_server` is set. The daemon does
not use the system resolver or `/etc/resolv.conf`: every lookup goes to
`dns_server` on `dns_port`. With `dns_server` unset no lookup leaves the host, and
a jail that needs one is refused at start with `HostnameResolutionRequired`.

Only a jail with `rule_files` looks up names, for two reasons:

- A rule with `"subject_kind": "hostname"`. The name sent is the host name the
  rule captured from the log line, so whoever writes that line chooses the name
  the resolver is asked about.
- A host name in the jail's `ignoreip` or `ignore_file`. The name sent is the one
  you configured. A jail without `rule_files` accepts only addresses and networks
  in `ignoreip` and makes no lookups.

Each lookup asks for A and AAAA records over UDP with recursion requested, and
repeats the question over TCP when the reply is truncated. Queries and replies are
plain DNS: they are not encrypted and not DNSSEC-validated, so every network hop
between the host and the resolver sees the names.

A reply counts only when it comes from the configured address and port and carries
the query's random 16-bit id, name and record type. Past those checks the answer is
trusted as it stands:

- Every address in a host-name subject's answer (up to 16) is handled as if the rule
  had matched that address.
- No address in an exclusion's answer is banned.

A resolver, or anyone who can answer in its place, can therefore have an unrelated
address banned or excluded. An answer is cached for its TTL, at most 300 s; an
answer that the name does not exist, for at most 30 s.

When that trust is unsuitable, keep rule subjects as addresses
(`"subject_kind": "ip"`, the default), write exclusions as addresses or networks,
and leave `dns_server` unset. Then no name leaves the host.

A lookup asks one question at a time: A, then AAAA, and once more for each alias
the answer names, up to 8 aliases and 20 questions. Each question waits up to 2
seconds for its reply. A lookup may ask one unanswered question a second time,
once in total across all its questions, and the whole lookup has 4 seconds. The
answer is definite when it is an address list or says the name does not exist.
Any other outcome is a failed lookup with one of these causes:

| Cause         | Kind      | Meaning                                                                                                   |
| ------------- | --------- | --------------------------------------------------------------------------------------------------------- |
| `capacity`    | unusable  | The answer exceeds a bound: more than 16 addresses, 8 aliases, 128 records in one reply, 20 questions, or 64 KiB of name-parsing work. |
| `invalid`     | unusable  | The reply is malformed, its aliases loop, or a UDP reply is larger than 4,096 bytes. An oversized UDP reply is refused, not asked again over TCP. |
| `zero_ttl`    | unusable  | A record in the answer has a TTL of 0, so the answer expires before the lookup can use it.                 |
| `expired`     | transient | No usable reply within the lookup's 4-second limit, which is how a resolver that does not reply shows, or a record's TTL ran out before the lookup finished. |
| `timeout`     | transient | A question went unanswered after the lookup's one repeat was used, before the 4-second limit.             |
| `unavailable` | transient | A socket could not be opened, a query could not be sent, the TCP connection was refused or closed, or another network error occurred. |
| `server`      | transient | The resolver answered with an error code other than "no error" or "name does not exist", such as SERVFAIL or REFUSED. |
| `incomplete`  | transient | The reply has neither the records asked for nor a denial with an SOA record, or the resolver did not recurse. |
| `truncated`   | transient | The reply over TCP was still marked truncated.                                                            |

An unusable cause comes from the content of the answer, so asking the same
resolver again gives the same result. A transient cause comes from the network or
the resolver's state and can clear on the next ask.

A failed lookup for a host-name subject ends at once, whatever its cause. The
name yields no address, so the line produces no ban. The reader advances
past it as it would for any other line without a match. The daemon remembers the failure
for 300 s and does not ask about that name again until then. A lookup of the same
name for an exclusion that gets a definite answer replaces the failure earlier.
Only the daemon log distinguishes a failed lookup from other lines without
a match. The warning names the jail, the host name
and the cause, at most once a minute per source, with the number of failed
lookups since the last warning:

```text
jail sshd: log subject mail.example.net gave no usable answer (expired); 3 host-name lookups failed since the last notice; lines that need one produce no ban for 300 s
```

Two consequences follow. While the resolver is down or unreachable, lines with
host-name subjects produce no ban. And each distinct name that cannot be resolved
can delay its jail by up to the 4-second lookup limit, because the jail reads
nothing else from its files while the lookup runs.

A host name in `ignoreip` or `ignore_file` is handled by kind. An unusable answer
can neither clear nor condemn an address, so a line whose address that exclusion
would have to clear produces no ban and is not held; the failure is remembered
for 300 s and logged like a subject's. A transient failure holds the line instead: the
daemon asks again about once a second and keeps the line, its receipt and the
source's position; it does not ban an address that the pending exclusion might
cover, and it does not skip the line. While the line is held, the jail reads
nothing else from its files, so its backlog grows; other jails keep reading. The
hold has no deadline and clears by itself on the first definite or unusable
answer.

`fail2zig status` shows a source held for an exclusion as a `Waiting:` row, for
example `Waiting: sshd /var/log/auth.log (DnsUnresolved: expired, held 2m)`, and
`fail2zig jails` shows `waiting (DnsUnresolved: expired, held 2m)` as the jail's
source health. A hold does not change the protection state. See the
[client reference](cli-fail2zig-client.md) for the JSON fields.

`timezone_root` defaults to
`"/usr/share/zoneinfo"` for named timezone data. Leave these defaults unless the
chosen input contract requires an explicit deployment setting.

## `[defaults]`

| Key                                       | Type / default                            | Meaning                                                                                                        |
| ----------------------------------------- | ----------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| <span id="findtime"></span>`findtime`     | Positive seconds/duration, `600`          | Window for repeated failures.                                                                                  |
| <span id="maxretry"></span>`maxretry`     | Integer `1–128`, `5`                      | Failures required within findtime.                                                                             |
| <span id="source"></span>`source`         | String, `"auto"`                          | `auto`, `file`, `journald` or `internal`.                                                                      |
| <span id="enforce"></span>`enforce`       | Boolean, `true`                           | `true` enforces through the selected global backend; `false` observes without enforcing.                       |
| <span id="banaction"></span>`banaction`   | Deprecated string, `"nftables"`           | Compatibility spelling; `nftables`, `iptables`, `ipset` mean enforce, and `log-only` means observe.            |
| <span id="ignoreip"></span>`ignoreip`     | String array, `[]`                        | IPs/CIDRs never banned, each optionally followed by a duration. The shipped example includes loopback ignores. |
| <span id="banip"></span>`banip`           | String array, `[]`                        | IPs/CIDRs banned while listed, permanent or timed (`"198.51.100.0/24 1d"`). Applied at start and on reload.    |
| <span id="ignoreself"></span>`ignoreself` | Boolean, `true`                           | Excludes the host's own IPv4/IPv6 addresses, loopback included, in every jail, custom-rule jails too ([self](#self-exclusion)). |
| <span id="ignoretime"></span>`ignoretime` | Seconds/duration, unset (`0`, permanent)  | Default life of an exclusion with no duration of its own, configured or `ignore add` without `--for`.          |

Prefer `enforce = true/false` in new configurations. `banaction` remains accepted
for compatibility and emits a deprecation warning when explicitly set. Do not
combine the two in one section. Neither setting selects the firewall backend or
enables arbitrary shell actions.

### Configured bans and exclusions

A `banip` entry has origin `config`. Entries without a duration are standing
bans. Timed entries are active bans with a maximum duration of seven days.
Edit the list and reload to change or remove a configured ban. A jail holds at
most 1,024 effective `banip` entries. Host names are rejected.

An address in both the effective `ignoreip` and the effective `banip` of one jail,
as equal entries or one containing the other, is a configuration error: the daemon
refuses to start, and `reload` reports `rejected` naming the jail and the address.

<span id="self-exclusion"></span>
`ignoreself` applies the same way to every jail: a jail with `rule_files`
excludes the host's addresses exactly as a built-in jail does. The daemon reads
the addresses from the kernel at start and at every reload that is not rejected
and needs no restart, including a reload whose configuration is unchanged. An
address assigned between reloads is excluded from the next reload. When the
addresses changed, the reload reports the reason
`host addresses changed: <count> found; ignoreself jails exclude them` and logs
`native reload: host addresses changed: count=<count> addresses=<list>`. At start
the daemon logs `native: host addresses read: count=<count> addresses=<list>`.

A reload that finds changed addresses and nothing else to change reports
outcome `applied`, because the jails' exclusions changed; it reports `noop` only
when the addresses are the same.

If a reload cannot read the addresses, every jail keeps excluding the last
addresses it read, the daemon logs a warning naming the cause, and the reload
reports the reason
`host addresses could not be refreshed: <cause>; the last known host addresses stay excluded`.

If the read fails at start, no host address is excluded until a read succeeds.
The daemon logs the failure once:

```text
native: this host's addresses could not be read: <cause>; ignoreself covers no address; retrying every 1 s to 60 s until a read succeeds
```

It then retries on its own: the first retry comes 1 s later, and each failed retry
doubles the wait up to 60 s. Failed retries are not logged. While the read is
failing, `fail2zig status` shows `Host addresses: unreadable (<cause>); retrying`
and its JSON carries `"host_addresses":"unreadable"` with the cause in
`host_addresses_cause`; once a read has succeeded they are `"read"` and `null`.
When a retry or a reload reads the addresses, every `ignoreself` jail excludes
them at once and the daemon logs:

```text
native: this host's addresses were read after a failed start read: count=<count> addresses=<list>; ignoreself jails exclude them
```

`fail2zig ignore list` shows the host addresses with source `self` for every
jail that excludes them, including a jail with `rule_files`.
`self` entries do not count against the 128-entry ignore limit. A jail list for `ignoreip` or
`banip` replaces, rather than appends to, the `[defaults]` list.

`ignoretime` is unset or `0` for permanent. A jail value overrides `[defaults]`,
and `0` in a jail restores permanent under a `[defaults]` value. A duration written
on the entry, or `ignore add --for`, wins. A non-zero value on a `rule_files` jail
is refused.

<span id="timed-entries"></span>

### Timed entries

A `banip` or `ignoreip` entry written with a duration, and an `ignoreip` entry that
takes `ignoretime`, is timed. The period starts when the daemon first applies the
entry, at start or at a reload, and runs once: a reload or a restart does not
restart it. Changing the entry's duration, or the `ignoretime` it takes, starts a
fresh period, as does removing the entry, reloading and adding it back. When the
period runs out the entry stays in the file and does nothing. A timed `banip`
entry longer than seven days runs for seven days and emits a warning. A timed
exclusion is shown by `ignore list`. A timed
`ignoreip` entry is refused on a jail with `rule_files`.

<span id="bantime"></span>
<span id="bantime-increment-settings"></span>

### Ban lengths and ignored settings

A confirmed detection ban counts as a strike for the address across jails. The
first three strikes run for 1 hour, 1 day and 7 days. A fourth strike becomes a
standing ban when standing has room and is available. Otherwise the daemon
places a 7-day active ban and reports the promotion waiting. The strike window
is 30 days from the preceding detection ban's end. Operator bans add no strike.
Use `unban` or `history reset` to clear strikes. `release` clears strikes when it removes a standing entry placed by detection.

The loader accepts and ignores `bantime` in defaults and jails, including the
value `"permanent"`. It also ignores these former escalation keys:

| Ignored setting | Scope |
| --- | --- |
| <span id="bantime_increment_enabled"></span>`bantime_increment_enabled` | Defaults and jails |
| <span id="bantime_increment_multiplier"></span>`bantime_increment_multiplier` | Defaults and jails |
| <span id="bantime_increment_factor"></span>`bantime_increment_factor` | Defaults and jails |
| <span id="bantime_increment_formula"></span>`bantime_increment_formula` | Defaults and jails |
| `bantime_increment_scope` | Defaults and jails |
| <span id="bantime_increment_max_bantime"></span>`bantime_increment_max_bantime` | Defaults and jails |
| `bantime_increment_jitter` | Defaults and jails |
| <span id="bantime_increment_decay"></span>`bantime_increment_decay` | Defaults and jails |

Startup, `--test-config` and `upgrade-check` report the ignored settings.
The loader also ignores jails using the former internal repeat-offender feed.
An enabled file or journal jail with `filter = "recidive"` fails validation
with `RetiredFilter`. A disabled jail can retain the setting. The jail's name
alone does not select this filter.

## `[jails.<name>]`

A jail declares a source, matcher and policy. Enabled jails must have admitted
protection; unknown built-in filters without native rule files fail validation.

<span id="maxretry-1"></span>
<span id="findtime-1"></span>
<span id="bantime-1"></span>
<span id="banaction-1"></span>
<span id="enforce-1"></span>
<span id="ignoreip-1"></span>
<span id="per-jail-bantime_increment_"></span>

| Key                                             | Default / contract                                                                                                            |
| ----------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| <span id="enabled"></span>`enabled`             | `true`; disabled jails are not started.                                                                                       |
| <span id="filter"></span>`filter`               | Built-in service name, or the service name for a custom rule-file jail. Built-ins accept hyphen/underscore forms.             |
| <span id="logpath"></span>`logpath`             | Array of up to 8 file paths or glob patterns, default empty. Write absolute paths that the service can read: unlike `rule_files`, `journal_executables` and `ignore_file`, entries are not checked for being absolute. A pattern may use `*`, `?` and `[...]` in any path component; a name that starts with `.` matches only a pattern that starts with `.`. A jail reads at most 8 files across all its entries ([glob limits](#glob-limits)). A symbolic link, or a file or directory any user can write, is refused when the source opens it ([refused paths](../guides/log-lifecycle.md#refused-paths)). |
| `source`                                        | Inherits defaults. Prefer explicit source selection for reviewed configurations.                                              |
| `maxretry`, `findtime`, `enforce`    | Override the corresponding default. `banaction` remains a deprecated compatibility input.                                     |
| `ignoreip`, `banip`                             | Each replaces, rather than appends to, the defaults list. Repeat loopback entries when overriding `ignoreip`.                 |
| `ignoreself`, `ignoretime`                      | Override the `[defaults]` values for this jail.                                                                               |
| <span id="on_truncation"></span>`on_truncation` | `"refuse"` (default) or `"restart"`; file sources only, rejected in `[defaults]`. See [log file lifecycle](../guides/log-lifecycle.md). |
| `history_max_matches`                           | Optional integer `0–1024`; omitted inherits the global value. Jail-only: `[defaults]` does not define it. Applies on reload.  |

`on_truncation` applies to every `logpath` of the jail and covers a file truncated
in place, a file whose first bytes changed since they were read
(`prefix_changed`), a rotated-out file removed with unread bytes, and a log
replaced by a different file. `refuse` pauses the affected source while other jails
continue enforcing. A changed prefix cannot be acknowledged with `repair-source`.
For a repairable loss, `status` gives the command. `restart` resumes and
records a continuity-loss event. The diagnostics are `InvalidTruncationPolicy`,
`TruncationPolicyNotFileSource` and `TruncationPolicyNotAllowedInDefaults`. A
change is restart-only. Neither value recovers records that were never read.

### Glob limits

A jail reads at most 8 log files across all its `logpath` entries. A file it
already reads keeps its place when discovery runs again and across restarts, so a
newly matched file never takes over another file's saved position. Free places go
to new matches in the order of the `logpath` entries, then in byte order of path.
When the matches exceed the free places, the jail keeps reading the files it has
and the others wait unread: `fail2zig status` shows a `Limited:` row with the
pattern and the number of unread files, and the daemon logs a warning, at most
once a minute, when that number changes. The source stays healthy and the
protection state does not change.

While files wait, a file the jail has read to its end and that has not grown for
5 minutes gives up its place, whether it was renamed, removed or neither. The
daemon logs the release and keeps the file's position in memory, and the freed
place goes to the next waiting match in path order. A released file:

- keeps its saved position, also across restarts, and is never read again from its
  start;
- does not count as waiting while it has not grown; one that grows again waits for a
  place like any other match and is then read from where it stopped;
- is recognised by device and inode, so a rotated copy is found under its new name,
  and a renamed copy read to its end is released the same way when a restart finds a
  new file at its old path;
- loses its saved position when a full discovery pass no longer finds it; if it was
  not read to its end, a `rotated_unread_removed` loss is recorded, as for a removed
  file.

At start, saved positions beyond the 8 places are placed by state: a file still at
its path and read to its end is released again, a file with unread data takes the
place of one that is read to its end, and the rest wait to be read from their
saved positions. A rotated log therefore needs places for its successor and its
rotated copy only until the copy has been quiet for 5 minutes.

Discovery visits at most 65,536 directory entries per pass across all of a jail's
patterns and follows a pattern at most 16 path components deep. Exceeding either
limit pauses the source with cause `DiscoveryEntryLimit` or `DiscoveryDepthLimit`.

<span id="source-1"></span>

### Source and time contracts

At startup, an undated file without a saved position skips complete lines
already in the file. An unfinished line starts at its first byte. A file with
no newline starts at byte zero. On later scans a newly matched file starts
at byte zero. A saved checkpoint takes precedence in either case. See
[reading position during rotation and waits](../guides/log-lifecycle.md#reading-position).

The record limit is 2,048 bytes. For files it includes the encoded newline.
For the journal it applies to the bytes of `MESSAGE` before text decoding.
The daemon skips a complete oversized record without matching it. It commits
`rejected-oversized` and advances to the next record in the same transaction.
An unfinished file line waits for its newline.

Decoded text has its own 2,048-byte limit. A record whose text is longer after
decoding, including any replacement of invalid file encoding, is rejected as
malformed: the daemon commits it with the disposition `time-rejected-malformed`
and advances the checkpoint past it in the same transaction, without matching
it. A journal `MESSAGE` that is not valid text, or that decodes to a NUL,
carriage return or line feed, is rejected the same way. Each rejection counts as
`malformed` in the warning about rejected records, logged at most once a minute
per jail.

The daemon buffers up to 64 KiB of each journal JSON line. For a longer line
it validates the whole object in bounded chunks through the terminating newline.
The top-level `__CURSOR` field may appear anywhere in the object. It must occur
exactly once and contain a string of 1 to 512 decoded bytes with no NUL. After
validation the daemon counts one oversized rejection and saves that cursor.
Invalid JSON or a missing, repeated or invalid cursor leaves the source paused
at its previous checkpoint. The journal format allows fields in any order.
[Journal JSON format](https://systemd.io/JOURNAL_EXPORT_FORMATS/#journal-json-format)

A valid smaller envelope that exceeds the 256-field limit or the 512 KiB
parsing workspace is also rejected with its envelope byte count. The per-source
count in `status --output json` is `oversized_rejections`.

The journal reader runs `journalctl` once per read, and each run has a 5-second
deadline. After a read that found no new entries, the next run waits at least 1
second.

A run that exits 0 succeeds even if it wrote to standard error: its entries are
processed and its cursor is saved, the error text is read and discarded without
being stored or shown, and the source stays healthy. `fail2zig jails --output json`
then reports `source_stderr_present: true`, and the daemon logs a warning with the
byte count, at most once a minute per jail.

A run that exits with a non-zero status, is killed by a signal or misses its
deadline fails with `JournalChildFailed` or `JournalTimeout`:

- The daemon reads again after 1, 2, 4, 8 and 16 seconds and then every 30 seconds.
- After 12 failed retries it pauses the source with that cause while other jails keep
  enforcing, and a daemon restart tries again.
- While it retries, `fail2zig jails` shows `broken (<cause>; exit=<code>)` or
  `broken (<cause>; signal=<number>)`, with `; stderr` when the failed run wrote to
  standard error.

| Key                       | Contract                                                                                                                                   |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `timestamp`               | File inputs require an explicit format: `iso8601`, `syslog`, `epoch_seconds`, `common_log` or `undated`. Choose for the actual log format. |
| `timezone_offset_minutes` | Fixed offset from UTC, `-1439–1439`, for the selected timestamp contract.                                                                  |
| `timezone`                | Named timezone; cannot be combined with the fixed offset.                                                                                  |
| `timezone_ambiguity`      | `reject`, `earlier` or `later`; requires a named timezone.                                                                                 |
| `journal_executables`     | Optional exact origin profile. Built-in SSH jails discover trusted standard paths when omitted; custom journal rules require it.           |
| `rule_files`              | Up to eight distinct absolute paths to bounded native JSON rules.                                                                          |
| `ignore_file`             | Optional absolute path to an ignore-policy file, for jails with `rule_files` only; an enabled jail that sets it without `rule_files` is refused at start. Its contents and its path reload live. |

```toml
[jails.sshd]
filter = "sshd"
source = "journald"
journal_executables = ["/usr/sbin/sshd", "/usr/lib/openssh/sshd-session"]
```

The `source` values:

- `auto` resolves the configured source at startup.
- `file` reads declared paths.
- `journald` requires journalctl and admitted origins.
- `internal` is accepted for compatibility. The loader ignores jails using it.

A built-in SSH jail with no `journal_executables` setting discovers available
root-owned executables from a bounded catalog of standard SSH paths. Discovery
rejects unsafe path ownership or permissions. An explicit nonempty list remains an
exact override; an empty list is invalid, and custom journal rules require an explicit
profile.

A source is healthy only after its runtime checks pass; configuration validation
alone is not that check. A missing log file is reported as `missing (FileNotFound)`
by `jails` and is not a failure. See [log watching](../architecture/log-watching.md)
and the [log file lifecycle](../guides/log-lifecycle.md).

<span id="backend-deprecated"></span>
<span id="deprecated-and-reserved-keys"></span>

For PortSentry v2.0.7, use `filter = "portsentry"`, `source = "file"` and
`timestamp = "iso8601"` with the history file. Follow the
[sensor and jail setup](../guides/portsentry.md); this is not a generic syslog or
legacy PortSentry input. PortSentry recreates its history file at every start, so
choose `on_truncation` for that jail deliberately. File encoding replacement is
described under [log watching](../architecture/log-watching.md#malformed-file-encoding).

### Deprecated and migration-managed settings

`backend` is a deprecated source alias accepted in defaults/jails: `systemd`
maps to `journald`; `auto`, `polling`, `pyinotify` and `gamin` map to `auto`.
Using both `source` and `backend` in one section is an error. It never chooses
the firewall backend. Each section that uses `backend` logs one warning, at
`--validate-config` and at start: `config: [<section>] 'backend' is a deprecated
fail2ban compatibility alias; use source = "<source>"`.

`native_ingestion` defaults to true; `false` fails validation with
`NativeIngestionRequired`. `compatibility_manifest` (`[global]`, a string) and
`compatibility_pending` (`[global]` and jails, a boolean) are written by the
migration tools. The manifest blocks nothing by itself. While
`compatibility_pending` is true in a jail, that jail fails with
`CompatibilityNotAdmitted` if enabled; while it is true in `[global]`, every
enabled jail does. Do not clear it by hand to force an unsupported imported jail
into service.

<span id="validation"></span>

## Validation and reload

```bash
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
```

Both validation commands and `upgrade-check` require 1 to 64 enabled jails.
Disabled jails and ignored internal jails do not count. Import can still write
a draft with every jail disabled. Enable a file or journal jail before using it.
The daemon checks available resources separately at startup.

Diagnostics identify file, line, column, section and key when available. Unreadable
files and permission failures can be positionless. Validation summarizes configured
sources and prints `on_truncation=<value>` for each file jail; an `auto` source is
resolved when the daemon starts. Inspect the actual source and readiness through
`fail2zig jails` and `fail2zig status`.

### What a reload applies

`fail2zig reload` applies these changes without a restart:

- `[global]`: `log_level`, `history_max_matches`, `history_retention` and
  `standing_ceiling`. Every other global key is restart-required. A reload that changes only `log_level` returns `applied`,
  and the new level takes effect at once; `fail2zig config` shows it as
  `global.log_level`.
- Per jail: `maxretry`, `ignoreip`,
  `ignoreself`, `ignoretime`, `banip` and `history_max_matches`.
- Adding a jail section and removing one.
- The contents of a custom jail's `ignore_file`.

These per-jail keys return `restart_required`: `enabled`, `findtime`, `source`,
`filter`, `logpath`, `timestamp`, `timezone`, `timezone_offset_minutes`,
`timezone_ambiguity`, `journal_executables`, `rule_files`, `on_truncation` and
`enforce`/`banaction`. A policy edit on a disabled jail or on an `internal`-source
jail is also restart-required. An `ignoreip` edit is rejected when the configured
entries plus the runtime entries of a jail exceed 128. See
[reload outcomes](cli-fail2zig-client.md#reload).

### Path collisions

The socket, the state database, the daemon's log file and every jail's `logpath`
must name different files. The daemon compares them by resolved path and by
device and inode, so a symbolic link or hard link to another of these files also
collides. The rules:

- The socket must not be the state database or its `-wal`, `-shm` or `-journal`
  file.
- A `log_target` file must not be the socket, the state database or any of its
  sidecar files.
- A `logpath` entry must not be the socket, the state database or the
  `log_target` file.

The daemon checks these at start before it opens the log file, and refuses to
start with `config: <first> and <second> are the same file; refusing to start`.
A reload checks the proposed configuration, including any newly added jail's
`logpath`, and returns `rejected` with `config: <first> and <second> are the same
file`. A `log_target` or `logpath` whose parent directory does not exist yet is
not treated as a collision.

### Validation errors

| Error                                                       | Cause                                                              |
| ----------------------------------------------------------- | ------------------------------------------------------------------ |
| `ConfigWorldWritable`, `ConfigGroupWritable`                | The file's permissions let other users change it.                  |
| `ConfigSymlink`, `ConfigNotRegularFile`                     | The configuration path ends in a symbolic link, or is not a regular file. |
| `InvalidValue`                                              | A value of the wrong type or outside its range; also `source` with `backend`, or `enforce` with `banaction`, in one section. |
| `InvalidMaxretry`, `InvalidIncrement`, `InvalidIgnoretime`  | The named policy key is out of range.                              |
| `InvalidBanip`, `InvalidEntryDuration`                      | A `banip` entry or the duration on an entry does not parse.        |
| `BanListConflict`, `BanListLimit`                           | An address is in both `ignoreip` and `banip`, or a jail has more than 1,024 `banip` entries. |
| `UnknownFilter`                                             | `filter` names no built-in and the jail has no `rule_files`.       |
| `InvalidNativeTimezone`, `InvalidNativeRules`, `InvalidNativePath`, `InvalidNativeDns` | A timezone, rule file, path or DNS setting is invalid. |
| `MemoryCeilingTooLow`                                       | `memory_ceiling_mb` is below its minimum.                          | Neither successful
syntax validation nor a reload request establishes installed firewall protection.

The [parser](../../engine/config/config.zig),
[shipped example](../../deploy/fail2zig.toml.example)
and [fail2zig.toml(5)](../man/fail2zig.toml.5)
define the accepted configuration.
