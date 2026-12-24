---
title: 'Troubleshooting'
description: 'Find why the daemon will not start, a jail is paused, protection is degraded, a command is refused or a ban did not happen, and the command that fixes it.'
sidebar_position: 7
category: Getting Started
audience: operator
last_verified: 2026-11-17
---

Start with the symptom. Every refusal fail2zig makes is deliberate and named: the
daemon would rather stop than run on state it cannot trust. The name tells you
what it protects and what to restore.

## Where to look first

```bash
sudo systemctl status fail2zig
sudo journalctl -u fail2zig -n 50 --no-pager
sudo fail2zig status
sudo fail2zig jails
```

- The journal holds the refusal line when the daemon will not start.
- `status` shows protection, intake, the state file and any paused source.
- `jails` shows each jail's source health.

When you report a problem, attach a [support bundle](../operations/support-bundle.md).

## The daemon will not start

The daemon logs one line that names the cause, then exits. Under the shipped
unit, systemd retries every 5 seconds (`Restart=on-failure`), so the same line
repeats in the journal until the cause is fixed.

| Exit code | Meaning |
| --- | --- |
| 1 | Startup was refused: state, firewall, log target or admission. |
| 2 | The configuration could not be loaded or failed validation. |

### Configuration

Check a configuration without starting the daemon:

```bash
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
```

It prints `config: OK (N jail(s) configured)` or the same error the daemon would log.

| Log line | Cause | Fix |
| --- | --- | --- |
| `config: <path>: world-writable (mode NNNN); refusing to start` | Anyone on the host can edit the file. | `chmod 0640 <path>`, as the line says. |
| `config: <path>: writable by a non-root group (mode NNNN); refusing to start` | A group other than root can edit the file. | `chmod 0640 <path>`. |
| `config: <path>: symbolic link; refusing to start — fix: pass --config the link's target` | The configuration path ends in a symbolic link. | Pass the link's target to `--config`. |
| `config: <path>: not a regular file; refusing to start` | The path names a FIFO, device, socket or directory. | Point `--config` at a regular file. |
| `config: <first> and <second> are the same file; refusing to start` | The socket, state database, `log_target` file or a `logpath` name one file. | Give each its own path. See [path collisions](../reference/config.md#path-collisions). |
| `config: <path>:<line>:<col>: <Error> (key 'k' in [section])` | A key, section or value the parser does not accept. Unknown keys are errors, never ignored. | Correct the line. See the [configuration reference](../reference/config.md). |
| `config: validation failed: <Error>; <detail>` | The file parses but a setting is not allowed. | See the validation table in the [configuration reference](../reference/config.md). |
| `config: validation failed: NativeIngestionRequired` | `native_ingestion = false`. | Remove the key or set it to `true`. |
| `config: validation failed: CompatibilityNotAdmitted` | `compatibility_pending = true` in an enabled jail, or in `[global]` with any jail enabled. The migration tools set it on an import that is not yet admitted. | Resolve it through the [migration workflow](migration-from-fail2ban.md). Do not set it to false by hand. |
| `log target '<target>' unusable: <Error>; refusing to start` | The `log_target` file cannot be opened. | Make the directory exist and writable by the service. Under systemd see [daemon log file and rotation](../operations/installation.md#daemon-log-file-and-rotation). |

A configuration owned by a user other than root logs
`config: <path> is owned by uid N, not root` as a warning. The daemon still starts.

### Firewall

| Log line | Cause | Fix |
| --- | --- | --- |
| `firewall: no usable backend (<cause>); refusing to run unprotected` | A jail enforces, but no firewall backend can be used: missing tools, missing capability or no kernel support. The cause is in the brackets. | Fix the named cause. To run detection without enforcement on purpose, set `on_no_backend = "log-only"`; the daemon then runs DEGRADED. |
| `firewall: protect_published_ports works only with nftables, but this <host or installation> uses <backend>; <what to change>` | `protect_published_ports` is on, and the selected or recorded backend is ipset or iptables. The line `firewall: no usable backend ... (protect_published_ports needs the nftables backend)` follows it. | For a host, make nftables usable, or remove the setting. For an installation, remove the setting, because a recorded backend cannot change. See [Published ports](../reference/config.md#published-ports). |
| `firewall: saved backend 'X' conflicts with requested backend 'Y' (InstallationMismatch)` | `firewall` was changed while the state file still belongs to the earlier backend. | Restore `firewall = "X"` or `"auto"`. Do not delete the state file to switch backends. |
| `firewall: saved namespace selector ... conflicts with requested selector ... (InstallationMismatch)` | `firewall_namespace` was changed against existing state. | Restore the previous `firewall_namespace`. |
| `jail retirement still awaits firewall settlement` | A removed or disabled jail left unfinished firewall work. This can happen on a log-only start after enforcement. | Restore access to the saved namespace and backend, including `CAP_NET_ADMIN` and any required tools, and restart with the same state file. The daemon resumes [retirement](../architecture.md#reload-and-jail-retirement). |
| `NativeNamespaceAlreadyRunning` | Another enforcing fail2zig daemon runs in the same network namespace. | Stop the other daemon, or see [a second installation](../operations/installation.md#a-second-installation-in-the-same-network-namespace). |

For the [tool backends](../reference/config.md#firewall), check the path named
in the journal under `/usr/sbin`. Changing `PATH` does not change the tool
fail2zig runs. If the daemon keeps failing to start a tool
(`SpawnFailed` or `SystemError`) although the file exists and is executable, each
failed start can leave resources charged to the daemon. Reinstall the package that
provides the tool, restart the service, and check `fail2zig status`.

### State file

These lines begin `native: startup failed: <Name>; refusing to start`,
`native: startup recovery failed: <Name>; refusing to start` or
`native: state authority admission failed: <Name>`. In every case **keep the state
file**. Deleting it discards every ban, every read position and the history.

| Name | Cause | Fix |
| --- | --- | --- |
| `RetryGenerationMismatch` | A jail's source, filter profile or policy differs from what the state was saved with. The daemon also logs `source/profile or policy differs from saved state`. | Restore the previous source configuration and SSH executable layout, then restart. |
| `SourceGenerationMismatch` | A saved source belongs to a different jail or source definition than the configured one. | Restore the source configuration the state was written with. |
| `UnsupportedSchema` | This executable cannot open the database schema. | For state older than schema 29, start 0.4.14 and then 0.5.5. For schema 29, start 0.5.5. See the [upgrade guide](upgrading.md). For newer state, run a compatible release or [roll back](upgrading.md#roll-back) with the matching backup. |
| `NativeStateMigrationRequired` | The state file is in a retired binary format that no supported release writes. | There is no converter; start from a fresh state. See [which releases can upgrade](upgrading.md#which-releases-can-upgrade). |
| `CorruptDatabase` | The file is not empty and is not an SQLite database. | Check `state_file` points at the right file. Restore from a backup. |
| `ForeignDatabase` | The file is an SQLite database that fail2zig did not create. | Check `state_file` points at the right file. |
| `schema N migration refused: backup <file> already exists` | An earlier upgrade left its backup in place. | Keep it if it is the only copy of earlier state; otherwise move it aside and restart. See [upgrading](upgrading.md). |
| `NativeAuthorityAlreadyRunning` | Another process holds the state file: a second daemon, a migration or a repair. | Stop the other process. |
| `UnsafePermissions` | The state file or its directory is not owned by the service user, or is accessible to group or others. | Restore the service user as owner, with no group or other access to the file and no group or other write on the directory. |
| `the service cannot write the state directory '...'` | The systemd unit does not grant write access to a custom directory. | Add the override from [custom state directory under systemd](../operations/installation.md#custom-state-directory-under-systemd). |
| `InvalidRetryPolicy` | A stored policy record is malformed. | Do not edit the state. Collect a support bundle and report it. |
| `RestoreRequired` | A record commit was rolled back and the pipeline could not resume. | Restart once. If it repeats, collect a support bundle and report it. |
| `Interrupted` | A storage step at start exceeded its work limit. v0.4.11 did this when it put thousands of bans back into the kernel. | On v0.4.11, install 0.4.12 or later and start the service; it resumes from the same state. On a later release, restart once; if it repeats, collect a support bundle and report it. |

A `state_file` under `/run/` or in a tmpfs directory logs
`persist: state_file '<path>' is on volatile storage (tmpfs or /run): state will
not survive restart; use /var/lib/fail2zig` as a warning, both at
`--validate-config` and at start. Validation still exits 0, the daemon starts,
and every reboot then begins from empty state. A `state_file` on persistent
storage logs no such warning.

### Sockets

| Log line | Cause | Fix |
| --- | --- | --- |
| `ipc: '<path>' is served by another process` | A daemon is already serving `socket_path`. | Stop it, or give this installation its own `socket_path`. |
| `ipc: refusing to serve '<path>': <reason>` | The socket directory is not owned by root or the service user, or is open to others. | Restore the directory's owner and mode. The shipped unit creates `/run/fail2zig` with mode `0710`. |
| `ipc: socket path '<path>' no longer trustworthy (<reason>); refusing new connections` | The daemon is running and a new connection found the socket directory or the socket file changed, for example `ParentTooPermissive` after a `chmod` that opened the directory to others. | Restore the directory's owner and mode. No restart is needed. |
| `config: cannot prepare socket directory: <Error>` | The directory above `socket_path` cannot be created. | Create it, or grant it in the unit as for a custom state directory. |

While a running daemon refuses new connections, open connections stay served,
commands from a new connection fail, and `/api/health` answers 503 with the
`admin` component `degraded`. The daemon checks the path again every second.
Within a second of the owner and mode being restored it logs
`ipc: socket path '<path>' verified again; accepting connections`, accepts
commands, and the `admin` component returns to `ok`. If the socket file itself was removed or
replaced while the directory was open, the check keeps failing; restart the
service to create a new socket.

### Limits and jail definitions

| Name | Cause | Fix |
| --- | --- | --- |
| `NativeMemoryAdmission` | The configured jails need more memory than `native_memory_ceiling_mb` allows (default 512). | Raise `native_memory_ceiling_mb`, or enable fewer jails. |
| `NativeFdAdmission` | The configured sources need more file descriptors than `native_fd_ceiling` or the process limit allows. | Raise `native_fd_ceiling` and the unit's `LimitNOFILE`, or watch fewer files. |
| `NativeJailLimit` | No jail is enabled, or more jails are enabled than the daemon supports. | Enable at least one jail; reduce the count. |
| `RetiredFilter` | An enabled jail selects `filter = "recidive"`. The strike system handles repeat offenders. | Remove the obsolete jail or disable it. Keep a file or journal jail with a supported filter for each service you want to protect. |
| `HostnameResolutionRequired` | A custom rule produces host names and no resolver is configured. | Set `dns_server`, or change the rule to capture addresses. |
| `ConsumerSourceMismatch` | The rule files of one jail name different sources. | Put rules for different sources in different jails. |

## Protection shows DEGRADED

`fail2zig status` prints `Protection: DEGRADED` with a `Cause:` row. The daemon is
running, and what it reports as enforced is only what it has confirmed in the
kernel.

| Cause | Meaning | What to do |
| --- | --- | --- |
| a backend name such as `IptablesUnavailable` | No usable firewall backend and `on_no_backend = "log-only"`. | Fix the backend. Bans are logged, not applied. |
| `PublishedPortsNeedNftables` | `protect_published_ports` is on, the backend is not nftables and `on_no_backend = "log-only"`. | Make nftables usable or remove the setting. Bans are logged, not applied. |
| `FirewallLayoutNotApplied` | The installed rules differ from `protect_published_ports`: the kernel refused to add or remove the rules for published ports. New bans still work for what `Covers` names. | See [the rules for published ports](#the-rules-for-published-ports-were-not-changed). |
| `FirewallWithdrawn` | An administrator ran `fail2zig firewall withdraw`. | Restart the daemon to enforce again. `reload` does not lift it. |
| `ReadbackPending` | The daemon has not yet read the kernel state since start. | Wait; it clears after the first successful readback. |
| `ReadbackStale` | The last attempt to read the kernel state failed or found foreign changes. | Check `fail2zig firewall show` and the journal. The daemon logs `readback recovered` when it clears. |
| `EffectRemovalOverdue` | An expired or lifted ban has not been confirmed removed from the kernel. | Check the journal for the firewall error. |
| `SourcePaused` | A log source is paused. | See the next section. |
| `ClockUncertain` | The system clock moved in a way the daemon cannot order. | Check time synchronisation on the host. |
| `WorkerStalled` | The storage worker has not made progress. | Check disk health and the journal; collect a support bundle. |

`Protection: unknown` with cause `InstallationLost` means another process deleted the
daemon's nftables table, usually a host firewall reload that runs `flush ruleset`. The
daemon installs the table again and replays every live ban without a restart; the cause
clears at the first audit of the new table. If the table is present but a chain, a rule
or a set is missing, the daemon refuses it as `ForeignState`; see
[Host firewall reloads](../operations/installation.md#host-firewall-reloads).

### The rules for published ports were not changed

`Protection: DEGRADED (FirewallLayoutNotApplied)` means that
[`protect_published_ports`](../reference/config.md#published-ports) and the kernel
disagree. The start that failed logged one warning:

```text
firewall nftables: FirewallLayoutNotApplied: the rules for published ports could not be added (UnknownState); bans still cover this host only
```

The name in brackets is the daemon's own error. `UnknownState` is what it logs when
the kernel refuses a rule, for example because it cannot load connection tracking.

`status` shows what a ban covers now. The daemon does not repeat the change while it
runs; it tries again at its next start.

1. If the rules could not be added, check that the kernel can load the module that the
   rule needs: `sudo modprobe nft_ct`. After an upgrade of the kernel package, modules
   for the running kernel can be missing until you reboot.
2. Restart the daemon: `sudo systemctl restart fail2zig`.
3. Check that `sudo fail2zig status` shows the coverage you expect.

If a banned client still reaches a published port while `status` shows
`Covers: this host and its published ports`, check the address in the log first. See
[Hosts with containers](container-hosts.md#make-the-log-name-the-client).

## A jail's source is paused, waiting or missing

`fail2zig jails` shows the health of each source.

| Health | Meaning | What to do |
| --- | --- | --- |
| `ok` | Reading normally. | Nothing. |
| `missing (FileNotFound)` | The log file does not exist yet. | Nothing if the service has not logged yet; otherwise correct `logpath`. |
| `waiting (ContextCapacity)` | A [correlation rule](../reference/custom-rules.md#correlation) holds eight live keys. | Reading resumes automatically. If waits repeat, check how many keys overlap during `ttl_seconds`. |
| `waiting (StorageCapacity)` | The state file is at its page capacity; intake resumes by itself as old records are cleaned up. | Watch the `State file:` row in `status`. |
| `waiting (...)` | A bounded internal queue is full. | It resumes by itself. Persistent waiting belongs in a support bundle. |
| `paused (truncated)`, `paused (replaced)`, `paused (rotated_unread_removed)` | The file changed in a way that may have lost unread lines, and `on_truncation` is `refuse`. | Run the `repair-source` command that `status` prints. |
| `ResumeLost: prefix_changed` | The file is long enough to resume, but its prefix differs from the committed one. | Inspect the writer and the file. Status explains that repair does not apply. See [changed prefix](log-lifecycle.md#changed-prefix). |
| `broken (...)` | The source reader failed; the cause, exit status and its error output are shown. | Fix the named cause. For a journal source, check that `journalctl` runs for the service user. |

For a repairable file loss, copy the command from the `Paused:` block.

```bash
sudo fail2zig repair-source --jail sshd --source /var/log/auth.log \
  --token <token from status> --acknowledge-truncation
```

It applies through the running daemon; no stop or restart is needed. A log that
is emptied on purpose (PortSentry's history file, for example) should use
`on_truncation = "restart"`. See [log file lifecycle](log-lifecycle.md).

## A jail matches nothing

Check `fail2zig status --output json` for a source with a rising
`oversized_rejections` count. The limit is 2,048 bytes including the encoded
newline in a file, or 2,048 bytes of journal `MESSAGE`. A journal JSON envelope
over 64 KiB also counts as oversized once the reader verifies the complete
entry. A rejected event contributes no failure. Later entries can still
match. The daemon logs the source and byte count at most once per minute per
source. Inspect the producer's logging format if ordinary events exceed the
limit.

A jail also matches nothing when its filter cannot read the lines, while its
source still shows `ok`. The daemon logs this at most once a minute per jail:

```text
warning(source_text): jail sshd: 4 records the jail's filter could not read (malformed_body) excluded from detection; fail2zig rule-test on the log shows each line
```

These records add no failures. With a `syslog` or `iso8601` timestamp, the
usual cause is a line without the `host tag[pid]:` prefix after the timestamp,
such as one with a `facility.priority` word between the host and the tag. Run
`rule-test` below on the same file to see each line.

An incomplete file line waits for its newline. If a journal source pauses,
check the cause in `status` and the daemon log. A malformed JSON entry or
a missing, repeated or invalid top-level `__CURSOR` leaves the previous
checkpoint in place. The cursor may follow a large `MESSAGE`.

Test the jail's filter against real lines, offline:

```bash
fail2zig rule-test --file /var/log/auth.log --service sshd --output table
```

`rule-test` opens no state, no firewall and no socket. Each sample is a match, a
miss, an ignore or a reject with a reason.

| Reason | Meaning | Fix |
| --- | --- | --- |
| `no_match` | The line is well formed and no pattern matches it. | Expected for ordinary lines. If a failure line misses, the filter does not cover that message. |
| `malformed_body` | The line has no prefix in the expected timestamp format. | Set the jail's `timestamp` to the log's real format (`--timestamp` in `rule-test`). |
| `ignored` | The address is on an ignore list. | Check `ignoreip`, `ignoreself` and `fail2zig ignore list`. |
| `origin_transport`, `origin_executable`, `origin_uid` | A journal record did not come from the trusted sender: wrong transport, an executable not in `journal_executables`, or the wrong user. | List the real daemon path in `journal_executables`. |
| `line_too_long`, `invalid_encoding` | The line exceeds 64 KiB or is not valid in the chosen `encoding`. | Set the right `encoding`. |

Test failed logins and successful logins both, not one matching line.

## A ban is not in the kernel

`fail2zig status` shows `Knowledge:` and `Pending:` rows.

- `Knowledge: fresh` means the last kernel readback succeeded. `stale` or `none`
  means the daemon cannot currently confirm the kernel state.
- `Pending: N bans` are decided but not yet confirmed in the kernel.
- A jail whose protection reads `log-only` has `enforce = false`: it records
  what it would ban and installs nothing.
- `fail2zig firewall show` lists what the daemon read back from the kernel.

A ban the daemon has not confirmed is never reported as active.

A finite ban ends at an absolute time on the host's wall clock. If the clock steps
forward, for example after a large time-synchronization correction, the daemon
treats every ban whose end the new time has passed as expired, and nothing separate
reports the jump. Watch the host's time synchronization, and after a large correction check
`fail2zig list` for bans you expect to still be in force.

## An address was not banned, or a ban was refused

- **Ignored addresses.** `ignoreip`, `ignoreself` (the host's own addresses) and
  runtime entries from `fail2zig ignore add` are never banned by detection.
- **`refusing to ban <address>: ...; use --force to override`.** The client
  refuses a manual ban that covers loopback, one of the host's own addresses, or
  the address of your own SSH session. It also refuses any ban when it could not
  list every host address; the message then says `host address discovery was
  incomplete` and why. `--force` overrides it.
- **Not enough failures.** A ban needs `maxretry` matches inside `findtime`.

## A command cannot reach the daemon

| Message | Cause | Fix |
| --- | --- | --- |
| `Cannot connect to fail2zig daemon at <path>. Is the service running?` | No daemon is serving that socket. Exit code 3. | Start the service, or pass `--socket` or `--config` for a non-default installation. |
| `Permission denied. fail2zig requires group 'fail2zig' membership.` | Your user cannot open the socket. | Use `sudo`, or add the user to the `fail2zig` group for read-only commands. |
| `mutation requires root or daemon uid` (code 403) | A command that changes state was run by a user who may only read. | Run it with `sudo`. |

Root and the service user may run every command. A member of the `fail2zig`
group may only read, and sees status and jail health but not ban lists, history
or firewall items. See the [administration reference](../reference/cli-fail2zig-client.md).

## A command answers `pending`, `uncertain` or `partial`

`ban`, `unban`, `ignore`, the `jail` controls, `history reset`, `firewall withdraw`,
the migration steps and `reload` each print an `outcome` and a `request_id`.
Three outcomes mean the change may not be what you asked for:

| Outcome | Exit | What happened | What to do |
| --- | --- | --- | --- |
| `pending` | 5 | The daemon had no outcome within the reply deadline (2 s for `reload`, 3 s for most commands, 10 s for `firewall withdraw` and migration) and is still running the request. | Wait, then find the final outcome in the audit line with the same id. Do not repeat the command until it is there. |
| `uncertain` | 5 | A commit or its rollback failed, or the kernel outcome is unknown. Storage reopens before the next change. | Run `sudo fail2zig status` until storage is healthy, then check the ban, jail or generation the command was meant to change. |
| `partial` | 4 | The change committed and a later step failed: kernel confirmation did not arrive in time, the ban list that `list` reads was not updated, or a reload's revision was not read back. | For a ban or unban, check `sudo fail2zig list`. After a `partial` reload, restart fail2zig before changing bans. |

`rejected` means nothing was committed and the running generation is kept; the
reason names the cause.

Find the final outcome of a `pending` request by its id. With the default text
log format:

```bash
sudo journalctl -u fail2zig --no-pager | grep 'request=5a7e915a5c0d4f6e8b2a1c3d9e0f7a6b4c5d8e9f0a1b2c3d4e5f6a7b8c9d0e1f'
```

Replace the id with the one your command printed. The matching lines include:

```text
audit: command=ban target=203.0.113.4 jail=sshd uid=0 outcome=pending request=5a7e915a5c0d4f6e8b2a1c3d9e0f7a6b4c5d8e9f0a1b2c3d4e5f6a7b8c9d0e1f
native admin: request=5a7e915a5c0d4f6e8b2a1c3d9e0f7a6b4c5d8e9f0a1b2c3d4e5f6a7b8c9d0e1f finished after its deadline reply: outcome=applied
audit: command=ban target=203.0.113.4 jail=sshd uid=0 outcome=applied request=5a7e915a5c0d4f6e8b2a1c3d9e0f7a6b4c5d8e9f0a1b2c3d4e5f6a7b8c9d0e1f
```

The daemon keeps serving `status` and other commands while a request is pending.
A second administrative command is rejected with `administration already in
progress`, and a second reload with `reload already in progress`, until the first
one finishes; retry after the final audit line appears. A request can stay
pending while the worker is busy, for example while it reinstalls bans after a
start.

## `reload` answers `restart_required`

Some settings apply only at start. `reload` applies `log_level`, the ban policy
keys, the ignore lists, `banip` and added or removed jails. Anything else,
including `log_format`, `log_target`, `firewall` and paths, needs
`sudo systemctl restart fail2zig`. The full list is in the
[configuration reference](../reference/config.md).
