---
title: 'fail2zig — daemon and offline commands'
description: 'Run, validate, test rules, repair sources, collect support bundles and prepare migrations with the one fail2zig executable.'
sidebar_position: 3
category: Reference
audience: operator
last_verified: 2026-10-22
---

One executable contains the daemon, administration, rule testing and migration tools.
Use `fail2zig <command>`.
For status, bans, exclusions, history and reload, see the [administration reference](cli-fail2zig-client.md).

## Run the daemon

```text
fail2zig [daemon] [OPTIONS]
```

The shipped systemd service runs as the non-login `fail2zig` user. It retains
`CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_DAC_READ_SEARCH` for firewall and log access.
HTTP runs in that same privileged process. An all-log-only deployment can run
without firewall capability when its file, journal and state permissions allow it.

| Option              | Behavior                                                                                                                                         |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `--config <path>`   | Read configuration; default `/etc/fail2zig/config.toml`. `--config=<path>` is also accepted. The path must not end in a symbolic link and must name a regular file that neither other users nor a non-root group can write ([admission rules](config.md#file-format-and-permissions)). |
| `--foreground`      | Run in foreground, the only supported mode.                                                                                                      |
| `--validate-config` | Validate configuration and print the configured jail summary without starting the daemon. This does not prove live source or firewall readiness. |
| `--test-config`     | Alias for `--validate-config`.                                                                                                                   |
| `--version`, `-V`   | Print the local executable version.                                                                                                              |
| `--help`, `-h`      | Print usage; it lists the same commands as `fail2zig help`.                                                                                      |

```bash
fail2zig --version
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
```

`--validate-config` and `--test-config` exit 2 unless the configuration has
[1 to 64 enabled jails](config.md#file-format-and-permissions). The summary includes disabled jails.

`--version` reports the executable on disk, for example `fail2zig 0.4.9`. Use
`fail2zig version` to query the running daemon; replacing a file on disk does not
upgrade a process already running.

At start the daemon raises its soft open-file limit to `native_fd_ceiling`
(default 8192), never past the hard limit the service grants. A start refused
because the service cannot write a configured `state_file` or `socket_path`
directory names the directory and the unit override that grants it; see the
[custom state directory procedure](../operations/installation.md#custom-state-directory-under-systemd).

## Configuration inspection and projection

```bash
sudo fail2zig migrate inspect --source-dir /etc/fail2ban
sudo fail2zig --import-config /etc/fail2ban --import-output /tmp/fail2zig-review.toml
sudo fail2zig --validate-config --config /tmp/fail2zig-review.toml
```

`--import-config [<source-dir>]` defaults to `/etc/fail2ban`.
`--import-output <path>` defaults to `/etc/fail2zig/config.toml` and replaces an
existing file there without a backup; use a separate review path to keep your
working configuration. Both accept the `--flag=<value>` form. The command exits 2
on failure and 1 when the result has no enabled jail. This projects supported
configuration, not database state. Unsupported enabled protection needs an explicit
disposition before activation. A familiar filter name does not establish matching equivalence.

For state transfer, use the separate [migration workflow](../guides/migration-from-fail2ban.md).

## Offline rule testing

```bash
fail2zig rule-test --file /var/log/auth.log --service sshd --output table
fail2zig rule-test --record "Failed password for root from 192.0.2.10 port 22 ssh2" --service sshd
fail2zig rule-test --file /path/to/sample.log --rule-file /path/to/rule.json
```

`rule-test` runs the daemon's own decoder, time admission and detectors against
one input and one rule. It opens no state, no firewall and no socket, and installs
no bans. Each sample gives the outcome and reason, plus the identity and event
time when available. Test representative failures and successful logins.
fail2ban regexes and shell actions are not executed.

For [correlated rules](custom-rules.md#correlation), `rule-test` checks each
record independently. A qualifying start and finish count as two misses with
reason `correlation_required`, even in the same file. Only the daemon pairs them.

Choose exactly one input and exactly one rule:

| Option                      | Meaning                                                                       |
| --------------------------- | ----------------------------------------------------------------------------- |
| `--file <path>`             | Read records from a log file.                                                 |
| `--record "<line>"`         | Test one line given on the command line.                                      |
| `--journal [<match>...]`    | Read records from the journal through `/usr/bin/journalctl`.                  |
| `--service <name>`          | Use a built-in filter.                                                        |
| `--rule-file <path>`        | Use a [custom rule file](custom-rules.md).                                    |

| Option                                   | Meaning                                                                              |
| ---------------------------------------- | ------------------------------------------------------------------------------------ |
| `--config <path>` with `--jail <name>`   | Take the timestamp, time zone and ignore settings from a jail in a configuration.    |
| `--timestamp <contract>`                 | `iso8601`, `syslog`, `epoch_seconds`, `common_log` or `undated`.                     |
| `--time-zone <id>`, `--tz-offset <minutes>` | Time zone for timestamps that carry none.                                         |
| `--year <yyyy>`                          | Year for syslog timestamps, 1 to 9999.                                               |
| `--encoding <name>`                      | `utf8`, `ascii`, `latin1`, `utf16le`, `utf16be`, `utf32le` or `utf32be`.             |
| `--identity raw\|dns --dns-server <ip:port>` | Resolve host-name subjects through the named resolver.                          |
| `--ignore <cidr>`                        | Treat an address or network as ignored; repeat up to 64 times.                       |
| `--max-lines <n>`                        | Stop after this many lines. Default 1,000,000.                                       |
| `--limit <n>`                            | Samples to print, 0 to 10,000. Default 20.                                           |
| `--print-lines`                          | Include the raw lines in the samples.                                                |
| `--now <epoch-seconds>`, `--window <seconds>` | Fix the clock and the admission window, for repeatable results.                 |
| `--journal-since <epoch-seconds>`        | With `--journal`: where the journal read starts. Default one hour before now.        |
| `--journal-executable <path>`            | With `--journal`: the `journalctl` binary to run. Default `/usr/bin/journalctl`.     |
| `--output json\|table`                   | Default `json`.                                                                      |

With `--service`, the timestamp contract defaults to `syslog` for every filter
except `portsentry` and the `apache-*` and `nginx-*` filters. A line with no
syslog prefix, such as the `--record` example above, needs `--timestamp undated`
or it is rejected as `malformed_body`.

Exit 0 means the input was processed, even with zero matches; 1 means the rule,
configuration or input was refused; 2 is a usage error. See
[filters](filters.md) and [custom rules](custom-rules.md).

## Migration commands

```text
fail2zig migrate inspect  --source-dir <dir>
fail2zig migrate snapshot --source-db <file> --staging-dir <dir>
fail2zig migrate plan     --source-dir <dir> [--source-db <file> --staging-dir <dir>] --out <plan.json>
                          [--continuity lossless|reset-replay] [--replay-window <seconds>]
                          [--runtime-socket <path>]
fail2zig migrate validate --plan <plan.json> [--source-dir <dir>] [--snapshot <file>]
fail2zig migrate cutover  --plan <plan.json> --state-file <db> --staging-dir <dir>
                          --backend nftables|ipset|iptables [--socket <path>] [--run-id <hex>]
fail2zig migrate status   --plan <plan.json> --state-file <db> --staging-dir <dir>
                          --backend nftables|ipset|iptables --run-id <hex>
fail2zig migrate rollback --plan <plan.json> --state-file <db> --staging-dir <dir>
                          --backend nftables|ipset|iptables --run-id <hex>
                          [--source-verified] [--socket <path>]
```

`inspect`, `snapshot`, `plan` and `validate` are read-only preparation. `cutover`
stages an initialized destination database and activates it through the daemon.
A permanent import needs a running destination daemon to check standing capacity
before fail2ban stops and again when resuming that step. A finite-only import
can stage offline. On 0.5.0, prepare a fresh plan after stopping the source and
start a new cutover. Starting with 0.5.1, resuming checks the stopped source
against the plan before staging. `status` reports a run. `rollback` reverses an activated run in two
phases. Every subcommand takes `--output json|table`, default `json`.
`--continuity` defaults to `reset-replay`, which needs `--replay-window`.
`--run-id` is the 64-digit hexadecimal id that `cutover` prints. Without
`--socket`, the configured `socket_path` is used.

The input is supported fail2ban schema-4 SQLite. Follow the [migration guide](../guides/migration-from-fail2ban.md)
for ownership, continuity, activation and rollback requirements.

## Signals and service readiness

| Signal              | Behavior                                                                                                                |
| ------------------- | ----------------------------------------------------------------------------------------------------------------------- |
| `SIGTERM`, `SIGINT` | Stop cleanly. Installed rules stay in the kernel with their timeouts; run `firewall withdraw` first for an empty table. |
| `SIGHUP`            | Admit, validate and apply a supported live configuration generation, the same as `fail2zig reload`; log invalid, colliding or restart-required changes. A `log_level`-only change applies. The daemon keeps serving while the reload runs and logs `native reload (SIGHUP): outcome=<outcome> request=<id>` with its reasons when it finishes, plus an audit line with the same id; after 2 seconds without an outcome it logs `pending` first. While storage recovers from the previous change, the reload is held until storage turns healthy; if it is still recovering after 2 seconds, the reload logs `reload refused: storage is still recovering from the previous change; retry` and changes nothing. See [admission rules](config.md#file-format-and-permissions) and [path collisions](config.md#path-collisions). |
| `SIGUSR1`           | Reopen `log_target` after rotation.                                                                                     |

The unit uses `Type=notify`. `READY=1` follows admission of configuration, storage,
every source that can resume and enforcing protection; `RELOADING=1` and
`STOPPING=1` report transitions. A source that cannot resume is paused and does
not hold back readiness. No socket-activation unit ships.

Before readiness the daemon sends `EXTEND_TIMEOUT_USEC=` with a `STATUS=` line
naming its current startup step and its progress. The steps run through
admission, schema, migration, maintenance and recovery (for example
`maintenance validation 12` or `retry admission 3`), then the wait for
readiness, which names the first component not yet ready: `config`, `storage`,
`sources`, `clock`, `enforcement` or `admin`. A line is sent when a step begins
and then at most every 10 seconds while the step advances. Each extension is at
most 30 seconds from the last advance, so a start that stops advancing still
meets the unit's start timeout. `READY=1` is sent once. See [reload boundaries](cli-fail2zig-client.md#reload).

Readiness counts as delivered only when the `READY=1` send succeeds. If the
first send fails, the daemon logs
`sd_notify READY failed: <error>; retrying on each publication tick` once and
resends `READY=1` on each publication tick until a send succeeds, which logs
`sd_notify READY delivered after an earlier failed send`. If the start timeout
passes first, systemd stops the daemon. Without `NOTIFY_SOCKET` the daemon
sends nothing and retries nothing.

The daemon sends readiness and a status line to the notification socket systemd
provides in `NOTIFY_SOCKET`, and trusts that receiver. The status line, which
`systemctl status fail2zig` shows to every local user, carries startup progress
until readiness. From readiness on it follows protection and source state and is
resent only when its text changes: the protection word as `fail2zig status`
reports it (`Enforcing`, `Log-only`, `Unknown (cause)` or `Degraded (cause)`),
then either the jail count (`Enforcing; 3 jails`) or the paused, broken and
waiting sources with jail names and causes
(`Degraded (SourcePaused); 1 source paused: sshd (ResumeLost); see fail2zig status`).
It never carries a path; `fail2zig status` shows the detail to administrators.

## Exit classes

| Code | Meaning                                                                    |
| ---- | -------------------------------------------------------------------------- |
| 0    | Success.                                                                   |
| 1    | Valid request rejected, or a required object absent.                       |
| 2    | Usage, parsing or local validation failure.                                |
| 3    | Daemon or transport unavailable; migration can also be pending activation. |
| 4    | Partial durable effect; protection confirmation is incomplete.             |
| 5    | Uncertain durable effect; the outcome could not be established.            |

Scripts must inspect the exit class and structured outcome. A command that could
not confirm an effect must not be treated as a successful ban.

## Files

| Path                          | Purpose                                                                                                         |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `/etc/fail2zig/config.toml`   | Administrator-owned configuration.                                                                              |
| `/run/fail2zig/fail2zig.sock` | Local monitoring and administration socket; `socket_path` changes it.                                           |
| `/var/lib/fail2zig/state.bin` | Native SQLite database despite the historical extension; `state_file` changes it. Preserve WAL/SHM siblings in coherent offline backups. |

`pid_file` is deprecated and not written. Use `systemctl show -p MainPID fail2zig`.
The installed manuals are `man fail2zig` and `man 5 fail2zig.toml`.

## Source repair

```text
fail2zig repair-source --jail <name> --source <absolute path> --token <token>
                       --acknowledge-truncation [--config <path>]
```

A file source that lost continuity under `on_truncation = "refuse"` pauses while
the daemon keeps running; `status` prints the `repair-source` command to run.
When the daemon is running the repair goes through its socket, at the
`socket_path` in the configuration, and every jail stays protected. When the
daemon is stopped the command runs against the state file named by the
configuration; it refuses a locked or absent state and never creates one. It
records the loss; it cannot recover log entries that were never read. Do not
delete native state to bypass a refusal.

| Exit | Meaning                                                                          |
| ---- | -------------------------------------------------------------------------------- |
| 0    | Repaired, or the same token replayed its committed outcome.                      |
| 1    | Refused.                                                                         |
| 2    | Usage error.                                                                     |
| 3    | The daemon answered but could not serve the repair.                              |
| 5    | The connection failed after the request was sent; the outcome is unknown. Repeat the same command. |

See the [log file lifecycle](../guides/log-lifecycle.md#repair-source).

## Upgrade check

Run the new executable as root or the state file owner:

```bash
sudo ./fail2zig upgrade-check --config /etc/fail2zig/config.toml
sudo ./fail2zig upgrade-check --output json
```

`--config` defaults to `/etc/fail2zig/config.toml`. The command checks the
configuration, including the enabled jail count, before reading the state file.
For iptables it checks the fixed paths of `ipset`, `iptables` and `ip6tables`
for standing support. Startup separately checks the
[tools for host writes](config.md#firewall) and reads the firewall. You can run it
while the old service is running. It opens no
daemon socket, creates no backup and leaves the database unchanged. SQLite may
create a shared-memory file and an empty WAL beside the database.

| Exit | Result |
| --- | --- |
| 0 | Proceed, first install, or already upgraded |
| 1 | Refused for more than 16,384 temporary bans, state below schema 29, an incompatible development layout, an unsupported page layout, too many allocated pages, or standing needed on iptables without ipset. An unreadable state also exits 1 with an unknown verdict. |
| 2 | Invalid configuration or command line |

`--output json` returns an object with `schema_version` (1), `version`, `admin_schemas`,
`state` (`path`, `written_by`, `schema_version`, `readable`), `counts`
(`permanent_to_standing`, `cut_to_7_days`, `unchanged`, `config_permanent`),
`active` (`temporary`, `removal_owed`, `cap`, `tracked`,
`tracked_not_carried`), `ignored_settings`, `backend` (`name`,
`ipset_usable`, `ipset_cause`), `standing` (`needed`, `available`,
`entries_after`, `ceiling`), `verdict` and `refusals`. Verdicts are `proceed`,
`refuse` and `unknown`. Refusal words are `ipset`, `unsupported_source`,
`incompatible_development_schema`, `unsupported_page_layout`, `storage_limit`,
`state_unreadable` and `active_cap`.

The top-level `schema_version` identifies the report format.
`state.schema_version` and the table report the database schema when known.
`admin_schemas` lists the [administrative reply schemas](api.md#what-may-change-between-releases)
above version 1 in the executable running the check. Compare this map
with `daemon.admin_schemas` from `fail2zig version --output json` before
upgrading. The check cannot tell which versions your scripts support.
The database has no writer version, so `state.written_by` is always `null`.
The field remains for compatibility. `--output plain` uses the same keys.
See the [upgrade guide](../guides/upgrading.md) for what to do with the result.

## Support bundle

```text
fail2zig support-bundle [--out <path>|-] [--config <path>] [--socket <path>]
                        [--log-lines <n>] [--timeout <ms>] [--include-addresses]
```

`support-bundle` writes one redacted JSON file for a bug report and also works
while the daemon is stopped. `--log-lines` takes 0 to 2,000, default 200;
`--timeout` defaults to 5000 ms. It exits 0 when every section was collected, 4
when the bundle was written with sections that record an error, 1 when nothing was
written and 2 on a usage error. The bundle is written to a `.partial` file beside the
output and renamed into place only when complete; an existing output file is never
overwritten, and a failed write removes the `.partial` file. `nft --version` runs
as `/usr/sbin/nft`, never through `PATH`. See the
[support-bundle guide](../operations/support-bundle.md) for what redaction removes and
what free text can still contain.
