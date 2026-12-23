---
title: 'fail2zig — administration'
description: 'See how fail2zig escalates repeat detections, look up and promote bans, check firewall confirmation and read retained ban history.'
sidebar_position: 4
category: Reference
audience: operator
last_verified: 2026-11-16
---

Administration uses the same `fail2zig` executable as the daemon.

## Synopsis

```text
fail2zig [--socket <path>] [--output table|json|plain] [--no-color] [--timeout <ms>] <command> [args]
```

Without `--socket` the commands use the `socket_path` set in
`/etc/fail2zig/config.toml`, else `/run/fail2zig/fail2zig.sock`. A missing or
unreadable configuration falls back to that default without a message. The
default timeout is 5000 ms; `firewall withdraw` uses at least 15000 ms.

`--timeout` bounds each request to the daemon as a whole, from connecting to
the last byte of the response. A daemon that sends its answer slowly cannot
hold a request past it. A command that makes several requests gives each one
the full timeout: `list` reads bans one page per request, `status --details`
reads continuity events the same way, and `ban`, `unban`, the jail and ignore
changes, `history reset` and `firewall withdraw` read the daemon's status
before they send the change. `support-bundle --timeout` bounds each of its
daemon requests the same way, but not the `journalctl` and `nft --version`
commands it runs. When a request runs out of time, the command exits with class 3:

```text
error: Daemon did not respond within 5000ms. Check daemon health.
```

`table` is for people, `json` for scripts and `plain` is tab-separated.
Colour is off when standard output is not a terminal, with `--no-color`, and
when the `NO_COLOR` environment variable is set and not empty; an empty
`NO_COLOR` is ignored.

`ban --duration` and `ignore add --for` accept seconds or the configuration's
duration syntax (`2m`, `1h30m`); `--timeout` remains an integer.

The socket is mode `0660`, and the caller is identified through `SO_PEERCRED`.

| Caller                              | May                                                                                   |
| ----------------------------------- | ------------------------------------------------------------------------------------- |
| uid 0 or the daemon UID             | Everything: ban lists, history, firewall inventory, matched lines and every mutation. |
| Member of the service/monitor group | `status`, `jails`, `stats`, `version`, the redacted `config` and `ignore list` with addresses redacted. |

Group membership alone does not grant ban, unban, ignore or reload authority, and
it does not show ban lists, history or the firewall inventory. The shipped service
uses `fail2zig:fail2zig`; the installer supports a custom group.

The same group can read `/etc/fail2zig/config.toml` (mode `0640`,
group `fail2zig`), so the redaction in `config` and `ignore list` does not hide
configured paths and addresses from its members. Add to the group only people you
trust with the whole configuration, and run read-only monitoring tools under a
separate account outside it, for example one that reads the
[Prometheus endpoint](#prometheus-and-http-alternatives).

`ban`, `unban`, `ignore add`, `ignore remove`, the `jail` controls,
`history reset`, `reload`, `firewall withdraw` and the online `repair-source` each
write an `audit` line to the daemon log with the command, target, caller UID,
outcome and `request=<id>`. A request answered `pending` writes a second line with
the same id and its final outcome when the daemon finishes it.

If the client reports `Outcome unknown` after sending a change, use the
printed `request=<id>` to find the audit entry. Check the current state before
repeating the command. A missing final entry leaves the outcome unknown.
Running the command again sends a new request with a new ID.

Every command has a help page: `fail2zig help <command>` or `<command> --help`,
the offline tools included. `fail2zig <typo>` exits 2 and suggests the nearest
command when one is close; `help <typo>` exits 2 and points to `fail2zig help`. The daemon's `--help` and the client's `help` list the same commands.

### Socket limits

Each message on the socket is a frame: a 4-byte little-endian length, then a body
of at most 1 MiB (1,048,576 bytes). The daemon serves at most 8 connections at
once, each with one request and one reply in flight, and keeps the last free one
for uid 0 and the daemon's uid: a member of the service group gets at most 7.
`fail2zig` opens one connection per request and sends it at once, so only a
connection without a slot or a reply that never comes can reach it. The limits
are fixed:

| Case | Limit | What the peer gets | Daemon log (warning, after `ipc:`) |
| ---- | ----- | ------------------ | ---------------------------------- |
| Frame too large | Declared length over 1 MiB | The connection closes without a reply. | `client fd=<n> sent oversize frame <length>; closing` |
| Command body too large | A query or mutation body over 16 KiB | Error 400 `bad command`. | `bad command from fd=<n>: RequestBodyTooLarge` |
| No free slot | All 8 in use, or 7 for a group member, after expired connections are closed | Error 429 `daemon busy: all control connections in use; retry`, then the connection closes. `fail2zig` prints `error: Daemon busy: all control connections in use; retry.` and exits 3. | `no connection slot for pid=<p> uid=<u> class=<admin or monitor>: <n> of 8 in use, the last kept for root and the daemon uid; refusing` |
| Frame not finished | 5 s from the first byte of a frame | The connection closes; the request never runs. | `client fd=<n> uid=<u> did not complete frame within 5000 ms; closing` |
| No request | 30 s after connecting, or after the last reply was written | The connection closes. | `client fd=<n> uid=<u> stayed idle for 30000 ms; closing` |
| Reply not taken | 5 s after the reply is queued while the client does not read | The connection closes and the rest of the reply is dropped. | `client fd=<n> uid=<u> did not drain response within 5000 ms; closing` |
| Reply that never comes | 30 s after a mutation, a `reload` or a query that reads storage is accepted, its wait for earlier queries included | The connection closes; `fail2zig` exits 3, and for a mutation or `reload` the daemon log's `audit` line keeps the outcome. | `client fd=<n> uid=<u> got no reply within 30000 ms; closing` |
| A second request too early | Data sent before the first reply is written | The connection closes. | `client fd=<n> uid=<u> sent a request before draining the previous response; closing` |

A mutation or `reload` is normally answered well before 30 s: the daemon replies
`pending` when its own wait ends. Deadlines are checked once a second and on
every new connection, so a stalled connection can outlive its deadline by up to a
second, or longer while the daemon's event loop is busy. Queries that read storage
are answered [one at a time](../architecture.md#how-a-request-is-handled).

Group members can keep 7 connections busy, which refuses other group members until
one closes; root and the daemon's uid can still connect through the eighth. Keep the
service group to people trusted with the whole configuration.

`fail2zig` accepts a reply frame of at most 1 MiB. It reads each declared length
first and refuses one over 1 MiB before reading or allocating the body:
`error: Malformed response from daemon (PayloadTooLarge).`, exit class 3. The
daemon never builds a larger reply; a query whose answer would exceed 1 MiB
returns code 413 instead ([errors](api.md#errors)).

## Status and inspection

```bash
fail2zig status
fail2zig status --details
fail2zig jails --details
fail2zig list --sort
fail2zig list --jail sshd --origin manual --sort
fail2zig list --origin config
sudo fail2zig list --details
sudo fail2zig history --jail sshd --details
fail2zig stats
fail2zig stats --details
fail2zig firewall show
fail2zig --output json history --jail sshd --limit 20
fail2zig config
fail2zig version
```

| Command                                                                          | What it reports                                                                                               |
| -------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| `status [--details]`                                                             | Version, protection, storage, backend, state file and tracking pool, paused sources, loss events, counters.   |
| `jails [--details]`                                                              | Enabled/paused state, source health, configured mode, observed protection, bans and counted failures per jail. |
| `list [--jail <name>] [--origin detection\|manual\|config] [--details] [--sort]` | Active bans with their origin, optionally restricted to one jail or origin and sorted numerically by address. `--details` adds ban counts and the matched line. |
| [`lookup <address>`](#look-up-an-ip-address)                                       | Ban status, strikes and the active or standing placements that cover one IP address.                          |
| `stats [--details]`                                                              | Published worker snapshot, snapshot/readback ages and daemon-start counters.                                  |
| `history [--jail <name>] [--limit 1..256] [--cursor <token>] [--details]`        | Confirmed history with bounded pagination; each event carries the ban's origin. `--details` adds the matched line. |
| `firewall show [--limit 1..256] [--cursor <token>] [--details]`                  | Latest retained observation of fail2zig-owned kernel protection, with the owning ban's origin per entry.      |
| `config`                                                                         | Effective configuration; paths and address lists are redacted for non-administrators.                         |
| `version`                                                                        | JSON reports `client_version`, `daemon.daemon_version` and the running daemon's [reply schemas](api.md#what-may-change-between-releases) in `daemon.admin_schemas`. Exits 3 when the daemon is unreachable. `--version` reports only the local executable. |

A policy decision, installed protection and an uncertain effect are different
states. Inspect storage and enforcement causes when the daemon is degraded.
Check protection knowledge age, pending bans and overdue removals. A stale or
degraded status is not confirmation of current kernel protection.

### Effective configuration

`config --output json` returns `jails` and `global`. Each jail reports its
effective policy after defaults and overrides. `findtime` is in whole seconds,
and `banaction` reports the enforcing backend or `log-only`.

### What `status` shows

Table output gives active protection and standing entries separately.
`Standing sets` summarizes confirmation and flags reloading sets.
`--details` reports each set with its count and last confirmation.
Pending standing changes and waiting promotions are reported when present.
`Records` shows retained history against the configured target. It says `held unknown`
when the daemon has no current reading of its ban records, for example during a
storage failure. The other rows still report the failure and its cause.
The other capacity lines include:

- `State file: <bytes> (<pages> pages of <max_pages>)`, where `<max_pages>` is SQLite's
  limit of 278,528 pages.
- `Used pages: <used_pages> of <pages> allocated`: pages in use, excluding the free
  pages the file keeps for reuse. A new record waits if the pages in use, the
  reserve for active bans and the write together would exceed 262,144 pages.
- `Tracking pool: <tracked> of <limit> tracked, <banned> of <limit> banned` shows
  two pools of 16,384 slots each. A tracking slot holds a partial failure count
  for one address in one jail. An active ban uses a slot until the daemon
  processes its expiry, retires it or confirms its promotion to standing.

`Covers` says [what a ban covers](#what-a-ban-covers).

A source that needs attention gets its own row:

- `Paused:` A paused file source, with the jail, path and cause. For a repairable loss
  it includes the exact `repair-source` command; for a changed prefix it explains that
  repair does not apply. A continuity loss under `on_truncation = "refuse"` keeps the
  cause `ResumeLost` and adds the reason the daemon detected, `truncated`,
  `prefix_changed` or `replaced`, for example
  `Paused: sshd /var/log/auth.log (ResumeLost: prefix_changed)`; any other pause shows
  no reason.
- `Loss events:` A source that resumed under `on_truncation = "restart"`; `--details`
  lists each retained event.
- `Waiting:` or `Broken:` A source that is unhealthy but not paused, with the jail,
  source kind and cause. `Cause:` names that error instead of `unknown`.
- `Waiting:` with `DnsUnresolved` A jail that holds a log line until a DNS lookup for a
  host name in its allowlist is answered, with the jail, path, the resolver's cause and
  how long the line has been held, for example
  `Waiting: sshd /var/log/auth.log (DnsUnresolved: expired, held 2m)`. `expired` means
  the resolver did not reply within the lookup's 4-second limit. The row clears on the
  first definite or unusable answer and does not change `Cause:` or the protection
  state. A host-name subject is never held, so it never shows this row
  ([DNS and timezone data](config.md#dns-and-timezone-data)).
- `Missing:` A configured log path or glob with no file, with its jail and path. It is
  an availability notice, not a paused source, and the row clears when a matching file
  appears.
- `Limited:` A glob that matches more files than the jail has places for (8 per jail),
  with its jail, pattern and the number of matching files left unread, for example
  `Limited: nginx /var/log/nginx/*.access.log (SourceLimit: 3 unread)`. The jail keeps
  reading the files it has, its source health stays `ok` and the protection state does
  not change; the row clears when places free up or the matches fall back within the
  limit ([glob limits](config.md#glob-limits)).

If the daemon could not read the host's addresses for `ignoreself` at start, `status`
shows `Host addresses: unreadable (<cause>); retrying` until a retry or a reload reads
them ([configuration reference](config.md#self-exclusion)).

### What a ban covers

`status` and `lookup` both say what a ban covers, from the same kernel readback that
decides `Knowledge`:

| Line | JSON `coverage` | Meaning |
| --- | --- | --- |
| `Covers: this host only` | `host` | A ban stops the client's traffic to this host. Ports that this host publishes stay open to the client. |
| `Covers: this host and its published ports` | `host_and_published` | A ban also stops the client at published ports. |
| `Covers: this host only (published ports unconfirmed)` | `host_published_unconfirmed` | `protect_published_ports` is on, but the kernel does not hold its rules. Protection is DEGRADED with the cause `FirewallLayoutNotApplied`. |
| `Coverage: unconfirmed` | `unconfirmed` | The kernel state is not confirmed now, or the rules were withdrawn. Nothing is claimed, not even for this host. |

Published ports include port forwards that you wrote by hand, and leave out a
container reached at its own address. See
[Published ports](config.md#published-ports). The line and the JSON value are left
out when the daemon only logs, because then a ban stops nothing. If the setting is
off and its rules could not be removed, `Covers` still names the published ports and
protection is DEGRADED with the same cause.

### `status` in JSON and plain output

Use `status --output json`; there is no `--json` flag. JSON adds `state_file_bytes`,
`state_file_pages`, `state_file_max_pages`, `state_file_used_pages`, `pool_tracked`,
`pool_banned`, `pool_tracking_limit`, `pool_ban_limit`, `paused_sources` and a `sources`
array.

- Each `sources` entry carries `loss_reason` (`truncated`, `prefix_changed`,
  `replaced` or `null`) after `cause`.
- A listed source with a cursor reports its `oversized_rejections` count. A positive
  count also lists a healthy source.
- A DNS hold is a `sources` entry with `state` `waiting`, `cause` `DnsUnresolved`,
  `resolver_cause` (`expired`, `timeout`, `unavailable`, `server`, `incomplete` or
  `truncated`) and `held_ms`.
- A glob limit is a `sources` entry with `state` `limited`, `cause` `SourceLimit` and
  `unread_files`.
- Missing paths add `missing_sources`, in JSON and plain output.
- The host address read adds `host_addresses` (`read` or `unreadable`) and
  `host_addresses_cause` (the error name, or `null` once a read has succeeded).

Plain output prints one tab-separated `source` line per listed source: jail, kind, path
or `-`, state, cause or `-`, `on_truncation` or `-`, loss event count, latest loss
`wall_us` or `-`, latest loss committed offset or `-`, and `loss_reason` or `-`. It
also adds:

- a `source_rejections` line with the jail, kind, path or `-`, inode or `-` and count;
- a `source_dns_hold` line with the jail, path, resolver cause and `held_ms`;
- a `source` line with state `limited` and a `source_limited` line with the jail,
  pattern and unread count, for a glob limit.

### Source health in `jails`

`jails` shows SOURCE HEALTH per jail: `ok`, `missing (FileNotFound)`,
`waiting (<cause>)`, `paused (<cause>)` or `broken (<cause>)`.

| SOURCE HEALTH | Meaning |
| --- | --- |
| `missing (FileNotFound)` | A healthy state: the log is absent and reading resumes when it appears. |
| `waiting (ContextCapacity)` | A [correlation rule](custom-rules.md#correlation) holds eight live keys. The jail retries the next start with its original receipt time as keys expire. |
| `waiting (RetryCapacity)` | The record needs a new active ban and all active slots are in use. The jail retries with the original receipt time, so the failure can age out while it waits. A full tracking pool can still replace its oldest partial count. |
| `waiting (StorageCapacity)` | The next write and the space reserved for existing work exceed the state file's page budget. Rules stay enforced and reading resumes at the blocked record when room returns. |
| `waiting (DnsUnresolved: <resolver cause>, held <age>)` | The jail holds a log line until a DNS lookup for an allowlist host name is answered. JSON adds `dns_held`, `dns_cause` and `dns_held_ms`, and plain output keeps its 11 columns. |
| `broken (<cause>; exit=<code>)` or `broken (<cause>; signal=<number>)` | For a journal source, how `journalctl` failed, with `; stderr` when it wrote to standard error. JSON carries `source_exit_code`, `source_signal` and `source_stderr_present`. |

A healthy journal source whose latest `journalctl` run exited 0 but wrote to standard
error stays `ok` with `source_stderr_present` `true`; the text itself is never shown
([journal reader](config.md#source-and-time-contracts)). In `jails`, MODE is configured
enforcement and PROTECTION is observed protection. See the
[log file lifecycle](../guides/log-lifecycle.md) for the source states.

`jails` counts live placements confirmed in the kernel. Two bans on the same
address can count twice in a jail and share one kernel entry in `status`.
When firewall evidence goes stale, `status` keeps the last kernel count.
An enforcing jail shows `-` in plain output and `null` in JSON until confirmation
is available again. A count of `0` means the jail has no confirmed bans.

### Failures in `jails`

FAILURES shows how many committed detections contributed toward a ban.
An excluded address adds nothing. If a batch rolls back and the reader
retries it, only the committed attempt counts. The count starts at zero when
the daemon starts and stays cumulative across a reload. It is the value of the metric
[`fail2zig_jail_failures_counted_total`](api.md#per-jail), and the table says so
under its last row:

```text
JAIL  STATE    SOURCE SOURCE HEALTH MODE     PROTECTION  BANS       FAILURES
-----------------------------------------------------------------------------
sshd  enabled  file   ok            enforce  active      4          5
mail  enabled  file   ok            enforce  active      1          3
quiet enabled  file   ok            enforce  active      0          0
Total: 3 jails
FAILURES counts matched lines since the daemon started.
```

JSON carries the count as `failures` in each jail, and it is the eleventh column
of plain output, `-` when the daemon sends none. The daemon keeps no history of
failures: for a rate, read the metric over time.

### Storage

`Storage:` in `status` is the storage phase: `starting`, `healthy`, `paused`,
`recovering` or `intervention`. While storage is paused, `Cause:` names the failure
and `SQLite code:` shows SQLite's primary result code when there is one. These
causes pause ingestion and retry, after a delay that starts at 1 s and doubles up to
30 s and returns to 1 s when a record commits; rules already in the kernel stay in
place:

| Cause             | Meaning                                                                                       |
| ----------------- | --------------------------------------------------------------------------------------------- |
| `StorageFull`     | SQLite reported the database or disk full (code 13).                                          |
| `Busy`            | The database was busy or locked (codes 5 and 6).                                              |
| `StorageIo`       | A disk I/O error (code 10).                                                                   |
| `ReadOnly`        | The database could not be written (code 8).                                                   |
| `RestoreRequired` | A source could not continue while storage was healthy, or a batch of records failed with a cause that is not retryable (the daemon logs that cause by name). Recovery rebuilds the sources from committed state. |

A storage failure in the middle of a batch of records is reported with its own
cause when it is one of the four above. A source that stops for one of these causes
resumes after recovery without a restart. A cause that is not retryable outside a
record batch moves storage to `intervention`, which does not retry.

### Detailed output and `stats`

`--details` expands table output for `status`, `jails`, `stats` and `firewall show`.

- For `stats` and `firewall show` plain and JSON output is unchanged.
- `status --details` also adds the retained loss events to plain and JSON output
  (`loss_events`).
- On `list` and `history` it adds the matched line in every output format, described
  below.

Detailed jail output switches to complete stacked blocks on narrow terminals. History
counts retained confirmations, not every ban ever issued.

`stats` reads the worker's published snapshot without requesting a fresh firewall
inspection or database scan. Show snapshot age separately from firewall readback
age. Its counters accumulate since daemon start and reset on restart; they are not
rates or lifetime totals.

### JSON items

`list --output json` returns active bans. Items identify the ban by `id`, its
address or range by `ip`, and its owner by `jail` and `origin`. `strike` gives
the detection strike and `held` gives the reason a fourth strike stayed active
(`ceiling` or `unavailable`). `permanent` is always false. An expired timed configuration entry still in the
configuration has `expired: true` and no placement ID. `expiry_us` and
`ban_expiry` give the deadline in microseconds and seconds since the epoch.
`confirmed` and `enforced` describe kernel enforcement. For a live ban, `true`
means confirmed, `false` means pending and `null` means the daemon cannot tell
from the current firewall evidence.

`history --output json` returns a page with `schema_version`, `generation`,
`items` and `next_cursor`. `lookup`, `standing`, `history` and `export` share
the [ban record format](api.md#ban-records).

### Matched lines

```bash
sudo fail2zig history --details
sudo fail2zig list --details
sudo fail2zig history --jail sshd --details --output json
```

`history --details` shows the stored log line that triggered each confirmed
record; `list --details` shows the line behind each live ban's current decision.
Table output escapes control characters and wraps the complete line onto
continuation rows at the terminal width. Plain output truncates the line to 96
bytes and marks the cut with an ellipsis. The `list` JSON uses a `matches` array.
The `history` record uses `match`.

There is no line for a `banip` entry, a log-only decision, text that retention
has pruned, or a jail whose `history_max_matches` is `0`. The confirmation itself
stays. How many lines are kept is set by
[`history_max_matches`](config.md#matched-lines-in-history). Matched lines are
log text, so detail queries need administrator access through the socket and are
not served over HTTP. A large `--limit` can exceed the 1 MiB response limit with
code 413; lower `--limit` and page with `--cursor`.

### Ban origins

Origins are `detection`, `manual`, `config`, `import` and `list`. Active bans
are listed by `list`. Standing bans and list editions are listed by `standing`.
`list --origin detection|manual|config` filters the active view.

`list` shows imports without a jail first, then groups bans by jail name.
Within each jail, live bans appear in address scope order. Bans on the same
scope appear in placement ID order. Expired entries follow in configuration
order. Use `list --sort` for numeric address order across jails, IPv4 before IPv6.

`list` prints nothing until every page has arrived. If a page lacks a part the
daemon always sends, the command stops with
`error: malformed scopes response from daemon at page N`, exit class 1. It never
prints a shorter list or `No active bans.` in that case. Check that the running
daemon and the `fail2zig` executable are the same version with `fail2zig version`,
then restart the service if they differ.

## Active bans, standing bans and strikes

An **active ban** carries a deadline, at most seven days from placement. A
**standing ban** has no scheduled end. Release it directly or withdraw it
through the configuration or blocklist that placed it, depending on its origin. Use
`list` for active bans, `standing` for permanent bans and
[`lookup`](#look-up-an-ip-address) to see both kinds for one address.

An enforcing jail counts matching failures for each address. When the count
reaches `maxretry` within `findtime`, the jail uses the address's strike
count to decide the ban. That strike count is shared across jails.

| Strike | Automatic ban |
| --- | --- |
| 1 | Active for 1 hour |
| 2 | Active for 1 day |
| 3 | Active for 7 days |
| 4 | Standing, if standing protection is available and has room |

The next strike requires a new qualifying detection within 30 days after the
previous detection ban ends. When a seven-day ban ends, the daemon releases
that active placement. A later qualifying detection can create the standing
ban. If standing is full or unavailable at strike four, fail2zig places
another seven-day active ban and reports why promotion is waiting. A detection
while the address is already covered by a live ban, a decision in a log-only
jail and an operator's ban all leave the strike count as it was.

The active pool holds 16,384 bans. The separate `standing_ceiling` defaults
to 1,048,576 entries shared by automatic and manual bans, configured entries,
imports and blocklists. These limits apply to live protection. Closed records
have a time-based retention target. See [Ban history and retention](#ban-history-and-retention)
and [how the daemon and kernel handle bans](../architecture.md#enforcement).

## Look up an IP address

Use `lookup` to check whether an address is banned, who placed the ban and when
it ends. Pass one IPv4 or IPv6 address and run the command as root or as the
daemon user. The reply shows up to 64 placements that cover the address,
including placements for a network that contains it.

### Temporary ban

```bash
fail2zig lookup 203.0.113.7
```

```text
203.0.113.7 is ACTIVE: banned for 59m 59s more. Strikes: 1.
Covers: this host only

Placement 1 of 1: active
  Placed by:  jail sshd
  Entry:      203.0.113.7
  Placed:     2026-12-08 22:50:22 UTC
  Confirmed:  2026-12-08 22:50:22 UTC in the kernel
  Cause:      strike 1
  Ends:       2026-12-08 23:50:22 UTC (1h term)
```

The headline gives the time remaining. The second line says
[what a ban covers](#what-a-ban-covers). Each placement shows its own cause,
deadline and kernel confirmation. A placement awaiting confirmation shows
`Confirmed: not yet`.

### Permanent ban

```bash
fail2zig lookup 203.0.113.8
```

```text
203.0.113.8 is STANDING: banned until released. Strikes: 0.
Covers: this host only

Placement 1 of 1: standing
  Placed by:  operator (uid 0)
  Entry:      203.0.113.8
  Placed:     2026-12-08 22:50:23 UTC
  Cause:      operator's ban
  Ends:       never
  Assurance:  standing ban recorded; standing set hosts4 confirmed 2026-12-08 22:50:23 UTC
              A standing entry is not checked in the kernel one address at a time.

To release placement 1: fail2zig release 203.0.113.8
```

The assurance row reports confirmation of the kernel set as a whole.
`STANDING, PENDING` means the placement is recorded and its set update is
pending. `STANDING but ACCEPTED` means an ignore entry lets connections through
while the standing placement stays recorded. The release hint appears for
releasable standing placements on the exact address. See [Standing bans](#standing-bans).

### No ban or invalid input

```bash
fail2zig lookup 203.0.113.9
```

```text
203.0.113.9 is NOT BANNED. Strikes: 0.
Covers: this host only
```

`NOT BANNED` is a successful lookup and exits 0. A CIDR network such as
`203.0.113.0/24` produces a usage error on standard error and exits 2. An
unreachable daemon exits 3. For scripts, use `--output json` and inspect the
`state` and `placements` fields on standard output.

## Firewall observation

```bash
fail2zig firewall show
fail2zig firewall show --details
fail2zig --output json firewall show --limit 64
```

`firewall show` reads the daemon's latest retained observation of fail2zig-owned
kernel protection. It does not run a new inspection, repair rules or mutate firewall
state. Native nftables observation communicates directly with the kernel and does
not require the `nft` executable; that property does not apply to iptables or ipset.
On nftables the inventory is kept current by the kernel's acknowledgement of each
install batch and by nf_tables change events, with a full audit of the owned set
every 60 seconds; ipset and iptables keep their readback cadence.

`list` reports ban intent and confirmation. `firewall show` reports a sampled kernel
observation. Neither proves packet reachability through the complete host or network
ruleset. Inspection is limited to fail2zig-owned protection in the daemon's current
network namespace; it does not enumerate UFW, firewalld, container rules or another
application's firewall state.

Check observation age and the latest attempt together. A failed inspection retains
the previous observation and marks the latest attempt failed. Unavailable observation,
absent installation and a verified installation with zero entries are separate states.
A successful command exit means the query was answered, not that protection is healthy.

At most 256 entries are retained. Pages default to 64 entries, accept at most 256 and
use a 60-second cursor tied to the retained observation. `--details` adds verified
owned tables, chains, sets and attachment rules plus sampled-entry placement. Those
structures appear only for a complete, stable, exactly verified owned readback; older
or incomplete observations report them as unavailable. JSON exposes additive nullable
structure and placement fields independently of `--details`.

On nftables the chains show which rules the last readback found. The chain `input`
alone holds the bans when `protect_published_ports` is off. When it is on, the chain
`banned` holds them, and the chains `input` and `published` each jump to it. See
[the two table layouts](../architecture.md#table-layouts).

### Withdraw enforcement

```bash
sudo fail2zig firewall withdraw
```

A healthy stop leaves the daemon's installed rules in the kernel, where they keep
their timeouts; the next start reconciles them with durable state. A stop does not
unban anyone. `firewall withdraw` removes every rule the running daemon realized,
in batches with a kernel readback after each, and holds enforcement off until the
next start. Owners and ban deadlines are kept; new decisions are recorded but not
installed; `reload` does not lift the hold. While held, `status` reports
`DEGRADED (FirewallWithdrawn)` and the daemon logs a warning every hour. Run it
before stopping the daemon when the table must be empty. Outcomes are `applied`
with the count removed, `partial` when interrupted (run it again), `uncertain`
when a kernel failure leaves the remainder unknown, or `rejected`.

## Ban and unban

```bash
sudo fail2zig ban 203.0.113.7 --jail sshd --duration 1h
sudo fail2zig ban 203.0.113.7 --jail sshd --force
sudo fail2zig unban 203.0.113.7 --jail sshd
```

A temporary `ban` needs `--jail`. Its default duration is 1 hour. It accepts
a positive duration through 7 days and reports a longer duration as a usage
error (exit 2). An operator ban adds no strike. Use `--scope host` or pass a
network as the target or with `--scope net <cidr>`. Write the network address
with host bits cleared. Configured bans must be changed in `banip`.

`unban <address|cidr> [--jail <name>] [--scope host|net <cidr>]` ends matching
active bans and clears the address's strikes. `--jail` limits which active bans
end. Strike clearing is per address. The result names other placements that
still block the target. Use `release` for a standing ban.

Before it opens the socket, `ban` refuses a target that is a loopback address, an
address of this host, or the client address of the SSH session it runs in, or a
`--scope net` network containing one. The refusal exits 1 and names the matched
address and `--force`. `--force` applies the ban; it is a guard against a typing
mistake, not a security boundary, and the daemon's own authorization is unchanged.

The guard keeps at most 256 host addresses. When it cannot list every one, it
cannot rule out that the target is an address of this host, so it also refuses
every target that matches no protected address, with exit 1:

```text
error: refusing to ban 192.0.2.7: host address discovery was incomplete (the host has more than 256 addresses and only the first 256 were read), so the target may cover an address of this host; use --force to override
```

The parenthesis names the cause: `the host has more than 256 addresses and only
the first 256 were read`, `the host's addresses changed while they were being
read` (the kernel marked its address dump as interrupted; run the ban again), or
`the kernel did not answer the address request`. Otherwise check that the target
is not this host's, then pass `--force`.
Manual bans are never checked against the ignore list; a ban of an ignored address
is applied with a warning naming the ignore source.

JSON mutation reports include `outcome`, `request_id`, `enforced`,
generation/revision and reasons; text output prints `request_id` after
`mutation_revision`. After `applied` from a command that changes bans, the next
`list` shows the change. Exit 4 means `partial`, which includes a change confirmed
in the kernel that `list` does not show yet. Exit 5 means `uncertain` or `pending`:
`pending` means the reply deadline (3 s for a ban or unban) passed while the daemon
was still running the request, and its final outcome goes to the audit line with
the same `request_id`. Neither exit is success; see the
[outcome table](api.md#mutation-and-reload-outcomes).
There is no `unban --all` command. Review `list --output json` and unban specific
address/jail owners deliberately.

## Standing bans

```text
fail2zig ban <address|cidr> --permanent [--force]
fail2zig promote <address|cidr> [--force]
fail2zig release <address|cidr>
fail2zig standing [--origin detection|manual|config|import|list] [--limit <n>] [--cursor <token>]
```

- `ban --permanent` adds a standing placement. Pass the target directly.
  `--jail`, `--duration` and `--scope` are usage errors. The lockout guard
  and `--force` work as for a temporary ban.
- `promote` moves the active ban that equals the target to standing without
  changing its strike. A configured ban must be changed in `banip`. A target
  without an active ban is refused (exit 1).
- `release` ends detection, manual and imported standing placements that equal
  the target and clears its strikes. It reports any covering placements still
  in effect. Configured entries require a configuration edit and list entries
  require a list change. A target with no releasable exact match exits 1.
- `standing` gives placements in placement order, with entry, origin, jail,
  strike, placement time and set assurance. Use the prior page's cursor to
  continue, even when it returned fewer rows than requested. Pages hold 1–256
  rows (default 64). `--origin list` shows one row per list edition.

Mutations can return exit 4 when the placement is saved and the kernel update
is pending. On iptables, standing requires usable ipset. Check the current
assurance with [`lookup`](#look-up-an-ip-address).

### Promote an active ban

To make an active ban permanent before it expires, run `promote` as a daemon
administrator. The target must equal the active entry. A configured `banip`
entry is changed in the configuration.

```bash
fail2zig promote 203.0.113.7
```

```text
Promoted 203.0.113.7 to standing. It stays banned until released.
Was: active ban by jail sshd, strike 1, 1h term, 59m 59s left. Strikes unchanged (1).
```

The follow-up `fail2zig lookup 203.0.113.7` shows `STANDING`, the original
jail, the operator and time of promotion, and `Ends: never`. The daemon records
the promotion, confirms the standing set in the kernel and then retires the
active protection. If `promote` exits 4, use `lookup` to check assurance.
While the standing update is pending, the original active ban keeps blocking
until the update succeeds or its original deadline is reached.

## Blocklists

```text
fail2zig blocklist load [<file>] [--name <name>] [--header] [--dry-run] [--force] [--allow-wide]
fail2zig blocklist remove <name>
fail2zig blocklist list
fail2zig blocklist export <name> --out <path|->
```

Use a regular file of lines or a JSON array of strings. A line holds a host
address or network, optionally in double quotes, followed by a comment starting
with `#` or `;` or by a comma and other CSV fields. Blank and comment lines
are skipped. `--header` skips the first line of a line-based file. List names
hold 1–32 lowercase letters, digits, periods, underscores or hyphens and start
with a letter or digit. With file and name supplied, the loader runs without
prompting. If either is omitted, an interactive terminal is required.

`--dry-run` shows the entry count, coverage and capacity result without loading
the list. Networks wider than IPv4 /12 or IPv6 /29 need `--allow-wide`.
`--force` separately overrides the lockout guard. The loader reads the file twice
and refuses it if it changes. Keep write access to the file and its directory
with the operator or the job that updates it.

A loaded edition replaces the previous edition of that name. Shared entries
stay in force through replacement. Ctrl-C before commit cancels the load.
After commit, follow its state with `blocklist list`. The list view reports
each name, state, entry count, load time and SHA-256. Export writes the edition
in force as a list file accepted by `load`. `--out -` writes to stdout.
A named file is created with mode 0600 and an existing file is refused.

The loader exits 0 on completion, 1 on refusal, cancellation or a superseded
edition, 2 on usage error, 3 on loss of the daemon before commit, 4 when the
edition published and its set is unconfirmed, and 5 on loss of contact after
the commit was sent.

## Ban activity and export

```text
fail2zig activity
fail2zig activity offenders [--limit <n>] [--cursor <token>]
fail2zig activity candidates [--limit <n>] [--cursor <token>]
fail2zig export --out <path|-> [--since <time>] [--until <time>]
```

`activity` prints three tables for the last hour, 24 hours, 7 days and 30 days,
then the first page of offenders and candidates. It needs an administrator
([who may ask what](api.md#who-may-ask-what)).

```text
Bans placed
WINDOW     BANS  CHANGE    RECORDS COVER
1 hour        4       -    the whole window
24 hours     21     -34    the whole window
7 days      271    -503    the whole window
30 days   4,117  -8,171    the whole window

By jail
JAIL     1 HOUR  +/-  24 HOURS  +/-  7 DAYS   +/-  30 DAYS     +/-
sshd          3    -        15  -33     255  -513    4,095  -8,193
mail          0    -         5   -2      12   +12       12     +12
(other)       1    -         1   +1       4    -2       10     +10

Time from decision to kernel
WINDOW    CONFIRMED  AVERAGE  SLOWEST
1 hour            1    30 ms    30 ms
24 hours          6    22 ms    40 ms
7 days           22    79 ms   900 ms
30 days          22    79 ms   900 ms
```

| Table | Columns |
| --- | --- |
| Bans placed | BANS counts the single bans placed in the window: detection bans, operator bans, configured entries and imported bans. The entries of a blocklist and the decisions of a log-only jail are not counted. CHANGE is BANS less the count for the span of the same length just before the window. RECORDS COVER is how much of the window the counts reach over: `the whole window`, or a span such as `1d 6h of it` when the counts start later than the window does, as on a new state file. |
| By jail | One row for each jail that placed a ban in the last 60 days, the jail with the most bans in 30 days first. The jail is the one that decided a detection ban, the one a temporary operator ban named, or the one a configured entry belongs to. `(other)` holds the bans no jail placed, such as a permanent operator ban or an imported ban, so the rows of a window add up to its BANS. Each `+/-` is the change for the window on its left. |
| Time from decision to kernel | For the bans placed in the window: CONFIRMED is how many the kernel has confirmed, and AVERAGE and SLOWEST are the time from the decision to the first confirmation, in milliseconds. |

The limits of these figures:

- Counts are kept by the hour, so a window starts at the top of an hour: the
  1 hour window covers the current hour and the one before it.
- CHANGE is `-` for the 1 hour window, which is too coarse to compare, and for a
  window whose earlier span the counts do not reach back over.
- A jail that placed no ban in 60 days has no row; `jails` lists every jail.
- The reply names at most 128 jails. Where 60 days of counts hold more jail
  names than that, the bans of the rest are counted in `(other)`.
- A ban placed straight into a standing set, such as a permanent ban, is counted
  in BANS and not timed. So is a ban that a release before 0.5.0 placed and
  confirmed.
- A ban decided before the daemon stops and confirmed after it starts again
  counts the whole stop in its time.

`activity --output json` returns `windows` and `jails` beside `schema_version`,
`generation`, `kind`, `redacted` and `records_since_us`:

| Key | Type | Meaning |
| --- | --- | --- |
| `windows[].seconds` | integer | The window's length: 3600, 86400, 604800 or 2592000 |
| `windows[].placed` | integer | BANS |
| `windows[].previous` | integer or null | The count for the span before the window; null where CHANGE is `-` |
| `windows[].covered_s` | integer | The seconds of the window the counts reach over |
| `windows[].confirmed` | integer | CONFIRMED |
| `windows[].confirm_ms` | integer | The total time of the confirmed bans in milliseconds; the average is `confirm_ms / confirmed` |
| `windows[].slowest_ms` | integer | SLOWEST; 0 when `confirmed` is 0 |
| `jails[].jail` | string or null | The jail's name; null for `(other)`, which is last and present only when it counted a ban |
| `jails[].windows[]` | array | `seconds`, `placed` and `previous` for each window, with the same meaning |

`--output plain` prints the same values one to a line as a key path and the
value, separated by a tab: `jails.0.windows.1.placed`, with `-` for null.

Offenders have two or more strikes and an open strike window. Candidates are at
strike three or held at strike four as a 7-day active ban.

`export` writes JSON Lines to a new mode-0600 file, or to stdout with
`--out -`. Supply UTC dates (`YYYY-MM-DD`) or UTC timestamps
(`YYYY-MM-DDTHH:MM:SSZ`). By default the export includes all available history
up to the time the command starts. The header uses `since_us = 0` when you omit
`--since`. See the [export format](api.md#ban-records)
for the meaning of the range, the closing line and duplicate IDs. A file
with no closing line is incomplete. Exit 1 covers refusal or records shed
during the export, exit 2 covers usage errors, and exit 3 covers losing the
daemon before completion. A failed export leaves no destination file.

## Runtime exclusions

```bash
sudo fail2zig ignore add 198.51.100.20 --jail sshd
sudo fail2zig ignore add 203.0.113.0/24 --jail sshd --unban
sudo fail2zig ignore add 198.51.100.20 --jail sshd --for 2h
sudo fail2zig ignore remove 198.51.100.20 --jail sshd
fail2zig ignore list
fail2zig ignore list --jail sshd
```

`ignore add` records a runtime exclusion for one jail. The entry is stored in the
state database, survives restart and reload, and merges with the configured
`ignoreip`. From the next event after the commit a matching event counts as an
ignored detection. An existing ban stays until its deadline unless `--unban` is
given; the output names the ban and the exact command that lifts it. `--unban`
lifts that jail's bans inside the entry, at most 256, and never a wider network
ban or another jail's ban. `--for <duration>` gives the entry a life; at the
deadline the daemon deletes it. Without `--for` the entry takes the jail's
`ignoretime` when set and is permanent otherwise. If the daemon cannot verify
a related ban, the output marks its enforcement as unknown and JSON reports
`confirmed` as `null`.

`ignore remove` removes runtime entries only. A configured entry is edited in
`ignoreip` and applied with `reload`; the refusal names the file. `ignore list`
shows JAIL, ADDRESS, SOURCE (`config`, `runtime`, `config+runtime` or `self`) and
EXPIRES (`-`, the time left, or `expired`). Every jail with `ignoreself` on,
including a jail with `rule_files`, lists the host's addresses as `self` rows
with EXPIRES `-`. An expired runtime entry is removed;
an expired configured entry stays listed until it is removed from the file.
Monitoring-group members may run `ignore list` with addresses redacted.

Each jail holds at most 128 entries, configuration and runtime combined; `self`
entries do not count. A jail with custom rules (`rule_files`) keeps its exclusions
in `ignore_file`; the commands refuse it and name the file. An exclusion never
unbans anything by itself.

## Ban history and retention

`history [--address <ip>] [--jail <name>] [--limit <n>] [--cursor <token>] [--details]`
pages closed records newest first. The columns show address, placer, strike,
term, placement time, confirmation time, end reason and end time. A carried
historical record with no recorded end shows `not recorded`. Use
`--details` for retained matched text. The limits are 1–256 rows per page,
with a default of 64.

Keep the same filters and follow [`next_cursor`](api.md#pagination) until it
is null, even if a page has no matches. If the daemon returns 409, restart
without `--cursor` to list the records it still holds.

Closed records preserve the original reason and the recorded times for placement,
kernel confirmation and removal. The retention target is **90 days after a ban
ends** by default. Set `history_retention` to a value between 30 and 365 days,
expressed in seconds. Cleanup works from the front of the journal. A ban that
ended earlier but closed later can stay past the target while a record ahead
of it is still within the window. State-file pressure can remove older closed
records sooner.
Use `status` to see the retained coverage and `export` to save a copy of the
records that are still available. For current protection, use `lookup` for the
address or `firewall show` for the latest inspection of the owned rules.
See the [configuration reference](config.md#global) and [ban record format](api.md#ban-records).

<span id="jail-controls-and-history"></span>

## Jail controls and strike reset

```bash
sudo fail2zig jail pause sshd
sudo fail2zig jail resume sshd
sudo fail2zig jail disable sshd
sudo fail2zig jail enable sshd
sudo fail2zig history reset 203.0.113.7 --jail sshd
```

Use pause/resume for processing control and enable/disable for jail state.
Pausing keeps the jail's bans installed; disabling releases them. A paused jail
keeps reading its sources and saving their positions but decides nothing from
them, and it stays paused across a restart until `jail resume`. In a log-only
jail, `list` shows each decision with `confirmed` `false`. Inspect the
returned outcome and current owners.

`jail disable` releases a jail's bans in bounded steps. On a jail holding many
bans it may answer `partial`; the remaining cleanup then finishes on its own
while the jail stays disabled, including across a restart, so do not repeat the
command. Watch `jails` and `status` instead; `jails` JSON carries
`disable_cleanup_pending`. `jail enable` cancels the remaining work, and bans
already released stay released. A scope shared with another jail stays installed
while that jail owns it. A disabled jail creates no bans from detection or
`banip`, and a manual `ban` needs the jail enabled first; `unban` still works.
`history reset <ip> [--jail <name> | --all]` clears strikes across jails.
Existing records and enforcement stay in place. `--jail` is a compatibility
option and prints a note that the reset is per address.

## Repair a paused source

```bash
sudo fail2zig repair-source --jail portsentry \
  --source /var/log/portsentry.log --token r1 --acknowledge-truncation
```

Under `on_truncation = "refuse"` a file source that lost continuity pauses while
the daemon keeps running. `status` prints the exact command. The command runs
through the daemon's socket while it is running, with the same
token, refusals and durable outcome as the offline form, and no jail's rules are
withdrawn. The offline form runs on a stopped daemon's state when the socket is
absent. Repeating the command replays the committed outcome; the newest 256
outcomes are kept. Lost records are recorded, not recovered. See the
[log file lifecycle](../guides/log-lifecycle.md#repair-source).

## Support bundle

```bash
sudo fail2zig support-bundle
sudo fail2zig support-bundle --out - --include-addresses > bundle.json
```

`support-bundle` writes one redacted JSON file for a bug report. It holds:

- versions, and the `status`, `jails` and `stats` payloads;
- retained loss events;
- the effective configuration and the SHA-256 of the configuration file;
- state-file page and per-table sizes, and kernel readback counts;
- memory and host basics;
- the last warnings and errors from the daemon log (default 200 lines, at most 2,000).

Run it as root; it also works while the daemon is stopped. A root run reads only the
journal as root and collects everything else in a child process running as the
`fail2zig` account.

The bundle is redacted:

- Addresses become `v4-<hash>` or `v6-<hash>` unless `--include-addresses` is given.
- Path fields and words starting with `/`, other than configured log paths, become
  `<path>`.
- Host names in address fields and this host's name become `<host>`.
- The bundle carries no ban list.

Free text such as log lines can still contain parts of paths with spaces and other
names a message quotes. The default output is `./fail2zig-support-<UTC time>.json`, mode 0600, never
overwritten, and appears only once complete. Exit 4 means the bundle was written
with sections that record an error. Read the file before attaching it. See the
[support-bundle guide](../operations/support-bundle.md).

## Reload

```bash
sudo fail2zig reload
```

Reload validates a complete proposed generation before publishing it. An invalid
proposal leaves the running generation intact. A successful reload reports
`noop` or `applied`. If any edit requires a restart, the daemon reports
`restart_required` and applies none of the edits. Both `rejected` and
`restart_required` exit 1 without committing changes.

- `partial` (exit 4) means changes took effect with a problem. Check the
  reasons. If the daemon could not read back the mutation revision after
  commit, restart fail2zig before changing bans. If it could not rebuild the
  global ignore list, standing bans follow the previous list until the daemon
  rebuilds it.
- `uncertain` (exit 5): the commit or its rollback failed, so whether the new
  generation landed is unknown; storage reopens before the next change. Run
  `fail2zig status` to see the generation in force.
- `pending` (exit 5): no outcome within 2 seconds; the daemon is still applying
  the reload. Its final outcome goes to the audit line with the same `request_id`.

Text output prints `outcome`, `generation`, `request_id` and one `reason` line per
reason. `generation` is the generation the daemon is running when it replies.
These outcome objects, refusals included, are printed on standard output.

An error that is not a reload outcome, such as `mutation requires root or daemon uid`
for a caller in the monitor group, is printed on standard error as an error
object (`{"error":{"code":403,"message":"..."}}` in JSON mode) and exits 1.

A change that rebuilds the sources, such as a policy change or an added jail,
leaves storage `recovering` for a moment after it applies. A reload sent during
that recovery is held until storage turns healthy, then applies as usual. If
storage is still recovering after 2 seconds, the reload is `rejected`
with the reason `reload refused: storage is still recovering from the previous
change; retry` and nothing changes; send it again. When storage is paused by a
failure or needs intervention, the reload is rejected at once, without waiting.

| Live changes                                                                                                                                                                                                                           | Require restart                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| Per-jail `maxretry`, literal `ignoreip` and `banip` entries and their durations, `ignoreself` and `ignoretime`. Global and per-jail `history_max_matches`. Global log level, retention and standing ceiling. Adding or removing a jail and editing a custom jail's ignore file. | Jail `enabled`, findtime, `enforce`/`banaction`, source/filter/log paths, `on_truncation`, timestamp/timezone settings, journal executable list, rule files, and other `[global]` keys besides live settings listed in the configuration reference |

The [configuration reference](config.md#what-a-reload-applies) lists every key.
An `ignoreip` edit applies from the next event and leaves existing bans alone.
The daemon reconciles `banip` changes after accepting the configuration. Entries
can wait for capacity. Log-only jails do not enforce them.
An added enabled jail starts in the same reload. When you remove a jail,
the daemon retires its active bans and configured standing bans. Standing
detection bans survive, and another claim can keep a shared address blocked.
The reload can succeed before [retirement finishes](../architecture.md#reload-and-jail-retirement).
You can still read the jail's history with `history --jail <name>`.
One jail that fails validation rejects the whole reload with a
message naming it, and every running jail is unchanged. A reload that is not
rejected and needs no restart also re-reads the host's addresses for `ignoreself`,
even when the configuration is unchanged, and names a change or a failed read in
its reasons ([configuration reference](config.md#self-exclusion)). A reload whose
only change is in the host's addresses reports `applied`, since the exclusions
changed live; `noop` means nothing changed.

Edit configuration for policy changes. fail2ban's runtime `set` API, arbitrary
regex mutation and dynamic actions are not supported. `SIGHUP` uses the same
reload boundary without a reply: the daemon logs `native reload (SIGHUP):` lines with
the outcome, reasons and request id, and writes the audit line. A restart-required outcome is not confirmation that your edit
has taken effect.

## Exit classes

| Code | Class       | Operator meaning                                                                         |
| ---- | ----------- | ---------------------------------------------------------------------------------------- |
| 0    | success     | The operation completed or the read-only query was answered; inspect the returned state. |
| 1    | rejected    | Valid request refused or object absent.                                                  |
| 2    | usage       | Invalid arguments or local validation failure.                                           |
| 3    | unavailable | Socket missing, refused or timed out.                                                    |
| 4    | partial     | Durable effect applied but confirmation incomplete.                                      |
| 5    | uncertain   | Effect may have applied; outcome not established, or still `pending` at the deadline.    |

Use JSON for automation and branch on these classes, not formatted table text.
In JSON mode, standard output holds at most one JSON document. For `ban`,
`unban`, `ignore`, `reload` and the other mutations, the daemon's outcome object,
refusals included, goes to standard output. An error whose message does not parse
as that command's outcome object goes to standard error as
`{"error":{"code":N,"message":"..."}}`, with the exit class of its code. Local
refusals, such as the `ban` guard, are plain `error:` lines on standard error.

`list` exits 1 when the ban set or the configuration changes while it pages
through a long listing; run it again. `status --details` can exit 1 or 3 after
printing the status when the loss-event query fails.

## Prometheus and HTTP alternatives

The daemon also serves read-only monitoring over HTTP, by default on
`127.0.0.1:9100`: `/metrics` for Prometheus, `/api/status` and `/api/health`.
There is no authentication; the bind address is the only access control.
`/api/bans` returns 403. `metrics_enabled = false` removes the listener while the socket
stays available.

```bash
curl --fail http://127.0.0.1:9100/api/health
```

The [monitoring API reference](api.md) lists every endpoint, status field and
metric, the request limits, and the JSON error contract of these commands.

## Shell completions

```bash
fail2zig completions bash
fail2zig completions zsh
fail2zig completions fish
```

These print completion scripts. Install the output in your shell's completion
location under the `fail2zig` name.
