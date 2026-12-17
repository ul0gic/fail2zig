# Command migration: fail2ban-client to fail2zig

This page maps the fail2ban-client invocations operators run in scripts and runbooks to
the stable native `fail2zig` commands, their exit classes and their JSON schema versions.
Anything not listed as supported is not supported; there are no compatibility aliases,
no Python, and no private fail2ban socket protocol.

fail2ban served operators for two decades and its command surface is the reference
point here. Where fail2zig differs it is by design, and the difference is stated
plainly rather than papered over.

## One executable

| Purpose | Invocation |
|---|---|
| Service entry (systemd `Type=notify`) | `fail2zig --config /etc/fail2zig/config.toml` |
| Foreground run | `fail2zig --foreground --config <path>` |
| Administration | `fail2zig [--socket <path>] [--output table\|json\|plain] [--no-color] [--timeout <ms>] <command> [args]` |
| Offline rule evaluation | `fail2zig rule-test …` |
| Migration preparation, cutover and rollback | `fail2zig migrate …` |

There is no `fail2zig-client`. Aggregate monitoring and redacted configuration work for
members of the `fail2zig` group through the 0660 socket. Ban lists, confirmed history,
firewall inventory and mutations require uid 0 or the daemon uid, verified with
`SO_PEERCRED`. The daemon sends `READY=1` only after configuration, storage, every source and
enforcing protection are admitted, `RELOADING=1` then `READY=1` around a live reload, and
`STOPPING=1` on exit. `ExecReload` is `SIGHUP`; `SIGUSR1` reopens `log_target` after rotation.
No socket unit ships and `LISTEN_FDS` is not read.

The shipped service runs as the non-login `fail2zig` account. Its group can be selected by
`FAIL2ZIG_GROUP` during installation. `CAP_NET_ADMIN` supplies firewall access and
`CAP_DAC_READ_SEARCH` supplies protected log/journal reads. `CAP_NET_RAW` supports the
ipset backend’s iptables extension and grants raw IP socket authority. HTTP remains in the same process;
`metrics_enabled = false` removes the HTTP listener while socket monitoring stays available.

## Exit classes

Every command returns one of the frozen classes. Scripts branch on these, never on text.

| Code | Class | Meaning |
|---|---|---|
| 0 | success | Completed; every claimed effect was observed. |
| 1 | rejected | Valid request refused, or the requested object is absent. |
| 2 | usage | Argument, parsing or local validation failure. |
| 3 | unavailable | Daemon or transport unreachable (no socket, refused, timeout). |
| 4 | partial | A durable effect was applied but kernel confirmation is incomplete. |
| 5 | uncertain | A durable effect may have been applied and could not be established. |

fail2ban-client returned 0 or 255 (with `-x`, 1 for some failures) and printed the outcome
as text. The native classes are the contract; the JSON `outcome` field carries the detail.

## Command mapping

`table` output is for people; `json` for scripts; `plain` is tab-separated. `list --sort`
sorts the returned rows in every format and does not change default ordering. Sorted
malformed or missing IP/jail keys fail before any output.

Jail output separates configured intent from observed protection:

- Jail mode is configured `enforce_configured` intent; observed protection remains the
  separate `enforcing` field. Human jail output labels configured `MODE` and observed
  `PROTECTION` separately.
- `active` means the daemon's existing protection criteria are met, not per-jail kernel
  verification; `unconfirmed` does not mean installed rules are absent. Unknown values
  remain unknown.
- Plain jail output keeps its 11 columns; an unknown active-ban count is `-`, while known
  zero remains `0`.

Plain list output keeps its existing `0` expiry
convention for permanent or unknown expiry; use JSON for explicit fields.

`stats` returns the worker's retained snapshot and does not read SQLite, scan bans,
or trigger a firewall readback. Snapshot age differs from readback age, and stale data
is labeled with its age. `available: false` uses `reason` (`log_only`,
`backend_unavailable` or `not_published`); unavailable values are JSON `null` and
plain output uses `-`. Counter fields are null when no snapshot exists. Known counters
start at zero on daemon start and remain cumulative across reloads and storage reopen;
they reset on daemon restart. `accepted_readbacks` counts accepted inventories, not
every dump or readback attempt. Stats does not assert current worker health; use
`status` for protection and health. Older daemons without query-v1 stats support return
an unsupported-query failure; clients should report that a daemon with stats support
is required and must not substitute fabricated zero values.

| fail2ban-client | fail2zig | Exit | JSON |
|---|---|---|---|
| `status` | `fail2zig status [--details]` | 0 / 3 | object: `version`, `protection`, `active_bans`, `total_bans` (first kernel confirmations of active placements since daemon start), `storage`, `backend`, `generation`, worker and clock flags |
| `status <jail>` | `fail2zig jails [--details]` (all jails) or `fail2zig list --jail <jail> [--details]` (bans) | 0 / 3 | `jails`: array of `name`, `enabled`, `paused`, `healthy`, `active_bans`, `maxretry`, `findtime`, `action`, `enforce_configured`, `enforcing`, `source`, `revision` |
| `get <jail> banip` / `banned` | `fail2zig list [--jail <jail>] [--details] [--sort]` | 0 / 3 | array of active bans; `--sort` orders rows numerically by IP, IPv4 before IPv6, then prefix, host/network form and jail name; without it order is unchanged |
| (no equivalent) | `fail2zig stats [--details] [--output table\|plain\|json]` | 0 / 3 | query-v1 `kind: "stats"`; one retained worker snapshot with explicit nullable fields, separate snapshot/readback ages and daemon-start counters |
| `set <jail> banip <ip>` | `fail2zig ban <ip> --jail <jail> [--duration <seconds or duration>] [--scope host\|net <cidr>]` | 0 / 1 / 4 / 5 | `schema_version` 1, `kind` `ban`, `outcome` `applied\|rejected\|…`, `generation`, `mutation_revision`, `enforced`, `reasons[]` |
| `set <jail> unbanip <ip>` | `fail2zig unban <ip> --jail <jail> [--scope host\|net <cidr>]` | 0 / 1 / 4 / 5 | `kind` `unban`, otherwise as `ban` |
| `unban --all` | not supported; loop `fail2zig list --output json` and `unban` per address and jail | | |
| `set <jail> banip <ip>` without a jail | not supported; exactly one `--jail` is required | 2 | |
| `reload` / `reload <jail>` | `fail2zig reload` (whole configuration generation) | 0 / 1 / 3 | `schema_version` 1, `outcome` `noop\|applied\|rejected\|restart_required`, `generation`, `reasons[]` |
| `set <jail> maxretry …` | Edit `maxretry` for the jail, then run `fail2zig reload`. | | |
| `set <jail> findtime …` | Edit `findtime` for the jail, then restart the service. | | |
| `start <jail>` / `stop <jail>` | `fail2zig jail enable <jail>` / `fail2zig jail disable <jail>` | 0 / 1 / 4 / 5 | `kind` `group_enable\|group_disable`, `outcome`, `mutation_revision` |
| (no equivalent) | `fail2zig jail pause <jail>` / `fail2zig jail resume <jail>` | 0 / 1 | `kind` `group_pause\|group_resume` |
| (no equivalent) | `fail2zig firewall show [--limit 1..256] [--cursor <token>] [--details]` | 0 / 3 | retained fail2zig-owned observation with bounded `items[]`, optional `structure`, per-item `placement` and `next_cursor` |
| `get <jail> ...` history queries | `fail2zig history [--jail <jail>] [--limit 1..256] [--cursor <token>]` | 0 / 3 | `schema_version` 1, `generation`, `items[]`, `next_cursor` |
| `set <jail> unbanip` to forget an address | `fail2zig history reset <ip> (--jail <jail> \| --all)` | 0 / 1 | `kind` `history_reset` |
| `version` | `fail2zig version` (daemon) / `fail2zig --version` (local) | 0 / 3 | `client_version`, `daemon.daemon_version`, `daemon.admin_schemas` |
| `get dbfile`, `get loglevel`, `get logtarget` | `fail2zig config` | 0 / 3 | `schema_version` 1, `generation`, `redacted`, `global{…}`, `jails[]`; paths and address lists are redacted for non-administrators |
| `set loglevel`, `set logtarget` | edit `global.log_level` (live via reload) or `global.log_target` (restart) | | |
| `fail2ban-regex <log> <filter>` | `fail2zig rule-test --file <log> --service <name>` or `--rule-file <rule.json>` | 0 / 1 / 2 | `schema_version` 1, `input{kind,path,lines_read}`, `rule{kind,name}`, `counts{matched,missed,ignored,rejected}`, `samples[]` |
| `ping` | `fail2zig version` or `fail2zig status`; exit 3 means unreachable | 0 / 3 | |
| `--async`, `--timeout` | `--timeout <ms>` (default 5000) | | |
| `-s <socket>` | `--socket <path>` | | |
| `restart`, `stop` (daemon) | `systemctl restart\|stop fail2zig` | | |
| `flushlogs` | `systemctl kill -s USR1 fail2zig` after rotating `global.log_target` | | |
| `add <jail> <backend>`, `set <jail> addaction …`, `set <jail> action …` | not supported; jails are declared in the configuration file | | |
| `get <jail> failregex`, `set <jail> addfailregex` | not supported; builtin services are compiled in, custom rules use the bounded native JSON grammar in a `rule_files` entry | | |
| `set <jail> addignoreip <ip>` | `fail2zig ignore add <ip> --jail <jail> [--unban]`; the entry survives restart and reload, unlike fail2ban's. An existing ban stays until its deadline unless `--unban` lifts it | 0 / 1 / 2 / 3 / 4 / 5 | `kind` `ignore_add`, `outcome`, `entry` `added\|present\|not_recorded`, `source`, `covered_by[]`, `unban_requested`, `bans_total`, `bans[]`, `reasons[]` |
| `set <jail> delignoreip <ip>` | `fail2zig ignore remove <ip> --jail <jail>`; refuses an entry set in the configuration, which is edited in `ignoreip` and applied with `fail2zig reload` | 0 / 1 / 2 / 3 / 5 | `kind` `ignore_remove`, `outcome`, `entry` `removed\|config_only\|absent\|not_removed`, `source`, `still_ignored_by[]`, `reasons[]` |
| `get <jail> ignoreip` | `fail2zig ignore list [--jail <jail>]`; fail2zig shows the SOURCE (`config`, `runtime` or `config+runtime`) of each entry | 0 / 1 / 2 / 3 | `schema_version` 1, `generation`, `redacted`, `limit`, `jails[]` of `jail`, `enabled`, `count`, `ignore_file`, `entries[]` of `address` and `source`, `unconfigured[]`; addresses are redacted for non-administrators |
| `set <jail> addignoreip` / `delignoreip` on a custom-rule jail (`rule_files`) | not supported by `ignore add` or `ignore remove`, which refuse it naming `ignore_file`; edit the jail's `ignore_file` and run `fail2zig reload` | 1 | |
| `set dbpurgeage`, `set dbmaxmatches` | Set `history_retention` and `history_max_matches` in the configuration and apply them with `reload` | | |

### Jail disable completion

Disable commits its disabled state before releasing owners in bounded worker turns.
Small operations can still return `applied` within the existing two-second wait,
after current kernel readback agrees. A `partial` or `uncertain` result continues
automatically while disabled, including after restart; no repeated disable commands
are required. Inspect `jails` and `status`. Jail JSON's `disable_cleanup_pending`
reports current cleanup independently of historical request outcomes, which are
preserved even when an older disable left owners behind. Shared scopes remain
installed for other jails. Same-ID replay does not restart the operation.

Enable cancels remaining releases and keeps prior releases committed. Pause/resume
cannot enable a disabled jail. Automatic detection and configured bans cannot
recreate its owners while disabled; pending configured entries remain pending. Manual ban
requires enable first; migration activation targeting a disabled jail refuses
atomically. Unban remains available. Removal transfers remaining work to retirement.

### Live reload versus restart

`fail2zig reload` (or `SIGHUP`) builds the whole proposed generation before publishing it.
An invalid proposal is `rejected` and the running generation is untouched.

These apply live:

- per-jail `maxretry`, `ignoreip`, `ignoreself`, `ignoretime`, `banip` and
  `history_max_matches`;
- the global `log_level`, `history_max_matches`, `history_retention` and
  `standing_ceiling`;
- adding or removing a jail;
- the contents of a custom jail's `ignore_file`.

An `ignoreip` edit applies from the next event and never alters an existing ban.

Everything else is restart-only and reported as `outcome: "restart_required"` with the
offending keys in `reasons`:

- every other `[global]` key;
- jail `enabled`, `enforce`/`banaction`, `findtime` and `on_truncation` (reason
  `jails.<name>.on_truncation`);
- source and plan keys (`logpath`, `source`, `filter`, `timestamp`, timezone keys,
  `journal_executables`, `rule_files`);
- policy edits on a disabled or `internal`-source jail.

The loader ignores old ban-length settings. The strike ladder sets detection ban
lengths. The plan reports `permanent-ban-becomes-standing`,
`ban-over-7-days-cut-to-7-days` and `ban-length-replaced-by-strike-system`
for the applicable groups.

fail2zig commands with no fail2ban equivalent: `fail2zig firewall withdraw` removes every
installed rule and holds enforcement off until the next start, `ban --force` overrides the
guard against banning this host or your own SSH session, and `ignore add --for <duration>`
records an exclusion that expires by itself.

### Monitoring endpoints

With `metrics_enabled = true` the HTTP listener serves `/metrics` (Prometheus), `/api/status`
and `/api/health`. `/api/bans` returns HTTP 403: ban details require an administrator
using the local socket. Socket monitors likewise receive 403 for ban, history and
firewall details. `/api/health` returns the readiness report
(`{"schema_version":1,"ready":…,"components":{config,storage,sources,clock,enforcement,admin},"cause":…}`)
as HTTP 200 when `ready` is true and HTTP 503 (same body) while any component withholds
readiness, so probes can key on the status line. The versioned `health` query kind carries the
same report over the socket; there is no separate readiness spelling, use `status` for the
storage and protection state.

## Migration workflow

This workflow accepts supported **fail2ban schema-4 SQLite** input. For an existing native database's service-account transition,
follow [upgrading fail2zig state](migration-continuity.md#upgrading-fail2zig-state).

The offline preparation commands never touch the running fail2ban service, its database or
the firewall:

```
fail2zig migrate inspect  --source-dir /etc/fail2ban [--output json|table]
fail2zig migrate snapshot --source-db /var/lib/fail2ban/fail2ban.sqlite3 --staging-dir <dir>
fail2zig migrate plan     --source-dir /etc/fail2ban --source-db <db> --staging-dir <dir> \
                          --out plan.json [--continuity lossless|reset-replay] [--replay-window <s>] \
                          [--runtime-socket <path>]
fail2zig migrate validate --plan plan.json [--source-dir <dir>] [--snapshot <file>]
```

`--staging-dir` must be a private (0700), non-volatile directory; `reset-replay` continuity
needs `--replay-window`, otherwise the plan records a `replay-window-missing` blocker.
`--runtime-socket` records the source service's control socket for a later rollback
(default `/var/run/fail2ban/fail2ban.sock`).

`validate` and `cutover` refuse a plan that no longer matches its source, including when a
filter or action file appears after planning, such as a new `filter.d/sshd.local`. See
[Configuration files must still match the plan](../guides/migration-from-fail2ban.md#configuration-files-must-still-match-the-plan).
For a schema 1 plan, `plan-schema-outdated:1` means you need to run `migrate plan` again.
If an older plan selected the retired `recidive` filter, `validate` and `cutover` report
`retired-filter:recidive` even when the files still match. This also applies to
resuming cutover. You can still use the saved plan for `status` and `rollback`.

Run preparation and native destination operations as the same UID that will own the native
daemon store. A root-created destination database is not reopenable by the `fail2zig` service
until a safe offline ownership transition. With the account installed, prepare a private,
persistent staging directory owned by it, and invoke commands with the required capabilities:

The source file and its ancestors must also grant the service UID ordinary read/search
permission: the source admission check uses the real UID, so capabilities alone do not satisfy
it. If the source already has a restricted reader group, grant that group only to the offline
command with `-p 'SupplementaryGroups=<existing-source-reader-group>'`. Do not add that membership
to the shipped daemon or make the source writable/world-readable to bypass the check.

```bash
sudo install -d -o fail2zig -g fail2zig -m 0700 /var/lib/fail2zig-migration
sudo systemd-run --wait --pipe --uid=fail2zig --gid=fail2zig \
  -p 'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH' \
  /usr/local/bin/fail2zig migrate snapshot \
  --source-db /var/lib/fail2ban/fail2ban.sqlite3 \
  --staging-dir /var/lib/fail2zig-migration
```

Use this invocation prefix for `plan`, `validate`, native `cutover` and `status` as well,
with absolute paths. Substitute the configured service group if it differs. Staging must
belong to the invoking UID, and the native destination parent/database must belong to the
daemon UID; configuration and executable files remain administrator-owned. The capability
grant does not make an inaccessible source path writable or bypass systemd mount restrictions.
Initialize the destination state by starting fail2zig once. For an import with permanent
bans, leave fail2zig running and keep fail2ban protecting the host for the first cutover
command. It checks the destination's standing capacity before it asks you to stop fail2ban.
The check counts distinct permanent scopes before applying exclusions. For a finite-only
import you can stop the destination after initialization and stage offline.
Run the migration commands below with the account and capability prefix above.

The cutover is journaled and resumable:

```
fail2zig migrate cutover --plan plan.json --state-file /var/lib/fail2zig/state.bin \
                         --staging-dir <dir> --backend nftables|ipset|iptables [--socket <path>]
fail2zig migrate status  --plan plan.json --state-file <db> --staging-dir <dir> \
                         --backend nftables|ipset|iptables --run-id <hex>
```

When cutover asks you to stop the source writer, stop fail2ban. **On 0.5.0, take a
fresh snapshot and plan from the stopped source, then start a new cutover.** A 0.5.0
resume uses the earlier recovery copy even if a ban changed before shutdown.
Starting with 0.5.1, resume with the printed `--run-id`. Cutover compares the
stopped database with the plan just before staging. If it reports a difference,
take a fresh snapshot, plan again and start a new run.

Keep fail2zig running for a permanent import so cutover can check capacity again.
Cutover stages the rows in the native database. The daemon activates them and verifies
the kernel over the socket.
When the command needs an unreachable destination socket, it exits 3 and
prints the exact `--run-id` command to resume; a rerun with `--run-id` classifies the journal
and the store instead of replaying. Exit mapping: before any mutation every failure is 1;
after a mutation, incomplete protection is 4 (`partial`) and an unestablished outcome is 5
(`uncertain`); `pending` is 3.

The disclosed protection gap is the interval between stopping fail2ban and the daemon's
activation. If you staged offline, start fail2zig and use the printed resume command
against its socket to complete activation. The installer does not
perform this handoff.

Activation is refused whole when a staged ban's destination jail is disabled, log-only
(`enforce = false`) or not configured. The daemon answers `rejected` with
`destination jail is disabled, log-only or unconfigured`, no ban from the run reaches the
firewall, the run stays staged, and `migrate status` lists the step as `incompatible`.
For an enforcing jail disabled through the admin command, run `fail2zig jail enable <jail>`.
Once the destination jail is enforcing, rerun `migrate cutover --run-id` with the original
run ID to repeat activation. The plan does not show this
refusal, so check every destination jail before you stop the old service.

### Rollback

Source restoration must write beside the original fail2ban database and restore its original
UID, GID and mode. The ordinary service capabilities are insufficient. Stop **both** source
and destination writers, preserve their current coherent databases, and run the offline restore
as the native service UID with a temporary capability grant. For a root-owned source:

```bash
# RUN_ID is the recorded migration run ID. Use the original backend and paths.
sudo systemctl stop fail2ban fail2zig
sudo systemd-run --wait --pipe --uid=fail2zig --gid=fail2zig \
  -p 'AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER' \
  -p 'CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER' \
  /usr/local/bin/fail2zig migrate rollback \
  --plan /var/lib/fail2zig-migration/plan.json \
  --state-file /var/lib/fail2zig/state.bin \
  --staging-dir /var/lib/fail2zig-migration --backend nftables --run-id "$RUN_ID"
```

Substitute the configured group and, if needed, the transient source-reader group described
above. These additional capabilities belong only to this operator-launched offline command;
do not add them to `fail2zig.service`. The original source parent ownership is retained, and
the restored database receives the source's original ownership and mode. Read-only mounts or
other filesystem restrictions still require operator repair.

After the restore reports its next step, start fail2ban and verify source protection, then
start the destination daemon so the second `--source-verified` operation can release its
owners through IPC. That second operation uses the ordinary migration invocation prefix;
the extra restore capabilities are unnecessary. Keep the source serving until rollback
completion is confirmed. The general arguments are:

```
fail2zig migrate rollback --plan plan.json --state-file <db> --staging-dir <dir> \
                          --backend nftables|ipset|iptables --run-id <hex> [--socket <path>]
fail2zig migrate rollback ... --run-id <hex> --source-verified
```

Only an activated run needs rollback; a staged run is discarded by not activating it, and
a run whose cutover step is still open must first be resumed with `migrate cutover --run-id`.
The rollback is journaled under the same run in two phases:

1. **Restore the source.** The recovery point `recovery-point-<run16>.sqlite3` in the staging
   directory is validated against the plan's snapshot, and the live source database is
   fingerprinted through the SQLite backup API (WAL-aware). Failures end the step this way:

   - A recovery-point or source fingerprint mismatch finishes the step as `rollback_failed`
     with nothing written (exit 4).
   - Environment failures (unreadable recovery point or source, no space, a failed rename
     after which the original is put back) are `operational_failure`, exit 1, and the run
     stays resumable.
   - A failure to write or sync `restoring-<run16>` (no space, a quota, an I/O error) also
     happens before the original moves: the command exits 1, leaves the step open with no
     outcome recorded, and a rerun repeats the restore.

   Otherwise the post-cutover deltas are carried back: native bans into `bans`/`bips`,
   released or expired staged owners removed from `bips`, and scopes with protocol or port
   restrictions reported as `unsupported`. The swap then runs in order:

   1. The derived database is written beside the source, fsync'd and given the original's
      owner and mode, and its SHA-256 is written to `restoring-<run16>` in the staging
      directory.
   2. The original moves to `<source>.pre-rollback-<run16>` together with its `-wal`/`-shm`
      siblings (nothing is deleted).
   3. The derived file is renamed into place and the source directory is synced.
   4. The marker `restored-<run16>` in the staging directory records the completed swap.

   Each staging file is fsync'd together with the staging directory, so both survive a
   power loss.
   The command then exits 3 and prints the next command. If the marker cannot be written
   after the swap, the command exits 5 with the step open; a rerun finds the source matching
   `restoring-<run16>` and writes the marker.
2. **Release the destination.** Requires `--source-verified`, the source control socket
   recorded in the plan, and a running `fail2ban-server` process (a stale socket is refused).
   The daemon accepts the release only while the rollback step is open; native owners stay.
   `applied` sets the run state to `rolled_back` and exits 0. A partial (4), uncertain (5) or
   refused (1) release leaves the step open for a rerun; an unreachable daemon or a rejected
   request exits 3.

A rerun with `--run-id` classifies by the marker, the files and the recorded hash, in this
order. A lookup of the marker, the source, the derived file, the kept copy or
`restoring-<run16>` that fails for any reason other than absence (permission denied, a
missing search permission on a directory, an I/O error) exits 1, leaves the step open and
records nothing; fix access and rerun. Only a path that does not exist counts as missing.

- Marker present: release only.
- Source missing, derived file present: the swap is completed and the marker written (exit 3).
- Source missing, only the kept copy present: the copy is moved back and the restore repeats.
- Source whose SHA-256 equals the one in `restoring-<run16>`: the swap had completed before
  the interruption, so the marker is written and the run continues as with the marker
  present. Without `--source-verified` it exits 3 and asks for the release. If the source
  cannot be hashed, the step stays open (exit 5).
- Source unchanged from the plan's snapshot: the restore repeats.
- Any other source: `rollback_failed` (exit 4). A missing or malformed
  `restoring-<run16>` matches no source.

Not lab-exercised: bans that expire during the outage window, and a rename failure after the
original has been moved aside.

`F2Z_MIGRATE_FAULT=<name>` is a qualification hook that terminates the command right after
the named step's intent is journaled; besides the cutover step names it accepts
`rollback_derived` (after the derived database is durable), `rollback_swap` (after the
original is moved aside) and `rollback_marker` (after the restored source is renamed into
place and its directory synced, before the marker is written). It exists for rehearsals of
the resume paths only and has no operational use.

## Differences by design

- No runtime `set` of thresholds, actions or regexes: configuration is one reviewed file
  and one published generation.
- Manual bans and unbans name exactly one jail; `--scope net` needs nftables or ipset.
- Manual bans on a log-only jail are `rejected` (exit 1) rather than silently recorded.
- Bans are confirmed against the kernel; a command that could not confirm returns 4 or 5
  instead of 0.
- Monitoring is read-only and group-scoped; there is no shared administrative socket.
- Field names are the ones above; the fail2ban text layouts are not reproduced.
