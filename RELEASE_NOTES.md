# fail2zig v0.4.12

Version 0.4.12 fixes a start-up failure and is built with Zig 0.17.1 for x86_64
and aarch64 only. A daemon that had to put thousands of bans back into the kernel
at start could refuse to start in v0.4.11; it now starts, and it starts and
restarts faster. The installer can upgrade an existing installation again, and
`rule-test` and ban tables are faster on large inputs. The state format is
unchanged from 0.4.10. How bans are detected and enforced is unchanged.

## Changes

- Fix a start-up failure with many bans. At start the daemon recorded the
  kernel's acknowledgement of each group of up to 1,024 restored bans in one
  storage transaction. With thousands of bans that transaction could exceed its
  work limit: the daemon stopped with `startup recovery failed: Interrupted;
  refusing to start`, and systemd restarted it in a loop. On the lab host, v0.4.11
  failed 34 of 34 attempts on a 5,001-ban state taken while the daemon was
  running, as a power loss leaves it. Acknowledgements are now recorded in groups
  of at most 64, and the same state starts in 16.5 seconds on the lab host.
- Start and restart faster with many bans. Start-up no longer pauses between its
  checks of each log source, and repeats less work while it restores bans. On the
  lab host, restarting a daemon with 5,001 bans takes 3.4 seconds instead of 18.7
  seconds with v0.4.11.
- Build with Zig 0.17.1. Building from source needs Zig 0.17.1 instead of 0.14.1.
  Commands, configuration and the state format are unchanged.
- Update the embedded SQLite library from 3.53.4 to 3.54.1. This update adds no
  state migration. The store clears cached statement parameters while
  preserving reusable query plans during recovery.
- Release x86_64 and aarch64 only. A release has 10 assets. ARM hard float and
  both MIPS targets are no longer built; on those hosts the installer stops before
  changing anything, and they stay on 0.4.11.
- Fix the installer's upgrade path. From v0.4.9 to v0.4.11, the download path
  refused every host that already had a configuration, with `configuration does not
  validate with this release`, because it ran the downloaded executable before
  making it executable. It now makes it executable first, and when a configuration
  is invalid it shows the validator's own message.
- Speed up `rule-test` on large files. Testing a rule against a 400,000-line sshd
  log takes 1.7 s instead of about 9 s on the development host. The result is the
  same.
- Write `list` and `history` tables in blocks instead of one write per cell and
  padding space. On the lab host, `list` of 5,001 bans into a terminal takes 0.28 s
  instead of 0.65 to 0.94 s, and `list --details` makes 124 writes instead of
  155,458. The output is byte for byte the same.
- Stop re-reading a jail's configured `banip` entries and their deadlines on a
  `list` page made up only of live bans.
- Print support-bundle numbers without an exponent: a value the previous build
  wrote as `1e0` is now `1`.

## Upgrade and compatibility

A v0.4.10 or v0.4.11 state is at schema 29 and is opened as it is: no upgrade step,
no backup, no extra time at the first start. Older states take the same steps as
before, described in the [upgrade guide](docs/guides/upgrading.md). v0.4.7 remains
the minimum supported upgrade source.

Use the current installer. The `install.sh` shipped with v0.4.9, v0.4.10 and
v0.4.11 refuses to upgrade a host that has a configuration; fetch the installer
from `main` as the [installation guide](docs/operations/installation.md) shows, or
use this release's `install.sh`.

If v0.4.11 stops at start with `startup recovery failed: Interrupted; refusing to
start`, install 0.4.12 over it and start the service. It resumes from the same
state with every ban.

Returning to v0.4.11 or v0.4.10 needs no backup, because all three releases use
schema 29: reinstall the older executable and start it. Hosts on ARM hard float or
MIPS stay on 0.4.11.

## Known limitations

- The limitations listed for v0.4.11 still apply.

## Verification scope

On the development host, on the release source built with Zig 0.17.1: the
assembled suite (87 passed, 9 kernel-gated skips), the firewall parser suites (45
passed, 17 kernel-gated skips), the 129 release checks, and the format, comment
and unused-code checks. An aarch64 smoke under QEMU covered a log-driven
detection, the client socket, a clean stop and a nonempty state file.

On the Debian 13 lab host, with a local build of the release source:

- An installed v0.4.11 service with sixteen jails and 5,001 bans, in a state taken
  while it was running, as a power loss leaves it, was upgraded in place. 0.4.12
  started in 16.5 seconds with every ban in the kernel. A new detection produced
  a ban and its matched line in `history --details`. After the ban was lifted,
  the service stopped in 0.6 seconds and restarted in 3.4 seconds with all 5,001
  original bans in the kernel.
- The release lifecycle passed on nftables, ipset and iptables: a detected ban
  blocked TCP and its expiry restored it, and on nftables also manual ban and
  unban, overlapping ownership across a restart, an IPv6 ban and a daemon with
  metrics disabled.
- On the saved 65,521-address state, the shipped service rebuilt an empty kernel
  in 345.5 and 391.7 seconds across two runs, with zero restarts. On a separate
  cold recovery at the same size, the table and JSON listings each returned all
  65,536 confirmed jail-and-address pairs. Fifteen addresses belonged to two
  jails.
- The daemon was killed after the kernel accepted 1,024 bans and SQLite had
  recorded 128 of their receipts. The next start preserved those 128 receipts and
  recovered all 5,001 bans with matching kernel entries and durable receipts.

Not run: the hosted CI on this tree, and a host reboot with 0.4.12 installed.

# fail2zig v0.4.11

Version 0.4.11 is a fix release. `history` works again after retention has
removed the first record, an endpoint and a configuration key that never did
anything are retired, and the documentation gains a troubleshooting guide, an FAQ
and uninstall steps. The state format is unchanged from 0.4.10. How bans are
detected and enforced is unchanged.

## Changes

- Start `history` at the oldest retained record. With no `--cursor`, `history`
  failed with `500 query source failed` once `history_retention` had removed the
  first record, about a day after a host's first ban on the default
  configuration. The stored history was intact; the query started from the wrong
  position. ([#131](https://github.com/ul0gic/fail2zig/issues/131))
- Answer 409 to an expired cursor. A cursor that points before the oldest
  retained record gets `cursor expired or observation changed; restart pagination
  without a cursor` instead of the 500. Run the command again without `--cursor`.
- Remove `/events`. The endpoint only ever answered `400 websocket not enabled`.
  It now answers 404.
- Deprecate `websocket_max_clients`. The key had no effect; it is accepted and
  ignored with a warning, and the fail2ban importer no longer writes it.
- Ship 13 release assets. `COPYING.date-profile` is no longer part of a release,
  and the installer removes a copy left by an earlier one.
- Add a [troubleshooting guide](docs/guides/troubleshooting.md), an
  [FAQ](docs/guides/faq.md), and installation sections on
  [uninstalling](docs/operations/installation.md#uninstalling),
  [rotating the daemon's log file](docs/operations/installation.md#daemon-log-file-and-rotation)
  and [SELinux and AppArmor](docs/operations/installation.md#selinux-and-apparmor).
- Complete the configuration manual with the twelve keys it lacked, including
  `timestamp` and the time zone keys, and document the `rule-test` flags
  `--journal-since` and `--journal-executable`.
- Correct the migration reference: `compatibility_pending` is what refuses an
  enabled jail; `compatibility_manifest` blocks nothing by itself.

The source tree was reorganised into one folder per subject and unused code was
removed. Neither changes behaviour.

## Upgrade and compatibility

A v0.4.10 state is already at schema 29 and is opened as it is: no upgrade step,
no backup, no extra time at the first start. Older states take the same steps as
for 0.4.10, described in the [upgrade guide](docs/guides/upgrading.md). v0.4.7
remains the minimum supported upgrade source.

Returning to v0.4.10 needs no backup, because both releases use schema 29:
reinstall the v0.4.10 executable and start it.

Remove `websocket_max_clients` from your configuration when convenient; until
then the daemon starts and logs a warning. Anything that probed `/events` for a
400 now gets a 404. A client that keeps a `history` cursor across long pauses
should treat 409 as "start again without a cursor".

## Known limitations

- A `history` cursor that points beyond the newest record still answers 500.
- In the plain `history` read each page is its own read. A read with no cursor
  recovers by itself when retention prunes between two pages; that recovery path
  is covered by code review and not by a test that forces the timing.
- A file `log_target` under `/var/log` does not work with the shipped unit until
  the unit is given `LogsDirectory=fail2zig`, as the installation guide now says.
- The limitations listed for v0.4.10 still apply.

## Verification scope

The full local suite passed. On the Debian 13 lab host, in disposable network
namespaces beside the installed service:

- The administrative suite passed, including the new case that prunes history
  through retention and then reads it with no cursor, pages through it and
  presents an expired cursor.
- The enforcing daemon cases passed, and the firewall suite passed on nftables,
  ipset and iptables.
- The release lifecycle passed with this version's executable on all three
  backends: a detected ban blocked TCP and its expiry restored it, and on nftables
  also manual ban and unban, overlapping ownership across a restart, an IPv6 ban
  and a daemon with metrics disabled.

An installed v0.4.9 service with sixteen jails and 5,000 bans was then upgraded
to this release with the installer under the shipped unit. It took the schema 29
step with its backup, started in 20 seconds with every ban in the kernel, applied
and lifted a manual ban, answered `history` with no cursor on a state whose
retained history begins at sequence 9,690, and restarted with all 5,000 bans
still in the kernel and no service restart counted.

The namespace suites ran on a build that preceded the last change to the plain
`history` reader; the upgrade run used the final code. Not run: an upgrade from
v0.4.10 itself, which needs no state change; a host reboot; and a prune forced
between two pages of one `history` read.

# fail2zig v0.4.10

Version 0.4.10 is a storage release. A log source resumes by itself after a wait
or a storage failure, `jails` and `status` agree and name the real cause, and the
state file no longer grows with every log line read. When the state file does
reach its capacity, new bans wait while installed bans stay enforced, expiry,
unban and cleanup keep working, and intake resumes by itself. How bans are
detected and enforced is unchanged.

## Changes

- Resume a source without a restart. After an ordinary wait, or a storage
  failure on a log that kept growing, the source reads on from where it stopped,
  keeps the time it first received the line and counts it once. In 0.4.9 the jail
  admitted no new bans until the daemon was restarted.
- Make `jails` agree with `status` after a restart. Both read the same clock.
- Report the real storage cause. A failure in the middle of a batch of records is
  reported as `StorageFull`, `Busy`, `StorageIo` or `ReadOnly` rather than
  `RestoreRequired`. An unhealthy jail's source error replaces `Cause: unknown`,
  and the source appears as a `Waiting:` or `Broken:` row in `status` and in its
  `sources` JSON array.
- Show used pages. `status` adds `Used pages: <used> of <pages> allocated`, JSON
  adds `state_file_used_pages`, and `/metrics` adds
  `fail2zig_state_file_used_pages`.
- Stop growing with log volume. The table that kept one row for every log line
  read is removed. A record is kept only while something needs it: the latest
  record of its source, the trigger of a live or unsettled ban, a record with a
  pending action, or a recidive record not yet consumed. Each admitted batch
  deletes the records before it, and a bounded pass deletes what time releases.
- Cap per-address memory. Escalation memory and retired retry rows hold at most
  65,536 rows each; at the cap the least recently written address without a live
  ban is forgotten and the eviction is logged. A ban never waits for a memory row.
  `bantime_increment_decay = 0` disables forgetting by time only.
- Budget the state file's pages. New work (log records, a manual `ban`, `banip`
  additions, `ignore add`, a new `reload`, migration activation) is admitted only
  while used pages plus the pages owed to admitted work fit in 262,144 pages
  (1 GiB). At that line sources show `waiting (StorageCapacity)` without pausing
  and the manual commands are rejected with `StorageCapacity`; `banip` applies its
  removals and keeps its additions pending. Under pressure the daemon gives up
  consumed history, evidence and escalation memory first, and counts and logs
  what it gave up. It starts on a file at capacity. SQLite's own limit is 16,384
  pages higher, so the file can reach 1 GiB plus 64 MiB on disk.
- Settle firewall evidence only from a fresh reading. Settling a pending removal
  from an older cached firewall reading could store evidence dated before the
  action it settles, and every later start then refused with `InvalidEffect`.
  The daemon now takes a new reading first and the store rejects such a write.
  `fail2zig repair-effect-evidence` checks a stopped state for that exact damage
  and, with `--apply`, returns those actions to pending after writing a private
  backup; the [upgrade guide](docs/guides/upgrading.md) has the steps.
- End each jail's ban at its own time. When two jails ban the same address, the
  shorter ban's bookkeeping ends at its own deadline while the longer ban stays
  in the firewall.
- Accept a removed jail added again with changed settings. Adding a jail back
  with a different `maxretry` or `bantime` while another jail still bans the same
  address no longer stops enforcement work. Removing a jail also deletes its
  source bookkeeping.
- Report a shared unban as applied. `unban --jail` on a ban that another jail
  also holds returns `applied` once that jail's hold is released, while the
  other jail's ban stays in the firewall. It returned `partial` (exit 4) before.
- Start an undated log at its end. A log whose lines carry no timestamp, with no
  saved position, is read from its end when the daemon first finds it, so old
  lines are not counted as new. A file that appears later under the same pattern
  is read from its beginning.
- Read quoted jail names. `[jails."my jail"]` and `[jails.'my jail']` name the
  jail by the text between the quotes; a double-quoted name that contains a
  backslash is refused.
- Correct the example configuration and the manual. The example's escalation
  now doubles each repeat ban (`bantime_increment_factor = 2`); `migrate status`
  shows its required `--backend`; `repair-source` documents exits 3 and 5 of its
  online form; the jail-name and `logpath` rules state what validation accepts;
  the migration continuity page states that cutover carries no log position.

## Upgrade and compatibility

The first start upgrades a state last written by v0.4.9 (schema 28) to schema
29 after writing `<state_file>.pre29-backup`; v0.4.8 and v0.4.7 states take
their earlier steps in the same start. The step copies, verifies and hashes the
whole state once, so the first start takes longer on a large file, and it needs
free disk of twice the file plus 32 MiB. It then drops the per-line table in the
schema transaction, so a state that 0.4.9 filled recovers those pages at once.

A start killed while the backup is being copied heals at the next start. A start
killed after the backup is renamed and before the step commits leaves a schema 28
state that the next start refuses with `SchemaBackupExists`; move the backup aside
without deleting it and start again, as the
[upgrade guide](docs/guides/upgrading.md) describes.

v0.4.9 and older refuse schema 29 with `UnsupportedSchema`. After the upgrade
the only way back to v0.4.9 is the `.pre29-backup` with the v0.4.9 binary;
everything written after it is lost. v0.4.7 remains the minimum supported
upgrade source.

`state_file_max_pages` and the `State file:` line now report SQLite's limit of
278,528 pages. Monitoring that compared `fail2zig_state_file_pages` with 262,144
should alert on `fail2zig_state_file_used_pages` instead. Scripts that run `ban`,
`ignore add` or `reload` should treat a `StorageCapacity` rejection as temporary.

## Known limitations

- New work waits before the file is physically full, by the pages owed to
  admitted work, and reopens 1,024 pages below the line.
- Under page pressure, history, evidence and escalation memory can be given up
  earlier than `history_retention` and the memory caps would keep them.
- A full filesystem, the WAL and temporary files are outside the page budget.
  The running daemon pauses with `StorageFull` and recovers when space returns;
  a start on a full filesystem still refuses.
- With the per-line table gone, a line counts twice if a defect or a manual edit
  moves a source position backwards. No supported path does this.
- A start killed between the backup rename and the schema commit needs the
  operator step above.
- In one lab run under sustained traffic with 750 live bans, log records stayed
  flat while used pages rose 14% (3,988 to 4,534), in ban history and its detail
  rows. Whether `history_retention` bounds that growth has not been established;
  the page budget applies either way.

## Verification scope

The full local suite passed. On the Debian 13 lab host, a v0.4.8 state with
sixteen jails and 5,000 bans was upgraded to v0.4.9 and then to this release
under the shipped unit: it started, enforced a new ban, showed its matched line,
removed it from both jails and restarted with every ban in the kernel. In
separate rootless runs on the same host, a full state held its bans at the
capacity line and resumed intake by itself, a 320 MiB v0.4.9 state upgraded and
recovered from a kill during the backup copy, and a jail removal interrupted by
a stop completed at the next start with 750 bans. Not run: a kill between the
backup rename and the schema commit, a host reboot, and a start on a full
filesystem.

# fail2zig v0.4.9

Version 0.4.9 is a hardening release. It shows the stored matched line for each
ban in `history` and `list` (#123), takes every path from the configuration in
the daemon, the administrative commands and the installer (#124), and lets
configurations with more than ten jails start under the shipped service unit. It also carries corrections across storage
maintenance, reload, jail removal, the admin socket and monitoring, found in a
full review of the daemon, with no change to how bans are detected, enforced or
stored.

## Changes

- Show what triggered a ban. `history --details` and `list --details` show the
  retained matched line for each event, wrapped onto continuation rows in the
  terminal and complete in JSON (#123). `history_max_matches` (default 10, global
  and per jail) sets how many lines are kept per address; 0 keeps none.
- Use the paths in your configuration everywhere (#124). Administrative commands
  and `migrate` use the configured `socket_path` when `--socket` is not given. A
  start refused because the service cannot write a configured directory now names
  the directory and the unit override that grants it, instead of a bare
  `ReadOnlyFileSystem`. The installer accepts a custom `state_file` and
  `socket_path`, applies its ownership and safety checks to the configured state,
  and when the unit does not yet grant those directories it prints the exact unit
  override to add before you start. The shipped unit stays sandboxed with
  `ProtectSystem=strict`; granting a directory is the administrator's override,
  and no fail2zig tool edits the unit.
- Start with many jails. The daemon raises its open-file soft limit to the hard
  limit the service grants, up to `native_fd_ceiling`, before it checks its
  startup plan. Under the shipped unit, 0.4.8 refused more than ten jails with
  `NativeFdAdmission`; the `native_fd_ceiling` default is now 8192, enough
  descriptors for 64 jails.
- Remove and disable large jails safely. Disabling or removing a jail releases
  its bans in bounded steps that resume after a restart, so a jail holding tens
  of thousands of bans no longer stops startup or reports done early.
- Take the SSH client address only from the connection's own field. An address
  inside a user name or other client-supplied text no longer selects who is
  banned.
- Keep ban details for administrators. `/api/bans` on the HTTP listener now
  returns 403, and ban lists, history and firewall inventory over the socket
  require uid 0 or the daemon's uid; `fail2zig` group members keep aggregate
  status and metrics.
- Show missing log sources in `status` (`Missing:` row, JSON
  `missing_sources`).
- Free DNS cache space when results expire, including across restarts, for
  custom rules that resolve host names.

## Upgrade and compatibility

The first start upgrades a state last written by v0.4.8 (schema 26) to schema
28 after writing `<state_file>.pre27-backup`; a v0.4.7 state takes the v0.4.8
step first. The schema 28 step adds columns with defaults and new tables only,
so its cost does not grow with the state. v0.4.7 remains the minimum supported
upgrade source. v0.4.8 and older binaries refuse schema 28 with
`UnsupportedSchema`; rollback restores the backup with the v0.4.8 binary.

Monitoring that read `/api/bans`, or group members who listed bans through the
socket, must use `fail2zig list` as root. Configurations that set
`native_fd_ceiling` keep their value.

## Known limitations

- Above about twenty jails the default `native_memory_ceiling_mb` (512) refuses
  startup with `NativeMemoryAdmission`; raise it for larger configurations.
- A file write refused near the database's size cap can be reported as
  `RestoreRequired` instead of `StorageFull`.

## Verification scope

The full local suite passed. On the Debian 13 lab host, a v0.4.8 state with
sixteen jails and 5,000 bans upgraded under the shipped unit with no override,
started, enforced a new ban, showed its matched line, removed it and restarted
with every ban in the kernel.

# fail2zig v0.4.8

Version 0.4.8 is the capacity, log-lifecycle and parity release, built on the
report of a production install whose PortSentry jail stalled at 2,048 bans
(#117, #118, #107). All jails now share one pool of 65,536 tracked addresses and
up to 65,536 live bans; a cold restart with 65,536 installed bans reaches
readiness in about six minutes on the lab host, a healthy stop takes one second
because installed rules stay in the kernel, and idle cost at that size is 12 % of
one core. It adds the configured ban list and ban origins asked for in #103, a
guard against banning your own host or SSH session, `repair-source` without a
stop, jail add and remove on `reload`, expiring ignore entries, per-jail
metrics, an audit line per change, JSON logs and `support-bundle`.

## Changes

- Share one tracking pool across all jails. 0.4.7 split a 4,096-entry pool
  evenly between jails and a banned address held its entry for its whole
  bantime, so a jail with `maxretry = 1` and `bantime = 1w` filled its share at
  2,048 bans, could no longer commit, and paused with `PendingRecordMismatch`
  when its log was rotated. The pool is now 65,536 tracked addresses and 65,536
  live bans daemon-wide, a live ban holds no tracking entry, a jail that does
  reach a limit shows `waiting (RetryCapacity)` in `jails` and resumes as room
  frees, and a rotation under `on_truncation = "restart"` no longer pauses the
  jail (#117).
- Tell a missing log apart from a truncated one. A log that is absent at start
  or deleted while the daemon runs shows `missing (FileNotFound)` in `jails`
  (JSON `source_missing`), with one warning in the daemon log; the source stays
  healthy, protection is not degraded, and reading resumes when the file
  appears. A deleted log that was read to its end is released after five quiet
  minutes with nothing lost. Truncation and replacement stay continuity-loss
  events under `on_truncation` (#118, #107).
- Add `banip`, in `[defaults]` and per jail: addresses and CIDRs the jail bans
  while they are listed, applied at start and on `reload`, lifted when removed.
  Every ban now carries one origin, `detection`, `manual` or `config`, shown by
  `list` (with `--origin` to filter), `history` and `firewall show`. `ban` on a
  detection ban extends it and marks it `manual`; `ban` and `unban` on a config
  ban are refused with `banned by config: edit banip` (#103).
- Give `banip` and `ignoreip` entries an optional duration
  (`"198.51.100.0/24 1d"`). The period starts when the entry is first applied
  and runs once; a reload or restart does not restart it; changing the duration
  or re-adding the entry starts a fresh one; an expired configured entry stays
  in the file, does nothing and is listed as `expired`. Runtime entries expire
  with `ignore add --for <duration>`, and `ignoretime` (`[defaults]` and per
  jail, unset or `0` permanent) sets the default life of an entry without a
  duration of its own (#103).
- Add `ignoreself` (default `true`): the host's own IPv4 and IPv6 addresses,
  loopback included, join every jail's effective ignore list with source
  `self`, read at start and at every reload. `ban` refuses, before it contacts
  the daemon, a loopback address, an address of this host or your SSH client
  address, or a `--scope net` network containing one, and names the address;
  `--force` overrides the guard.
- Count failures from zero after a manual `unban`, as fail2ban does. The
  address is banned again at `maxretry`; its escalation memory is kept.
- Run `repair-source` through the daemon's socket while it is running, with the
  same token, refusals and durable outcome as the offline form, so
  acknowledging a loss under `on_truncation = "refuse"` no longer withdraws any
  jail's rules. The offline form stays for a daemon that cannot start.
- Add and remove jails on `reload`. An added enabled jail starts in the same
  reload; a removed jail's bans are lifted and its elements removed last, after
  every other change has committed, one daemon log line names it and the count,
  and its history is kept. One invalid jail rejects the whole reload with a
  message naming it and leaves every running jail unchanged.
- Make room in a full tracking pool by retiring the oldest idle tracked address
  in the same commit; live bans are never evicted. Escalation history resets to
  the base `bantime` when the last ban ended more than `bantime_increment_decay`
  ago (default 30 days, measured from the ban's end, `0` disables).
- Commit admitted records in groups with one fsync, acknowledged only after the
  fsync returns, and install pending bans in batches on nftables, ipset and
  iptables. Ingest through one file source went from 5 to 79 records per second
  on the lab host with bans enforced inside the burst, and `kill -9` mid-burst
  lost or re-read no acknowledged record.
- Confirm nftables installs by the kernel's acknowledgement of each batch and
  detect drift from nf_tables change events, with a full audit of the owned set
  every 60 seconds instead of a readback after every mutation. At 65,536
  installed bans idle cost fell from 21 % to 12 % of one core; with 20,000 bans
  the daemon spends 3.5 % of one core, 2.1 s of it per audit. A foreign element
  in the owned set degrades protection and keeps auditing until the set is
  clean, then recovers.
- Leave installed rules in place at a healthy stop; every element carries its
  kernel timeout, so a stop at 65,536 bans takes about one second instead of
  being killed by the unit's timeout, and a restart reinstalls live bans in
  batches (readiness in 373 s at 65,536 bans on the lab host, hours before).
  `fail2zig firewall withdraw` removes every realized rule and holds
  enforcement off until the next start; `status` then reports
  `DEGRADED (FirewallWithdrawn)`.
- Raise the state-file ceiling from 256 MiB to 1 GiB and raise the SQLite page
  cache to 32 MiB; `status` shows the file's size and page use against the
  ceiling and the tracking pool against its limits.
- Expose per-jail metrics (`fail2zig_jail_bans_active`,
  `fail2zig_jail_bans_total`, `fail2zig_jail_failures_counted_total`,
  `fail2zig_jail_ignored_detections_total`, `fail2zig_jail_source_state`,
  `fail2zig_jail_pool_evictions_total`) and daemon-wide
  `fail2zig_state_file_bytes` and `fail2zig_state_file_pages`. Write one audit
  line per `ban`, `unban`, `ignore add`, `ignore remove`, `reload`, `jail
  pause`, `history reset` and online `repair-source`, with the target, the
  peer UID and the outcome. Add `log_format = "json"` (restart-only) for one
  JSON object per daemon log line.
- Add `fail2zig support-bundle`: one redacted JSON file for a bug report with
  versions, status, jails, stats, loss events, the effective configuration and
  its SHA-256, state-file page and per-table sizes, kernel readback counts,
  memory, host basics and the last warnings and errors from the daemon log;
  addresses are hashed unless `--include-addresses` is given.
- Give every command a help page (`fail2zig help <command>` or
  `<command> --help`, the offline tools included); `fail2zig <typo>` exits 2
  with a suggestion, and `help <typo>` exits 2 and points to `fail2zig help`; the daemon's `--help` and the
  client's `help` list the same commands. `ban --duration` accepts the
  configuration's duration syntax as well as seconds. `jails` help documents
  the source-health words.
- Print admin refusals that are not outcome objects on standard error; an
  `ignore add --unban` lifts the ban from `list` at once and reports a disabled
  or paused jail; `support-bundle` runs as root and reports journalctl's own
  reason when the journal cannot be read.
- Add `docs/security/threat-model.md`: assets, trust boundaries, each threat
  with its severity, control and the invariant or decision record behind it.

## Upgrade and compatibility

The first start upgrades a state last written by v0.4.7 (schema 25) to schema
26, which adds ban origins (every existing ban gets `detection`), ignore-entry
deadlines and the table of timed configuration entries, after writing
`<state_file>.pre26-backup`; the backup needs free space of twice the database
size plus 32 MiB and the daemon refuses to start if that file already exists.
The upgrade is one transaction and its schema steps do not scan populated
tables, so its cost does not grow with the state; it was proven on a 65,536-ban
state. v0.4.7 is the only supported upgrade source: states last written by
v0.4.6 or earlier are not an upgrade path and go through v0.4.7 first. v0.4.7
and older binaries refuse schema 26 with `UnsupportedSchema`; rollback restores
the backup with the v0.4.7 binary. The first start also rekeys saved detection
generations once, since the per-jail subject share no longer exists, and logs
that it did.

The default `native_memory_ceiling_mb` is now 512 (the plan for 65,536 live bans
is about 337 MiB with two enforcing jails); a configuration that sets 256
explicitly must raise it or the daemon refuses with `NativeMemoryAdmission`. A
healthy stop now leaves installed rules in the kernel; run `firewall withdraw`
before stopping when the table must be empty. Ban deadlines, source
checkpoints, SQLite WAL/FULL durability and firewall ownership are unchanged;
nftables, iptables and ipset remain supported. Existing plain columns and JSON
keys keep their meaning; `list`, `history` and `firewall show` add `origin`,
`ignore list` adds `expires`, `jails` adds `source_missing`, and `status` adds
the state-file and tracking-pool fields.

## Known limitations

- `status` does not yet list a missing log file; `jails` and the
  `fail2zig_jail_source_state` metric do.
- The state file never shrinks; freed pages are reused inside it, and a file
  past 1 GiB is refused at start.
- The per-ban footprint did not shrink in this release (about 6 to 7 KiB of
  state per live ban); 65,536 live bans plus a day of history fit under the
  ceiling with headroom.
- The full-pool eviction path was not exercised end to end at the gate; the
  65,536-address fill ran past its time budget. The mechanism is proven on the
  component rig only.
- Large curated lists are not a job for bans (each ban is tracked, owned and
  audited); a native list loader is under design in discussion #120.
- Drift detection by events is nftables-only; ipset and iptables keep their
  readback cadence.

## Verification scope

One campaign on `f2z-target` (Debian 13, kernel 6.12, nftables, PortSentry
2.0.7; 8 vCPU and 16 GiB for the large-state runs) covered: the schema 26
upgrade of a 2,040-ban and a 65,536-ban v0.4.7 state; a 65,536-ban cold restart,
idle and stop; a 60-second PortSentry burst against the pre-change binary with
`kill -9` mid-burst; readback at 20,000 elements; the retry behaviors (re-ban
after unban, decay); `banip`, origins and timed entries; `ignoreself` and the
lockout guard over SSH; online `repair-source`; jail add and remove on reload
with kernel readback; `nft flush set` recovery; a rejected reload; the metrics,
audit lines and JSON log format; and the missing, truncated and replaced log
cases. The firewall and daemon suites ran on the development host. Cross-builds
for the other targets do not imply live-kernel qualification there.

The five static Linux targets remain x86_64, aarch64, ARMv7 hard float, MIPS32r2
big endian and MIPS32r2 little endian. Verify downloads against `SHA256SUMS`.

# fail2zig v0.4.7

Version 0.4.7 is a stabilization release built on the reports from a production
install at 2,000 bans: idle CPU at that size falls from about 56 % of one vCPU to
under 3 %, a stop that took 49 seconds takes one, file sources that lose data on
a reboot can resume under an operator-chosen policy, `ignoreip` edits apply with
a reload, and per-jail exclusions can be managed at runtime. It addresses #98,
#99 and #103, and qualifies PortSentry stealth and UDP detection from #75.

## Changes

- Reduce the daemon's steady-state cost with many installed bans. The jail view
  is published only when it changes, effect owners are confirmed by key lookup
  instead of a scan of every live effect, and the journal source waits one
  second after an empty poll instead of spawning `journalctl` seven times a
  second. Measured on a one-vCPU Debian 13 host with 2,000 nftables bans: mean
  idle CPU 2.61 %, maximum 6.0 % in a five-minute window.
- Withdraw realized rules in batches at a healthy stop. With 2,000 bans the stop
  takes about one second in 32 turns instead of 49 seconds in 2,000.
- Add the `on_truncation` jail key for file sources: `refuse` (the default,
  today's behavior) pauses the source until `fail2zig repair-source` acknowledges
  the loss, while the daemon keeps running and other jails enforce; `restart`
  resumes at the new start of the file and records a durable continuity-loss
  event. `fail2zig status` lists paused sources and retained loss events. The
  same policy and the same command also cover a log deleted and recreated by
  its writer (PortSentry recreates its history file at every start): the
  source resumes at the start of the new file and records a `replaced` loss
  event; under `refuse` the printed `repair-source` command acknowledges it.
  A log recreated while the daemon runs is read without loss, and the old,
  unlinked file retires instead of counting against the source limit.
- Apply literal `ignoreip` edits through `fail2zig reload` without a restart
  refusal, and start on the existing state after a jail is added or enabled.
  The share of the subject budget each jail receives changes with the jail
  count and was part of every jail's saved identity, so adding a jail was
  refused with `RetryGenerationMismatch` until the state was recreated. Saved
  detection generations are rekeyed once at the first start so neither the
  ignore list nor that share forms part of their identity.
- Add `fail2zig ignore add`, `ignore remove` and `ignore list`. Runtime entries
  are stored in the state database, survive restart and reload, and merge with
  the configured `ignoreip`. An existing ban stays until its deadline unless
  `--unban` is given; the output names the ban and the command that lifts it.
  Each jail holds at most 128 entries, configuration and runtime combined.
- Qualify PortSentry 2.0.7 `--stealth -m pcap` detection for TCP SYN, FIN, NULL
  and XMAS scans and for UDP, in addition to `--connect`, each through ban,
  blocking while banned and expiry.
- Clean up committed receipts continuously. The cleanup walk no longer stops at
  the first receipt still held by a live ban: held receipts are set aside and
  deleted once their ban and retry window end, and everything behind them is
  cleaned in order. An install with long or permanent bans previously retained
  every receipt behind the oldest live ban until the 256 MiB state cap paused
  ingestion (#104). With 2,000 bans expiring, receipts fell to the held set
  within seconds on the lab host.
- Never dispatch a ban whose lease has already ended. A kernel element that
  timed out moments before the daemon processed the same deadline was re-sent
  with a deadline in the past, refused by nftables, and treated as backend
  uncertainty, which paused ingestion under short ban times with re-bans. Such
  an owner now goes to the expiry path instead.
- Read the nftables set back as one coherent netlink observation and retry an
  interrupted dump instead of trusting a partial one. `stats` reports the retries.
- Document the 256 MiB state-file cap and the pause-and-recover behavior when a
  commit finds the file full, and the `history_retention` and
  `history_max_matches` keys.
- Fix an applied `ignoreip` reload leaving every `ban`, `unban` and `ignore`
  command refused with a stale revision until restart, and list the `ignore`
  commands in `--help`.

## Upgrade and compatibility

The first start upgrades a state last written by v0.4.6 (schema 24) to schema 25
in place after writing `<state_file>.pre25-backup`; the upgrade needs free space
of twice the database size plus 32 MiB and resumes if interrupted. v0.4.6 is the
only supported upgrade source: states last written by older releases are not an
upgrade path, and v0.4.6 and older binaries refuse schema 25 state. Rollback
restores the backup with the v0.4.6 binary; the installation guide has the steps.

Ban deadlines, source checkpoints, SQLite WAL/FULL durability and firewall
ownership are unchanged. nftables, iptables and ipset remain supported. Existing
plain columns and JSON keys keep their meaning; `status` adds `paused_sources` and
a `sources` array, and the `ignore` commands add their own fields. Entries in a
custom-rule jail (`rule_files`) stay in its `ignore_file`; the runtime commands
refuse such a jail and name the file.

## Known limitations

- The state file is capped at 256 MiB. When a commit finds it full, ingestion
  pauses and retries while rules already in the kernel stay enforced; the file
  does not shrink, and cleanup frees pages only inside it. A receipt whose ban is
  permanent is kept for as long as that decision exists.
- A stopped daemon leaves its empty reserved nftables table. A second fail2zig
  installation on the same host refuses to start with `ForeignState` until that
  table is deleted; an in-place upgrade is unaffected.
- At 2,000 bans one status sample in 300 can report protection knowledge about
  five seconds old during idle. Stale status is not confirmation of current
  kernel protection.
- `list` can show a ban for a few seconds after `ignore add --unban` lifted it,
  until the next readback.
- Admin refusals are still printed as text on standard output in non-JSON modes.

## Verification scope

One campaign on a one-vCPU Debian 13 x86_64 host with the nftables backend
covered: the ignore commands end to end, including a 128-entry bound and a
v0.4.6-state upgrade; a 2,000-ban session for idle cost, stale knowledge, bans
under a running dump and the batched stop; the kernel-gated effect-runtime suite
on nftables, ipset and iptables; a 400-ban restart with a 600-second hold; a
sustained-load run at three records per second; a reboot with PortSentry history
truncation; and PortSentry connect, stealth and UDP detection. Component, fuzz and
release-local suites ran on the development host. Cross-builds for the other
targets do not imply live-kernel qualification there.

The five static Linux targets remain x86_64, aarch64, ARMv7 hard float, MIPS32r2
big endian and MIPS32r2 little endian. Verify downloads against `SHA256SUMS`.
