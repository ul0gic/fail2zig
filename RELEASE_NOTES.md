# fail2zig v0.5.6

**You can now extend bans to ports published by Docker, Swarm and Podman.**
On an nftables host, set `protect_published_ports = true` under `[global]`,
restart fail2zig and check `fail2zig status`. Look for
`Covers: this host and its published ports`.

The setting is off by default. It also covers manual destination NAT
port forwards. A connection to a container's own address can still get
through. Your jail still needs a readable log that identifies the client.
Check proxy trust settings before enabling bans. The
[container guide](https://github.com/ul0gic/fail2zig/blob/v0.5.6/docs/guides/container-hosts.md)
includes checks for Nginx Proxy Manager.

## Before you upgrade

You can upgrade directly from 0.5.0 or later. From 0.4.14, install and
start 0.5.5 first. Before returning to 0.5.5 or earlier, remove the new
setting, restart 0.5.6 and verify host-only coverage. See the
[upgrade guide](https://github.com/ul0gic/fail2zig/blob/v0.5.6/docs/guides/upgrading.md)
for earlier releases and rollback steps.

## Filters and commands

- Web access filters match the request path and ignore the query string.
  Mail and ProFTPD filters skip more temporary errors. MariaDB failed
  logins with single-digit hours now count.
- `list --sort` handles all 16,384 active bans. `list` refuses incomplete
  pages, including those from daemons older than 0.5.0.
- Slow storage queries no longer hold up status and health checks.
  Detection and new bans still depend on storage. Queries that read
  storage run one at a time. A pending storage query's socket closes
  after 30 seconds without a reply.

## Changes for scripts

- `status` reports unknown history as `null` in `retention_held_s` and
  `records_since_us`. In log-only mode, `promotions_waiting` is `null`.
- An oversized `ignore list` can return 413 instead of 500.
- Raw socket commands 1, 2, 3 and 5 now return 400 `bad command`.
  The CLI stopped using those messages in 0.4.8. Its `ban`, `unban`,
  `list` and `reload` commands still work.

Use `fail2zig --output json` in scripts that need structured replies.

# fail2zig v0.5.5

**Before upgrading, check scripts that read `jails`, `list` or `ignore add`.**
These commands use JSON reply schema 2. Ban counts and confirmations can
be `null` when fail2zig cannot verify enforcement. Readers that require
a number or a Boolean can fail during a firewall outage.

Two bans on the same address in one jail can share a firewall entry.
`fail2zig list` now returns both ban IDs even when they fall on separate
pages. A jail that finishes retiring between pages no longer causes the
list to skip bans in other jails. [#151](https://github.com/ul0gic/fail2zig/issues/151)

If a firewall read fails, `status` keeps the last known kernel count and
marks it stale. Until a fresh read succeeds, `jails` shows `-` for an
enforcing jail whose count is unknown. A zero means the jail has no
confirmed bans. [#152](https://github.com/ul0gic/fail2zig/issues/152)

Upgrading from v0.5.4 requires no configuration or database changes.
For earlier releases, follow the [upgrade guide](https://github.com/ul0gic/fail2zig/blob/v0.5.5/docs/guides/upgrading.md).

## What changes for scripts

- Compare `daemon.admin_schemas` from `fail2zig version --output json`
  with `admin_schemas` from the new executable's `upgrade-check --output json`.
  A supported command missing from the map uses schema 1. Releases through
  v0.5.4 omit the map.
- Allow `null` for `active_bans` in `jails`, `confirmed` and `enforced`
  in `list`, and `confirmed` on related bans in `ignore add`. Treat it as
  unknown. Both `jails` and `list` still return arrays.
- Prometheus omits the `fail2zig_jail_bans_active` sample for each
  enforcing jail whose count is unknown.
- `list` shows imports without a jail first, then groups bans by jail
  name. Use `list --sort` for numeric address order across jails.
  Socket clients that saved a `scopes` cursor from an earlier version
  receive code 409 and must restart the query without a cursor.

## Other fixes

- During a large upgrade from v0.4.14, systemd could stop the daemon
  while it was clearing expired bans. Each batch of expired bans saved
  to the database now counts as startup progress. The timeout for a
  stalled startup stays the same. [#150](https://github.com/ul0gic/fail2zig/issues/150)
- On nftables, replacing an entry can change its timeout while leaving
  the address in place. The daemon repairs a shortened or extended
  deadline when the difference exceeds the time needed to observe the
  entry plus one second for rounding.
- A custom rule that captures both client and server addresses can
  match a client when the server is `127.0.0.1`. Only the subject must
  be eligible for a ban. A malformed IP address or hostname in another
  capture still rejects the record as `invalid_record`.

# fail2zig v0.5.4

If a log needs repair, the command printed by fail2zig now includes the
absolute path to a nondefault configuration file. If you repeat a completed
repair while the daemon is recovering, it returns the recorded result
without applying the repair twice.

Upgrading from v0.5.3 requires no configuration or database changes.
For earlier versions, follow the [upgrade guide](https://github.com/ul0gic/fail2zig/blob/v0.5.4/docs/guides/upgrading.md).

## Other fixes

- `upgrade-check` reports the database schema separately from the report
  format. The database does not record which version wrote it, so
  `state.written_by` is now `null`.
- HTTP read deadlines and connection admission use elapsed time, so
  adjusting the system clock no longer changes those limits.
- Polling firewall checks start earlier to allow time for inspection.
  The age limit for reporting stale results stays the same.
- If retention removes the history entry a cursor points to, requesting
  the next page returns a conflict instead of silently ending the results.
  Run the history query again to start a new read.

# fail2zig v0.5.3

This maintenance release removes unused platform code from the Linux
system call wrappers. The [proof index](https://github.com/ul0gic/fail2zig/blob/v0.5.3/tests/proofs/index.yaml) and
[control register](https://github.com/ul0gic/fail2zig/blob/v0.5.3/docs/security/control-register.md) now distinguish
the threats each control addresses from what its tests observed.

Upgrading from v0.5.2 requires no configuration or database changes.
For earlier versions, follow the [upgrade guide](https://github.com/ul0gic/fail2zig/blob/v0.5.3/docs/guides/upgrading.md).

Both Linux targets built successfully. All 37 contract cases passed on
x86_64. The Linux cleanup also passed 31 focused checks and 17 installed
qualification cases. The full 831-case results remain those of v0.5.2.
AArch64 verification was limited to static checks.

# fail2zig v0.5.2

Version 0.5.2 fixes two ways protection could get out of step with your
configuration. Log processing could stop when the tracking pool filled,
and a firewall entry could outlive the last enforcing jail that owned it.

## Before you upgrade

- Keep a coherent offline backup of the database and its WAL/SHM files,
  the old executable and the configuration. Check free space before the
  first start. Follow the [upgrade guide](docs/guides/upgrading.md) for
  the preflight checks, installation and rollback.
- From v0.5.0 or v0.5.1, the database stays at schema 30. First start can
  add two indexes over at most 16,384 partial counts. The read-only
  `upgrade-check` cannot tell whether they will fit. If startup reports
  `StorageCapacity` or `StorageFull`, follow the
  [space recovery steps](docs/guides/upgrading.md#starting-from-050-or-051).
- From v0.4.14, first start converts schema 29 and writes a verified backup.
  Existing bans from the retired internal jail follow the same
  [deadline rules](docs/guides/upgrading.md) as other carried bans.
  For older state, upgrade to v0.4.14 first.
- Check that 1 to 64 jails are enabled. Disable any jail using the retired
  `recidive` filter and review which services the remaining jails cover.
  The strike ladder handles repeat offenders across jails.
- If you use the iptables backend, check for both `iptables-restore` and
  `ip6tables-restore` in `/usr/sbin`, even on a single-family network.

## Changes

- At tracking capacity a new address replaces the oldest partial count.
  A full active ban pool still makes a record wait. A restart preserves its
  original receipt time, so the record can expire while it waits.
- A new ban clears partial counts for the addresses it covers in every jail.
  A log-only decision clears only its own jail's count.
- Removing a jail can finish after reload returns. Startup verifies any
  unfinished withdrawals and keeps bans still claimed by another jail.
  Even a log-only configuration can need firewall access to finish that work.
- If a client reports `Outcome unknown`, check the audit using the printed
  request ID and inspect current state before repeating the change.

See the [changelog](CHANGELOG.md) for the changes to migration, rule testing,
exports and client replies.

## Known limitations

- Startup can repair older partial counts only where the saved state still
  shows which bans covered them.
- Retiring many placements can take time. If the daemon cannot verify the
  outstanding firewall changes, startup can stop with the work saved for
  the next attempt.

## Verification scope

Before merge, the x86_64 candidate passed all 37 contract cases and all
831 cases in the [installed proof suite](docs/security/control-register.md).
The same executable passed upgrades from v0.4.14 with default and custom
paths, and from v0.5.0 and v0.5.1. Rerunning the installer recovered a
[partial installation](docs/operations/installation.md) from v0.5.1.

The AArch64 build passed static checks. We did not run it on an AArch64
host. The [release workflow](docs/operations/releases.md) builds both
downloads and runs the contract suite on its x86_64 executable.

# fail2zig v0.5.1

Version 0.5.1 fixes two defects in v0.5.0. A migration cutover compares the
stopped fail2ban database with its plan before it stages anything, and the
daemon refuses an inconsistent stored ban record where it used to leave it out
of a reply. The state format is unchanged from v0.5.0. Every change is
described in the [changelog](CHANGELOG.md).

## Changes

- Compare the stopped fail2ban database with the plan before a cutover stages
  anything. On v0.5.0, a ban that fail2ban placed or removed between the
  snapshot and its shutdown was not in the import, and a resumed cutover staged
  the earlier copy. When the two differ, cutover now stages nothing and asks
  for a new plan. ([#143](https://github.com/ul0gic/fail2zig/issues/143))
- Refuse an inconsistent ban record when it is read. `activity offenders` and
  `activity candidates` left out a stored record whose strike count and end
  reason contradicted each other. The command now fails and leaves the record
  as it is. A record with an unknown end reason is refused in the same way.
  ([#144](https://github.com/ul0gic/fail2zig/issues/144))
- Say in the migration guide when the destination daemon must run: an import
  that carries permanent bans needs fail2zig running, so cutover can check
  standing capacity before it asks you to stop fail2ban.

## Upgrade and compatibility

From v0.5.0, install the new executable and restart the daemon. Both releases
use schema 30: there is no upgrade step, no backup and no extra time at the
first start.

From v0.4.14, the upgrade is the one described for v0.5.0. Run
`fail2zig upgrade-check` with the new executable first and follow the
[upgrade guide](docs/guides/upgrading.md). For an older state, install and
start v0.4.14 first.

If you are migrating from fail2ban with v0.5.0 and a cutover is unfinished,
install v0.5.1, take a fresh snapshot of the stopped fail2ban database, plan
again and start a new cutover.

To return to v0.5.0, stop the daemon, reinstall the v0.5.0 executable and start
it. No backup is needed.

## Known limitations

- The limitations listed for v0.5.0 still apply.

## Verification scope

The contract tests for the command line, configuration, daemon lifecycle and
operations run in CI against the x86_64 executable, and the release workflow
runs them against the bytes it publishes before it creates the release.

The control proofs in the
[control register](docs/security/control-register.md) ran on a Debian 13
x86_64 lab host on 2026-12-11, against a build of this release made during its
development: 828 cases across 123 scripts passed. They include the two fixes
above (CTL-078 and CTL-061).

The AArch64 executable is cross-built and statically checked. It is not run.

The upgrade from v0.4.14 ran on the Debian 13 x86_64 lab host on 2026-12-12
with an x86_64 build of this release, once with the default paths and once with
paths set through a systemd override. In both runs every kind of record (active
and standing bans with their deadlines, configured bans, history with matched
lines, ignore entries, jail states, source positions and kernel scopes) was
carried across the upgrade and a restart, pending failures carried over, and a
new ban and unban reached the kernel. The upgrade from v0.5.0 was not
rehearsed; the two releases use the same state format.

# fail2zig v0.5.0

Version 0.5.0 changes how bans are held. A temporary ban is an active ban with
a deadline of at most seven days. A permanent ban is a standing ban, held in
kernel sets outside the pool that temporary bans use. Detection bans follow one
fixed ladder, and the release adds blocklists, `lookup`, ban analytics and a
check to run before upgrading. The state format changes to schema 30. Every
change is described in the [changelog](CHANGELOG.md).

## Changes

- Place detection bans by a fixed strike ladder: 1 hour, 1 day, 7 days, then a
  standing ban. Strikes are counted for an address across jails and lapse 30
  days after the previous detection ban ends.
- Hold permanent bans as standing bans in kernel sets, with their own limit of
  1,048,576 entries by default (`standing_ceiling`). `ban --permanent`,
  `promote`, `release` and `standing` manage them.
- Limit a temporary ban to seven days and the active pool to 16,384 bans.
- Load a file of addresses and networks as a named standing list with
  `blocklist load`, and replace it with a new edition without a gap for the
  entries both editions hold.
- Show every ban covering one address with `lookup <address>`.
- Show bans placed over four windows, by jail, with the change against the span
  before and the time from decision to kernel, with `activity`. Show matched
  failures per jail in `jails`.
- Write closed ban records as JSON Lines with `export`, and keep them for 90
  days by default instead of one.
- State what may change in JSON output between releases: keys are added
  without a new `schema_version`, and removed or changed only with one.

## Upgrade and compatibility

This release converts the state from schema 29 to schema 30 at its first
start. Follow the [upgrade guide](docs/guides/upgrading.md); in short:

- Upgrade from v0.4.14. For an older state, install and start v0.4.14 first.
- Run `sudo ./fail2zig upgrade-check --config /etc/fail2zig/config.toml` with
  the new executable before you install it. The installer runs it too.
- A state with more than 16,384 temporary bans is refused before anything is
  changed. Unban the number reported, or let them expire, and check again.
- On the iptables backend, permanent bans need ipset installed.
- The first start writes `<state_file>.pre30-backup` and needs free disk space
  of twice the database size plus 32 MiB.

What changes for a running configuration:

- `bantime` and the `bantime_increment_*` settings are ignored. Every detection
  ban follows the ladder. Start, `--test-config` and `upgrade-check` name each
  ignored setting.
- A jail that read the internal repeat-offender feed is ignored. If it was the
  only enabled jail, enable a file or journal jail before upgrading.
- Permanent bans become standing bans. A deadline more than seven days away is
  reduced to seven days from the upgrade. Each carried detection ban counts as
  strike one, and earlier escalation counts are discarded.
- `list` shows active bans only. A script that read permanent bans from `list`
  reads them from `standing`. In `list --output json`, `strike` replaces
  `ban_count`.

To return to v0.4.14, stop the daemon, restore the `.pre30-backup` or your own
offline backup together with the v0.4.14 executable and configuration, and
start it. v0.4.14 cannot open a schema 30 state.

## Known limitations

- On the iptables backend, an upgrade that carries permanent bans refills the
  active rule chain after it publishes the standing bans. Temporary rules are
  absent during the refill.
- When standing protection is full or unavailable at a fourth strike, the
  address gets another seven-day active ban, and `list --output json` gives
  the reason as `held`.
- `activity` counts by the clock hour, does not time standing bans, and names
  at most 128 jails. Failures in `jails` start at zero when the daemon starts;
  no failure history is kept.
- The limitations listed for v0.4.13 still apply.

## Verification scope

The contract tests for the command line, configuration, daemon lifecycle and
operations run in CI against the x86_64 executable, and the release workflow
runs them against the bytes it publishes before it creates the release.

The startup and memory figures in the changelog were measured on a Debian 13
x86_64 lab host on 2026-12-08, with builds of this release made during its
development: three starts on a state with 16,384 active bans, and the idle
daemon with and without 1,048,576 standing entries.

The AArch64 executable is cross-built and statically checked. It is not run.

The upgrade from v0.4.14 ran on the Debian 13 x86_64 lab host on 2026-12-10
with an x86_64 build of this release, once with the default paths and once with
paths set through a systemd override. In both runs every kind of record (active
and standing bans with their deadlines, configured bans, history with matched
lines, ignore entries, jail states, source positions and kernel scopes) was
carried across the upgrade and a restart, pending failures carried over, and a
new ban and unban reached the kernel. A v0.4.14 state with 49,152 permanent and
16,368 temporary bans upgraded on the same host and was ready in 96 seconds.

# fail2zig v0.4.14

Version 0.4.14 lowers the daemon's memory and CPU use, fixes a recidive jail
that missed bans when matched lines were not kept, and lets a custom rule read a
JSON record of up to 16 fields. The state format is unchanged from 0.4.10. Every
change is described in the [changelog](CHANGELOG.md).

## Changes

- Count a ban for recidive when matched lines are not kept. With
  `history_max_matches = 0`, a ban confirmed by another jail was not counted as
  an attempt, so recidive never banned the repeat offender. The source jail's
  own ban was still enforced.
- Allow 16 fields in a JSON rule record. The limit was eight.
  ([#75](https://github.com/ul0gic/fail2zig/discussions/75))
- Use less memory. On the lab host with 5,000 bans, resident memory at the start
  of a two-minute run was 104,732 KiB instead of 141,120 KiB with v0.4.13.
- Do less work for each ban. A single nftables ban is confirmed by the kernel's
  acknowledgement, as a batch already was, and the worker acts on a stored
  detection without waiting for its next timer. Over the same run, at five
  detections a second, the daemon used 26.9 seconds of CPU instead of 32.9.
- Reserve less memory for a `list` page: working memory for one jail's
  configured bans at a time, not every jail's.
- Name flags that exist in the `list` size errors: `--jail` and `--origin`.
- Decode kernel replies without relying on buffer alignment. A debug build
  could stop at start while it probed the firewall; no release build was seen to
  fail.

## Upgrade and compatibility

No store schema step was added in this release. A state from v0.4.10 to v0.4.13
is at schema 29 and is opened as it is: no upgrade step, no backup and no extra
time at the first start. Older states take the steps in the
[upgrade guide](docs/guides/upgrading.md). v0.4.7 remains the minimum supported
upgrade source.

To return to v0.4.13, v0.4.12, v0.4.11 or v0.4.10, stop the daemon, reinstall
the older executable and start it. All five releases use schema 29, so no backup
is needed.

## Known limitations

- The limitations listed for v0.4.13 still apply.

## Verification scope

The contract tests for the command line, configuration, daemon lifecycle and
operations run in CI against the x86_64 executable, and the release workflow
runs them against the bytes it publishes before it creates the release.

Eight control proofs that cover the changed code (CTL-001, CTL-009, CTL-022,
CTL-025, CTL-063, CTL-065, CTL-099 and CTL-110 in the
[control register](docs/security/control-register.md)) passed on a Debian 13
x86_64 lab host on 2026-12-05 and 2026-12-06, against builds of this release
made during its development.

The memory and CPU figures are one two-minute run each on that host, on a state
with 5,000 bans, with diagnostic builds of v0.4.13 and of this release.

The AArch64 executable is cross-built and statically checked. It is not run.

The upgrade from v0.4.13 ran on the Debian 13 x86_64 lab host on 2026-12-06
with an x86_64 build of this release, once with the default paths and once with
paths set through a systemd override. In both runs every kind of record (live
and configured bans, history with matched lines, ignore entries, jail states,
source positions and kernel scopes) was unchanged across the upgrade and a
restart, pending failures carried over, and a new ban and unban reached the
kernel.

# fail2zig v0.4.13

Version 0.4.13 fixes the problems a threat model review of 0.4.12 found, and
publishes the model in [docs/security/](docs/security/threat-model.md) with each
control, what you see when it acts and how it is proven. One long log line or a
host name that never resolves no longer stops a jail, eleven built-in filters
read the address only from the service's own field, and a slow administrative
command no longer stalls the daemon. Migration, the installer, the client and
the support bundle check what they rely on before they act. The state format is
unchanged from 0.4.10. Some inputs that 0.4.12 accepted are now refused; read
[Upgrade and compatibility](#upgrade-and-compatibility) before upgrading. Every
change is described in the [changelog](CHANGELOG.md).

## Changes

- Skip a log line over 2,048 bytes. Such a line paused its source until an
  operator repaired it, so one web request with a long path could stop a web
  jail. It is now skipped without matching, counted per source in
  `oversized_rejections` and named in a warning.
- End a failed host-name lookup at once. A custom rule whose subject is a host
  name held its jail until the resolver answered, with no deadline; the line now
  produces no ban and the failure is remembered for 300 seconds. An allowlist
  host name whose answer can never be used leaves the line without a ban, and a
  jail that waits on the resolver shows `waiting (DnsUnresolved: <cause>, held
  <age>)` in `status` and `jails`.
- Take the address only from the service's own field in `apache-auth`,
  `apache-overflows`, `courier`, `dovecot`, `mysqld-auth`, `named-refused`,
  `nginx-http-auth`, `nginx-limit-req`, `postfix`, `proftpd` and `vsftpd`. An
  address written into a user name, request path or referrer is no longer taken
  as the peer. `apache-auth` also counts Apache 2.4's default-format failures
  (AH01617, AH01618, AH01792 and AH01794).
- Refuse a watched log that is a symbolic link, or that any user can write. Its
  source pauses with `LogPathSymlink` or `LogPathWritableByOthers` and other jails
  keep enforcing.
- Keep a jail whose glob matches more than 8 files reading. It reads 8 at a time,
  lists the rest under `Limited:` in `status`, and a file that has been quiet for
  5 minutes gives its place to one that waits. A rename-rotated copy keeps its
  saved position instead of being read again from the start.
- Read a log created again on the same inode from the start under
  `on_truncation = "restart"`, and stop offering a `repair-source` command that
  cannot apply to a `prefix_changed` source.
- Accept a `journalctl` run that exits 0 and writes to stderr; the exit status
  decides.
- Exclude this host's addresses in custom-rule jails too, read them again at
  every reload, and retry a failed read at start every 1 to 60 seconds instead of
  starting with none excluded.
- Answer a slow administrative command with `pending` (exit 5) at its deadline
  instead of holding up `status`, the HTTP endpoints and signals. Every reply
  carries a `request_id`, and the audit line repeats it with the final outcome.
- Reply `applied` to a ban or unban only once `list` shows it.
- Refuse a manual ban in a log-only jail even when another jail enforces.
- Keep the last of the 8 socket connections for root and the daemon's uid, and
  tell a refused client `Daemon busy: all control connections in use; retry.`
  (exit 3). Admin access resumes within a second of restoring the socket
  directory's mode.
- Copy the first page of `list` again, up to 3 times, when bans change during
  the copy, instead of answering 409.
- Apply a reload sent while storage rebuilds after the previous one, and a
  reload that changes only `log_level`. A failed reload says the running
  configuration was kept only when nothing was committed.
- Write an audit line for `firewall withdraw`, `migrate activate` and `migrate
  rollback`.
- Check the daemon's socket and the listener's credentials before the client
  sends anything, escape control bytes from daemon and configuration text, give
  each command one deadline for `--timeout`, refuse a guarded `ban` when not
  every host address could be read, and print a refused `reload`'s error on
  standard error.
- Install a deleted nftables table again and put every live ban back without a
  restart. A change by another program marks protection as not current at once,
  an `nft destroy element` is seen at once, and a same-named table in another
  nftables family is ignored.
- Keep the `systemctl status` line current and free of log paths, and send
  `READY=1` again until systemd receives it.
- Close an idle HTTP client 5 to 6 seconds after it connects, and accept at most
  16 connections each time the listener wakes.
- Refuse a configuration path that ends in a symbolic link or is not a regular
  file, and a `log_target` that is the state database, the socket or a watched
  log.
- Use a stored source position only when its fields have the types they were
  written with.
- Check path status without triggering an automount.
- Read a migration plan only from a regular file its user or root owns, stage
  from the recovery copy whose hash matched the plan, refuse cutover when any
  filter or action changed after planning, skip imported bans that this host
  excludes, and let a rollback interrupted by a power loss finish.
- Recognise a running daemon in the installer by its executable, its state file
  and its account rather than its name, stage only under root-controlled
  directories, accept only `vMAJOR.MINOR.PATCH` tags, and bound every download.
- Run the root support bundle's collection as the `fail2zig` account, run `nft`
  only from `/usr/sbin`, redact more paths and host names, keep warnings from a
  JSON log file, and leave no file when a run fails.
- Use less memory. On the lab host with 5,001 bans the idle daemon holds
  143,564 KiB resident instead of 164,256 KiB on the same build without the
  change.
- Publish the [threat model](docs/security/threat-model.md), state that the
  AArch64 executable is cross-built and checked but not run, and document the
  source limits, the JSON fields of `list`, `history` and `config`, and the
  warnings that validation and start log.

## Upgrade and compatibility

No store schema step was added in this release. A v0.4.10, v0.4.11 or v0.4.12
state is at schema 29 and is opened as it is: no upgrade step, no backup and no
extra time at the first start. Older states take the steps in the
[upgrade guide](docs/guides/upgrading.md). v0.4.7 remains the minimum supported
upgrade source.

To return to v0.4.12, v0.4.11 or v0.4.10, stop the daemon, reinstall the older
executable and start it. All four releases use schema 29, so no backup is
needed.

These are refused now and were accepted by 0.4.12. Check them before upgrading:

- A configuration path that ends in a symbolic link, or that names something
  other than a regular file, stops the daemon at start with `config: <path>:
  symbolic link; refusing to start` or `not a regular file`, and a reload is
  rejected. Point `--config` at the target. The installer already refused a
  linked `/etc/fail2zig/config.toml`.
- A `log_target` file that is the state database, one of its sidecar files, the
  socket or a jail's `logpath` stops the daemon at start.
- A watched log that is a symbolic link at its last component, or a log or log
  directory that every user can write, pauses its jail with `LogPathSymlink` or
  `LogPathWritableByOthers`. Set `logpath` to the link's target, or remove write
  access for other users, then restart. The
  [log file lifecycle](docs/guides/log-lifecycle.md#refused-paths) has the steps.
- The installer stops while any process in its mount namespace runs as the
  `fail2zig` account, and accepts only `vMAJOR.MINOR.PATCH` tags. Run as root,
  it stages only under a directory owned by root, so unset a `TMPDIR` that
  points into a home directory.
- `fail2zig support-bundle` run as root needs the `fail2zig` account; without it,
  it writes nothing.
- `fail2zig ban` refuses when the client could not read every host address. Check
  the target and pass `--force` to ban anyway.

Scripts and monitoring that read command output:

- Administrative replies carry `request_id`, and audit lines end with
  `request=<id>`. A ban or unban not finished within 3 seconds, or a reload
  within 2, answers `pending` with exit 5; its final outcome goes to the audit
  line with the same id. A ban change confirmed in the kernel that `list` does
  not show yet answers `partial` with exit 4.
- A refused `reload` prints its error on standard error, as
  `{"error":{"code":403,"message":"..."}}` in JSON mode, with exit 1.
- `status --output json` adds `oversized_rejections` per source and the host
  address read state, and DNS waits appear as `waiting` sources with
  `resolver_cause` and `held_ms`.
- `migrate inspect --output json` reports `schema_version` 2, and a filter or
  action with no files has the state `absent`.

A fail2ban migration in progress: a plan made by 0.4.12 is plan schema 1. 0.4.13
still reads it, so `migrate status` and `migrate rollback` work on its run, but
it no longer starts or stages a cutover:

- `migrate validate` reports the outcome `drifted` with the reason
  `plan-schema-outdated:1` and exits 1.
- `migrate cutover` stops at its first step with `migrate cutover: plan drifted:
  plan-schema-outdated:1`. A run that 0.4.12 interrupted before staging stops at
  staging with `migrate cutover: refused: plan-schema-outdated:1; the plan's
  classification is stale, plan again`, before anything is staged. Either way
  the run is recorded as failed, so a rerun with the same `--run-id` is refused.
- A run that 0.4.12 already took past staging continues without this check.

Finish a cutover with 0.4.12 before you upgrade, or run `migrate plan` again
with 0.4.13 and start a new cutover with the new plan file.

## Known limitations

- While the resolver is down, a custom rule whose subject is a host name
  produces no ban for those lines, and each distinct name that cannot be
  resolved can delay its jail by up to the 4-second lookup limit.
- The accepted risks, and the controls whose proof is still open, are listed in
  [docs/security/risks.md](docs/security/risks.md).
- The limitations listed for v0.4.11 still apply, except one: v0.4.10 left open
  whether `history_retention` bounds the growth of ban history. A proof run on
  2026-12-03 showed it does: history older than the retention is removed, and
  per-address retry rows stop at 131,072, so used pages level off under steady
  churn.

## Verification scope

The contract tests for the command line, configuration, daemon lifecycle and
operations run in CI against the x86_64 executable, and the release workflow
runs them against the bytes it publishes before it creates the release.

The control proofs ran on a Debian 13 x86_64 lab host on 2026-12-02 and
2026-12-03, against builds of this release made during its development. Of the
120 controls in the [control register](docs/security/control-register.md), 107
have a proof script whose recorded run passed on those dates. 11 rest on one
showing on an earlier release, and 2 are not yet shown; the register names them.

The AArch64 executable is cross-built and statically checked. It is not run.

The upgrade from v0.4.12 ran on the Debian 13 x86_64 lab host on 2026-12-04
with the x86_64 executable of this release, once with the default paths and once
with paths set through a systemd override. In both runs every kind of record (live
and configured bans, history with matched lines, ignore entries, jail states,
source positions and kernel scopes) was unchanged across the upgrade and a
restart, pending failures carried over, and a new ban and unban reached the
kernel.

# fail2zig v0.4.12

Version 0.4.12 fixes a daemon that could refuse to start with thousands of bans
and an installer that could not upgrade an existing installation. It is built
with Zig 0.17.1 and released for x86_64 and aarch64 only. The state format is
unchanged from 0.4.10, and how bans are detected and enforced is unchanged.

## Changes

- Start with thousands of bans to restore. v0.4.11 put restored bans back into
  the kernel in groups of up to 1,024 and recorded each group in one storage
  step. With thousands of bans, for example after a power loss, that step could
  exceed its work limit, and every start ended with `startup recovery failed:
  Interrupted; refusing to start`. Groups are now recorded at most 64 at a time.
  ([#134](https://github.com/ul0gic/fail2zig/issues/134))
- Upgrade an existing installation with the installer. From v0.4.9 to v0.4.11,
  `install.sh` refused to upgrade any host that had a configuration, with
  `configuration does not validate with this release`, because it checked the
  downloaded executable before making it executable. When a configuration is
  invalid, the installer now shows the validator's own message.
  ([#133](https://github.com/ul0gic/fail2zig/issues/133))
- Start and restart faster with many bans. On the lab host, restarting with
  5,001 bans takes 3.4 seconds instead of 18.7 seconds with v0.4.11.
- Test rules faster. `rule-test` against a 400,000-line sshd log takes 1.7
  seconds instead of about 9.
- Print `list` and `history` tables faster. `list` of 5,001 bans into a terminal
  takes 0.28 seconds instead of up to 0.94. The output is unchanged.
- Update the embedded SQLite from 3.53.4 to 3.54.1 for its upstream security
  fixes. None of the fixed flaws can be reached from logs, configuration or the
  administrative socket.
- Build with Zig 0.17.1. Building from source needs Zig 0.17.1 instead of 0.14.1.
- Release x86_64 and aarch64 only. ARM hard float and MIPS builds are no longer
  published. On those hosts the installer stops before changing anything, and
  they stay on 0.4.11.

## Upgrade and compatibility

A v0.4.10 or v0.4.11 state is opened as it is: no upgrade step, no backup and no
extra time at the first start. Older states take the steps in the
[upgrade guide](docs/guides/upgrading.md). v0.4.7 remains the minimum supported
upgrade source.

Upgrade with this release's `install.sh`. The one shipped with v0.4.9 to v0.4.11
refuses a host that has a configuration.

If v0.4.11 stops at start with `startup recovery failed: Interrupted; refusing to
start`, install 0.4.12 over it and start the service. It resumes from the same
state with every ban.

To return to v0.4.11 or v0.4.10, reinstall the older executable. All three
releases use the same state format, so no backup is needed.

## Known limitations

- The limitations listed for v0.4.11 still apply.

## Verification scope

The full local suite passed, and under QEMU an aarch64 build made a detection
from a log, answered the client and stopped cleanly. On the Debian 13 lab host:

- An installed v0.4.11 service with sixteen jails and 5,001 bans, in the state a
  power loss leaves, was upgraded in place. 0.4.12 started in 16.5 seconds with
  every ban in the kernel, banned a new detection, and stopped and restarted with
  all 5,001 bans.
- A start killed partway through restoring bans resumed on the next start with
  all 5,001 bans.
- The release lifecycle passed on nftables, ipset and iptables.
- A 65,521-ban state started with an empty kernel set and restored every ban in
  under seven minutes, with no service restart.

Not run: a host reboot with 0.4.12 installed.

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

One campaign on a Debian 13 host (kernel 6.12, nftables, PortSentry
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
