---
title: Migrating from fail2ban
description: Inspect supported configuration, transfer schema-4 SQLite state and plan continuity, cutover and rollback.
sidebar_position: 2
category: Getting Started
audience: operator
last_verified: 2026-11-16
---

fail2ban configuration inspection and state migration are separate operations.
Review supported protection before switching: a matching filter name does not
prove equivalent detection, and unsupported enabled protection blocks activation.

## Before you start

Use the current release's executable and retain the fail2ban source installation
for its migration rollback. The oldest supported fail2zig release is 0.5.0.
For an existing 0.4.x installation, follow the [upgrade guide](upgrading.md)
before migrating.

An enabled jail using the retired `recidive` filter blocks migration.
`migrate inspect` reports `retired-filter:recidive`. The strike system handles
repeat offenders across jails. Review which services the remaining jails cover
before changing the source configuration and rebuilding the plan.
`--import-config` keeps the jail disabled and warns about the replacement.

An enabled `apache-badbots` jail that selects clients by user agent has no
equivalent native policy. Inspection reports
`unsupported-user-agent-filter:apache-badbots` and configuration import
disables the jail. The native [`apache-badbots` filter](../reference/filters.md#apache-badbots)
counts 404 responses for specific paths. Review the original policy before
switching.

The legacy same-named Fail2ban `portsentry` filter does not map to the new
PortSentry v2.0.7 history integration. Set it up separately using the
[qualified recipe](portsentry.md). Upgrading an existing native fail2zig
installation follows the [upgrade guide](upgrading.md).
Selected live qualification used Debian 13 x86_64; the AArch64 release is cross-built
and statically inspected but never run. Ubuntu and non-x86 hardware enforcement
remain untested. A kernel version alone does not establish support.

Journal input needs journald and journalctl. nftables uses direct netlink;
iptables/ipset require their host tools. Native destination state and private
staging must belong to the service UID. Read the complete workflow before stopping
protection, including the temporary privileges needed for offline rollback.

## What transfers

The supported schema-4 SQLite workflow can transfer admitted protection owners,
original deadlines and confirmed history. It inspects scope and continuity,
records blockers and journals cutover/rollback. It does not point the native
daemon at the foreign live database.

## What does not transfer

- Arbitrary fail2ban regexes, filter definitions, Python extensions, mail actions
  and shell action templates are not executed by fail2zig. Use reviewed built-ins
  or [bounded native JSON rules](../reference/filters.md#custom-native-rules).
- In-memory partial matches, in-window failure counters and multiline correlation
  state are absent from fail2ban's database and cannot be transferred.
- fail2ban has no saved journal cursor. Journal migration needs an explicit reset/replay
  disposition; it cannot claim lossless log-position continuity.
- fail2ban's socket protocol and runtime mutation API are not supported. Use
  [native administration](../reference/cli-fail2zig-client.md).
- Ban-length settings are ignored. Review the fixed strike ladder and the
  deadline adjustments reported by the migration plan.

## Inspect and project configuration

```bash
sudo fail2zig migrate inspect --source-dir /etc/fail2ban
sudo fail2zig --import-config /etc/fail2ban --import-output /tmp/fail2zig-review.toml
sudo fail2zig --validate-config --config /tmp/fail2zig-review.toml
```

The separate review path avoids replacing a working configuration. Projection
alone transfers no state and proves no live protection. Review all warnings,
disabled or blocked jails, log paths, source origins, timestamp contracts, ignore
policy and action scope. Unsupported protection needs an explicit replacement or
disposition before activation, not a silent loss of coverage.

`global.firewall` chooses the daemon backend. Jail `enforce` selects enforcement
or log-only policy, not an independent backend. Use log-only operation with separate
state to compare representative inputs while fail2ban retains protection; do not
assume identical decisions from a short observation window.

Quoted native durations such as `"1h"` are valid in the duration fields listed in
the [configuration reference](../reference/config.md#duration-strings), which also
gives exact keys and inheritance.

## Migration workflow

This workflow accepts supported **fail2ban schema-4 SQLite** input. For an existing native database's service-account transition,
follow [upgrading fail2zig state](upgrading.md).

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
The plan file must be a regular file, not a symlink, owned by the user running the migration
(or root) and writable by no one else; `migrate plan` writes it that way (mode 0600), and every
command that takes `--plan` refuses any other file with `PlanFileUnsafe` or `NotRegularFile`.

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
Without `--socket`, `migrate` uses the `socket_path` in `/etc/fail2zig/config.toml`.
When the command needs an unreachable destination socket, it exits 3 and
prints the exact `--run-id` command to resume; a rerun with `--run-id` classifies the journal
and the store instead of replaying. Exit mapping: before any mutation every failure is 1;
after a mutation, incomplete protection is 4 (`partial`) and an unestablished outcome is 5
(`uncertain`); `pending` is 3.

The disclosed protection gap is the interval between stopping fail2ban and the daemon's
activation. If you staged offline, start fail2zig and use the printed resume command
against its socket to complete activation. The installer does not
perform this handoff.

### Configuration files must still match the plan

`validate` and the cutover's first step hash every jail file and every filter and action the
plan classified, including their `.local` overlays, `.d` drop-ins and includes. The plan
records a filter or action even when none of its files existed, so a file added after
planning counts as a change: for example, a new `filter.d/sshd.local` for a jail that used
the built-in `sshd` filter with no files of its own. The cutover checks the filters and
actions again just before staging, so a resumed run cannot stage against a classification
that is out of date. If a file was added, changed or deleted, cutover stops before anything
is staged and exits 1. At the first step the messages are:

```
migrate cutover: plan drifted: filter-changed:sshd
migrate cutover: the plan is drifted; plan again
```

At staging the message is:

```
migrate cutover: refused: filter-changed:sshd; the plan's classification is stale, plan again
```

The reason is `filter-removed` or `action-removed` when every file planned for it is gone,
`filter-changed` or `action-changed` for any other difference, or
`<kind>-unreadable:<name>:<error>`. A plan made by an earlier release is refused with
`plan-schema-outdated:1`, because it did not record filters and actions that had no files.
The run is recorded as failed, so a rerun with the same `--run-id` is refused too. To
recover, run `migrate plan` again and start a new cutover with the new plan file.

Every fail2ban configuration file that migration reads or hashes must be a regular file.
A FIFO, device or socket is refused, and so is a file larger than 1 MiB, the same limit the
configuration parser applies. The type and size are checked on the open descriptor that is
then read. Database files (the source, its snapshot and the recovery point) are hashed under
the 1 GiB source limit.

### Imported bans on excluded addresses are skipped

At activation the daemon checks every imported ban against its current policy for the
destination jail: the host's own addresses when that jail resolves `ignoreself`, and the
jail's effective ignore list (configured `ignoreip` entries and runtime `fail2zig ignore`
entries). A network ban is skipped when it overlaps any excluded address. A ban is also
skipped when the daemon cannot decide it, for example when a custom-rule jail ignores a
hostname whose addresses are not cached yet. The daemon checks the policy at activation,
not at planning or staging, so the decision follows the configuration that is running.

A skipped ban never becomes a firewall rule. Activation removes its staged row in the same
transaction, so verification does not wait for it and rollback neither releases it nor
writes it back to the fail2ban database. The rest of the activation proceeds. The daemon
logs how many bans it skipped, and the table output of the cutover report and
`migrate status` lists them (fields are tab-separated):

```
skipped_excluded	2
skipped	sshd	192.0.2.10	ignoreself
skipped	sshd	198.51.100.0/24	ignoreip
```

The reason is `ignoreself`, `ignoreself-unread`, `ignoreip`, `ignore-runtime`,
`ignore-hostname-unresolved` or `ignore-check-failed`. `ignoreself-unread` means the daemon
could not read the host's addresses at start and has not read them since, so a jail that
resolves `ignoreself` skips every imported ban until a retry succeeds. The list is kept in the journal's activation step, which holds 4096
bytes. When more bans are skipped than fit, the listing ends with `skipped	and <N> more`.
`skipped_excluded` always gives the total. With `--output json`, the report carries the same
data as `skipped_excluded` with `total`, `entries` and `not_listed`.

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
completion is confirmed. The release checks only that the recorded control socket path
exists and a `fail2ban-server` process runs; neither shows that fail2ban enforces the
restored bans. Before you pass
`--source-verified`, confirm in fail2ban and in the kernel's firewall rules that the
restored bans are in effect, and leave fail2zig's protection in place until then.
The general arguments are:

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

## Continuity and replay

The continuity check decides whether cutover may proceed; it does not carry
fail2ban's log positions into fail2zig. With `lossless`, a file whose recorded
position and identity checks fail, and every journal group, blocks activation.
Cutover writes no source position, so after cutover each timestamped file source
reads its current file from the start, each undated file source starts at the end
of its current file (or at the beginning of its last line when the file ends partway
through one), and each journal source starts at the time its session starts. A timestamped line older than the jail's `findtime` does not count; a
newer one counts, including a failure fail2ban already counted.

Recent failures can therefore produce a ban right after cutover. Cut over during a
quiet period; after the first start, run `sudo fail2zig list` and unban any address
banned only for activity from before cutover.

With reset/replay the planner requires a replay window, and cutover reports the
outcome as not lossless. The window is an acknowledgement; neither cutover nor
the daemon reads from its start. Imported active bans are reconciled by the
importer. Nothing suppresses a line fail2ban counted and fail2zig reads again.

Review the [continuity contract](../operations/migration-continuity.md)
for per-file decisions and duplicate boundaries.

## Verify protection

After activation or rollback, check the running version, source health, storage
and installed owners. Inspect the selected backend and exercise a controlled
external test path; a successful command or open HTTP connection is insufficient.

```bash
sudo fail2zig version
sudo fail2zig status
sudo fail2zig jails
sudo fail2zig list
sudo fail2zig history
sudo fail2zig firewall show --details
sudo nft list tables | grep ' f2z_'
```

The final command applies to nftables: the daemon owns one table named
`f2z_<hash>` after its installation, and `sudo nft list table inet f2z_<hash>`
prints it. Use the appropriate backend inspection for iptables/ipset. Read owned
set and rule names from the actual backend; do not assume them from an older
release. Keep default loopback ignores,
and verify packet behavior from a controlled external path.

This guide follows the [command migration contract](../operations/command-migration.md).
Rehearse the selected source, scope and failure/rollback cases before a production
transition. Qualification does not cover every installation or every interruption.
