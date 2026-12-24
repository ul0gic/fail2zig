---
title: 'Upgrading fail2zig'
description: 'Check the state database before an upgrade, and recover or roll back if the first start fails.'
sidebar_position: 3
category: Getting Started
audience: operator
last_verified: 2026-12-24
---

## Which releases can upgrade

You can upgrade directly to 0.5.6 from **0.5.0 or later**. The database
stays at schema 30. Upgrading from 0.5.2 through 0.5.5 requires no
configuration or database changes. For 0.5.0 and 0.5.1, check the space
requirements below.

If you run a version before 0.5.5, update scripts that read `jails`, `list` or
`ignore add` to handle [schema 2](../reference/api.md#nullable-firewall-confirmations).
When fail2zig cannot verify enforcement, the affected counts and
confirmations can be `null` in JSON. Prometheus omits the
`fail2zig_jail_bans_active` sample for an enforcing jail until its count
is known.

### Starting from 0.4.x

From 0.4.7 through 0.4.13, install and start
[0.4.14](https://github.com/ul0gic/fail2zig/releases/tag/v0.4.14) first.
Versions before 0.4.7 require a fresh state.

From 0.4.14, follow the
[0.5.5 upgrade guide](https://github.com/ul0gic/fail2zig/blob/v0.5.5/docs/guides/upgrading.md).
Install and start [0.5.5](https://github.com/ul0gic/fail2zig/releases/tag/v0.5.5)
to convert the database from schema 29 to 30. Check that protection has
resumed before installing 0.5.6. Finish any interrupted conversion with 0.5.5.

### Starting from 0.5.0 or 0.5.1

Keep a coherent offline backup with the old executable and configuration.
On first start the daemon adds any missing indexes for ordering partial
counts by age and clearing them by address. The indexes cover at most
16,384 rows. SQLite can reuse free pages inside the database. The schema
version stays at 30. The read-only `upgrade-check` does not build these
indexes or establish that they will fit.

If the indexes would take space reserved for cleanup, startup stops with
`StorageCapacity`. A full database or disk can produce `StorageFull`.
The transaction rolls back. Check disk space and the previous version's
reported used pages. If necessary, return to the previous version and allow
normal cleanup to free pages before retrying. Keep the database and its
WAL together.

Startup clears partial counts that overlap bans still present in the
state, including a ban that expired while the daemon was stopped. A count
started after expiry survives. Once an older release has removed a ban's
membership, startup cannot reliably tell which counts overlapped it.
See [the tracking pool](../architecture.md#the-tracking-pool).

## Check before you install

Download the new executable according to the
[installation guide](../operations/installation.md). Run the check while
your current executable is still available. It can read the state while the service runs.
Use the same configuration path as the service.

Keep a copy of the old configuration before editing it. Set `enabled = false`
for any enabled file or journal jail with `filter = "recidive"`. The loader
ignores the former internal repeat-offender jail. If no enabled jails remain,
enable a supported file or journal jail before running the check.
See [ban lengths and ignored settings](../reference/config.md#ban-lengths-and-ignored-settings).

```bash
sudo ./fail2zig upgrade-check --config /etc/fail2zig/config.toml
```

If you use automation, compare the running daemon with the downloaded
executable before replacing it.

```bash
fail2zig version --output json
sudo ./fail2zig upgrade-check --config /etc/fail2zig/config.toml --output json
```

Compare `daemon.admin_schemas` in the first reply with `admin_schemas`
in the second. A supported command missing from either map uses schema 1
on that version. Releases through 0.5.4 omit the map. Check the commands
your scripts read. A `proceed` verdict covers the state upgrade and
cannot verify your scripts.

| Result | What to do |
| --- | --- |
| Upgrade can proceed (exit 0) | Preserve the old binary, configuration and state as described below. |
| More than 16,384 temporary bans (exit 1) | With 0.4.14 running, unban the number reported or let that many bans expire and complete removal. Re-run the check. |
| Permanent bans need ipset (exit 1) | Install ipset and run the check again. |
| State older than schema 29 (exit 1) | Follow the [0.4.x steps](#starting-from-04x) through 0.4.14 and 0.5.5. |
| `UnsupportedPageLayout` (exit 1) | The state needs 4,096-byte pages with no reserved bytes. Preserve the original database and its WAL together. Check that you selected the correct state file. |
| `StorageLimit` (exit 1) | The database exceeds 278,528 allocated pages, including free pages. Check the state path and preserve the original files. |
| Cannot read state (exit 1) | Check the state path and permissions and re-run the check. |
| Invalid configuration (exit 2) | Fix the diagnostic and re-run the check. |

For either page refusal, keep the current service in place while you
investigate. The check leaves the database unchanged. If the selected file
is correct, follow the [rollback procedure](#roll-back) with a compatible
backup. The [page budget](../architecture.md#state-file-pages) explains why
free space on the volume cannot resolve these refusals.

The active count includes finite bans whose deadline passed and ended bans
whose kernel removal is still owed. Permanent bans move to standing and are
outside that count. The check and the daemon both refuse an over-cap upgrade
before creating a backup or touching kernel rules. The database contents
stay unchanged. SQLite may create shared memory and an empty WAL.

Excess partial failure counts do not stop the upgrade. The new tracking pool
has 16,384 slots, one per jail and address. The check excludes counts covered
by a live ban when you run it. Conversion applies the same rule at the saved
upgrade instant.
If an eligible count does not fit, that jail starts a fresh count on the
address's next failure. The check reports the expected number and the first
start reports the actual number. Upgrading carries existing permanent bans
even when they put standing entries above the ceiling. Admission for new
standing entries resumes when there is room.

## Install and start

1. Stop the service and every other writer. Keep a copy of the old executable
   and configuration, plus a coherent offline backup of the database with any
   WAL/SHM siblings. Keep a matching binary and database together.
2. Review the settings reported by `upgrade-check`. The fixed strike ladder
   replaces the previous ban-length settings and internal repeat-offender
   jail. Permanent `banip` entries become standing bans, and timed `banip`
   entries run for a maximum of seven days.
3. Run the [installer](../operations/installation.md#installer). It runs the
   configuration and upgrade checks before changing the installation. It
   leaves starting the service to you.
4. Start and inspect the service.

   ```bash
   sudo systemctl start fail2zig
   sudo fail2zig status --details
   sudo fail2zig standing
   sudo fail2zig list
   ```

During the intermediate upgrade to 0.5.5, the first start from schema 29
writes a verified `<state_file>.pre30-backup`, requiring
free disk space of twice the database size plus 32 MiB. It converts the state
in pages before admitting sources. Review the journal for the upgrade summary.
Permanent bans move to standing. Finite deadlines up to seven days away stay
as they are. A longer deadline is reduced to seven days from the recorded
upgrade instant. Each carried detection ban counts as strike one. Earlier
escalation counts are discarded.

Clearing a large backlog of expired bans can take longer than the systemd
startup timeout. Each time the daemon saves a batch of removals, it counts
that work as progress when asking systemd for more time. If recovery stalls,
the timeout still applies.

On the iptables backend, an upgrade that carries permanent bans refills the
active rule chain after publishing the standing bans. Temporary rules are
absent during the refill. If the daemon stops during the refill, the next start
repeats it.

Look up a known carried address with `sudo fail2zig lookup 203.0.113.7`,
using an address from your own state. Confirm that standing sets are confirmed,
that active bans have the expected deadlines, and that `history` includes the
old retained records. Carried records with no old end show `not recorded`.

## Resume an interrupted first start

After the schema change commits, the next start resumes at the last
committed page and uses the original upgrade instant. If a previous release
copied partial counts under live bans, startup removes those counts before
admitting further rows. It cannot restore counts that the earlier release
already evicted.

### If the start was killed between the rename and the commit

The database can still be at schema 29 with a complete `.pre30-backup`
beside it. If the next start reports that the backup already exists, stop
the service, preserve the backup under a different name and start again.
Keep the backup until you have checked the upgraded service.

## Return to a release without `protect_published_ports`

Skip this section if `protect_published_ports` was never on and is not in the
configuration. Follow the steps **before** you install the older release. Releases up
to 0.5.5 refuse a configuration that contains the key, so setting it to `false` is not
enough. They also refuse a firewall table that has the rules for published ports.

1. Delete the `protect_published_ports` line from the configuration. The default is
   off.
2. Restart the current release once. It changes the firewall table back to the layout
   that the older release knows.

   ```bash
   sudo systemctl restart fail2zig
   ```

3. Check that `status` shows `Covers: this host only`.

   ```bash
   sudo fail2zig status
   ```

4. Stop the daemon. Then install and start the older release.

For 0.5.5 the state file stays valid, because the database schema does not change. For
a release with another schema, also [roll back](#roll-back) the state.

If you installed the older release first, it refuses to start and adds no new bans. The
rules that are already in the kernel stay. Install the newer release again and follow
the four steps.

## Roll back

Stop the new daemon and all other writers. Preserve the upgraded database with
its WAL/SHM siblings under another name before restoring the earlier state.
Restore your coherent offline backup (including its own siblings) or the
standalone verified `.pre30-backup`. Keep any siblings from the upgraded state
away from the restored database. Restore the matching executable and
configuration, then start it and check the firewall and state. The old binary
requires its own schema.
