# Installation and upgrades

The [latest release](https://github.com/ul0gic/fail2zig/releases/latest) is the
recommended installation. v0.4.7 is the minimum supported upgrade source; states last
written by older releases upgrade through v0.4.7 first (see Upgrades below). The shipped
installer does not start or restart the service. Review configuration and state before enabling protection.

## Installer

```bash
curl -fsSLO https://github.com/ul0gic/fail2zig/raw/main/scripts/install.sh
less install.sh
sudo bash install.sh --dry-run
sudo bash install.sh
```

Download the installer once and run the copy you read; fetching it a second time
can return different bytes.

The [installer](../../scripts/install.sh) detects the target architecture, resolves
the latest release unless `FAIL2ZIG_VERSION` is set, downloads the executable,
support files and `SHA256SUMS`, and verifies every file it installs. It creates a
non-login `fail2zig` service account, preserves existing configuration, installs
the unit and man pages, and refuses active state writers or a legacy binary state
file. It refuses while `fail2zig.service` is active, while any process runs the
installed `<prefix>/bin/fail2zig`, while any process holds the state file or
its `-wal` or `-shm` open, or, once the `fail2zig` account exists, while any
process in the installer's mount namespace runs as that account's uid. A
container process that runs with the same uid in its own mount namespace does
not block the install; when the installer cannot read a matching process's mount
namespace, it refuses. It names the unit or PID; stop that service or
process and run it again. It does not recursively change state ownership. To use
a locally built binary, run `sudo scripts/install.sh --local-bin zig-out/bin` from the checkout.

Run as root, the installer stages and verifies the release in a new directory
under `$TMPDIR`, or `/tmp` when `TMPDIR` is unset. It refuses to stage unless
that directory and every directory above it is owned by root and is either
writable only by root or carries the sticky bit, as `/tmp` does. `sudo -E` keeps
your own `TMPDIR`, which can point into your home directory:

```text
fail2zig: error: staging directory is not owned by root: /home/alice; unset TMPDIR or point it at a root-owned directory
```

### Release tags and the checksum manifest

`--version` and `FAIL2ZIG_VERSION` take a tag of the form `vMAJOR.MINOR.PATCH`,
the form every release is published under. You can leave out the leading `v`:
`0.4.12` installs `v0.4.12`. The tag that the GitHub API returns for `latest`
must have the same form. Any other tag stops the installer before it downloads
release files:

```text
fail2zig: error: release tag must have the form vMAJOR.MINOR.PATCH (got: v0.4.12-rc1); nothing was installed
```

Each downloaded file must appear on exactly one `SHA256SUMS` line, as
`<digest>  <file>` or `<digest>  ./<file>`. The installer compares the file name
as a literal string. A missing or repeated entry stops the installation:

```text
fail2zig: error: no SHA256SUMS entry for fail2zig.service; nothing was installed
fail2zig: error: SHA256SUMS lists fail2zig.service 2 times; refusing an ambiguous manifest; nothing was installed
```

### Download time and size bounds

Every download has a size bound and a time bound for each attempt. curl makes
up to four attempts per file, so one file can take up to four times its time
bound, plus a few seconds between attempts.

| Download | Size bound | Time bound per attempt |
|---|---|---|
| Release executable | 32 MiB | 300 seconds |
| `SHA256SUMS`, unit, example config, man pages, notices | 1 MiB each | 60 seconds |
| Latest-release lookup from the GitHub API | 1 MiB | 60 seconds |
| All staged release files together | 33 MiB | not bounded separately |

For comparison, the v0.4.12 x86_64 executable is 8,341,256 bytes, and all the
files the installer stages for that release total 8,475,267 bytes. When a bound
is exceeded, the installer stops before changing anything and names the bound:

```text
fail2zig: error: download of fail2zig-v0.4.12-x86_64-linux-musl timed out at its 300-second per-attempt time bound; nothing was installed
fail2zig: error: fail2zig.1 exceeds its 1048576-byte size bound; nothing was installed
fail2zig: error: LICENSE exceeds the 34603008-byte bound on all staged release files; nothing was installed
```

On a link slower than about 28 KB/s, the executable download hits its time
bound. Use [manual installation](#manual-installation) on such a host.

### What a dry run does

`--dry-run` prints each change to the system as a `DRY-RUN:` line instead of
making it: account creation, ownership and mode changes, and the files it would
install. To report accurate checks, it still does the following:

- It resolves the release and downloads every release file into a new staging
  directory under `$TMPDIR`, or `/tmp` when `TMPDIR` is unset, applying the
  tag, checksum, time and size checks above. With `--local-bin`, it copies the
  local files instead. The installer logs the directory as
  `fail2zig: staging in <directory>` and removes it when it exits.
- When `<config-dir>/config.toml` exists, it runs the staged executable once as
  `fail2zig --config <config-dir>/config.toml --test-config`. This only reads
  and validates the configuration, then prints the configured `state_file` and
  `socket_path`, which the state checks use. The release executable runs only
  after its SHA-256 matches `SHA256SUMS`. The installer logs this step:

  ```text
  fail2zig: running the staged executable with --test-config to read state and socket paths from /etc/fail2zig/config.toml
  ```

- It checks the existing `fail2zig` account and the state files. It skips the
  check for a running service or state writer.

Run without root, a dry run stages under your own `TMPDIR` and runs as you.
Unless you belong to the service group, it cannot see a `config.toml` inside
the installed configuration directory (mode 0750), so it skips the
`--test-config` step and checks the default state path instead. On an existing
installation, run the dry run with `sudo`.

Before it changes the owner or mode of the state file, its `-wal` and `-shm`
files or `config.toml`, the installer refuses a symbolic link or anything other
than a regular file at that path, and names the path.

On an existing installation the installer also sets `config.toml` to owner
`root`, the service group and mode 0640, removes a retired
`fail2zig-client` executable from the install prefix, and refuses to continue
when a `fail2zig` account already exists with a login shell or a home directory
other than `/nonexistent`.

Each release provides one combined daemon/admin executable per target:

| Target | Qualification |
|---|---|
| `x86_64-linux-musl` | Selected live Debian 13 qualification; isolated Ubuntu 24.04 SSH log-source checks do not establish full platform support |
| `aarch64-linux-musl` | Cross-build, static inspection and QEMU smoke |

Releases up to v0.4.11 also shipped `arm-linux-musleabihf`, `mips-linux-musleabi`
and `mipsel-linux-musleabi`; later releases do not. On any other architecture the
installer stops before changing anything:

```text
unsupported architecture: armv7l. fail2zig is built for x86_64 and aarch64 only; nothing was installed
```

Emulated checks do not qualify real hardware or kernel enforcement. Journal input
requires `journalctl`; iptables and ipset backends require their host tools.

## Manual installation

If the installer is unsuitable, download only the needed executable and support
files from the same release, then verify each against `SHA256SUMS` before use. For
v0.4.12 on x86_64:

```bash
set -euo pipefail
VERSION=v0.4.12
ARCH=x86_64-linux-musl
BASE="https://github.com/ul0gic/fail2zig/releases/download/${VERSION}"
for file in \
  "fail2zig-${VERSION}-${ARCH}" fail2zig.service fail2zig.toml.example \
  install.sh fail2zig.1 fail2zig.toml.5 LICENSE SQLITE-NOTICE.md \
  SHA256SUMS; do
  curl -fsSLO "${BASE}/${file}"
done
for file in "fail2zig-${VERSION}-${ARCH}" fail2zig.service fail2zig.toml.example \
  install.sh fail2zig.1 fail2zig.toml.5 LICENSE SQLITE-NOTICE.md; do
  awk -v name="$file" '$2 == name { print; found++ } END { if (found != 1) exit 1 }' \
    SHA256SUMS | sha256sum --check --strict || exit 1
done
sudo install -m 0755 "fail2zig-${VERSION}-${ARCH}" /usr/local/bin/fail2zig
```

`SHA256SUMS` comes from the same release, so it detects a damaged download, not a
replaced release. Each release asset also carries a GitHub artifact attestation
from the release workflow. With the GitHub CLI, check that a file was built by
that workflow:

```bash
gh attestation verify "fail2zig-${VERSION}-${ARCH}" --repo ul0gic/fail2zig
```

For a **fresh installation**, create the service account and install the verified
unit and example configuration:

```bash
getent group fail2zig >/dev/null || sudo groupadd --system fail2zig
sudo useradd --system --gid fail2zig --home-dir /nonexistent --no-create-home \
  --shell /usr/sbin/nologin fail2zig
sudo install -m 0644 fail2zig.service /etc/systemd/system/
sudo install -d -o root -g fail2zig -m 0750 /etc/fail2zig
sudo install -o root -g fail2zig -m 0640 fail2zig.toml.example /etc/fail2zig/config.toml
sudo install -d -o fail2zig -g fail2zig -m 0750 /var/lib/fail2zig
sudo systemctl daemon-reload
```

Review the config, then explicitly start the service:

```bash
sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
sudo systemctl enable --now fail2zig
sudo fail2zig status
```

The shipped unit runs as the `fail2zig` UID with only its declared service
capabilities. `CAP_NET_ADMIN` permits firewall operations;
`CAP_DAC_READ_SEARCH` permits protected log reads; `CAP_NET_RAW` is needed by the
ipset backend's iptables extension and also grants raw socket authority. Keep the
optional HTTP listener bound to loopback. See [SECURITY.md](../../SECURITY.md)
and the [runtime architecture](../architecture.md) for the full boundary.

## Custom state directory under systemd

Changing `[global] state_file` changes the database path the daemon opens. It does
not change the service's filesystem access. The shipped unit uses
`ProtectSystem=strict`, with explicit `ReadWritePaths` entries for
`/var/lib/fail2zig` and `/run/fail2zig`. A custom persistent parent outside its
writable exceptions can therefore fail with `ReadOnlyFileSystem` even when an
administrator can write there from a shell. `PrivateTmp` still provides writable
private temporary directories. Its inherited
`StateDirectory=fail2zig` also makes systemd create `/var/lib/fail2zig` before the
daemon starts. That directory appearing does not mean the daemon ignored the
configured path. The daemon reads `state_file` and `socket_path` only from the
configuration, and the administrative commands use the configured `socket_path`
when `--socket` is not given. Granting the service write access to a directory is
the administrator's decision: neither the daemon nor the installer edits the unit.
When the grant is missing, startup names the directory and points to this section,
and the installer prints the complete override for your configuration.
A directory under `/run` is granted with `RuntimeDirectory=<name below /run>`, because
`/run` is emptied at boot and systemd creates the directory at every start, as it does
for `/run/fail2zig`; any other directory is granted with `ReadWritePaths=` and must
exist before the service starts.

This example relocates native SQLite state to `/srv/fail2zig-state/state.bin`,
keeping the shipped socket path. It assumes the installed service runs as
`fail2zig:fail2zig`; inspect `sudo systemctl cat fail2zig.service` and
`sudo systemctl show fail2zig.service -p User -p Group -p ExecStart` first, and
adapt the exact owner/group if your installation differs. The installer accepts
a custom `state_file` and `socket_path`: it reads them from the configuration with
the new executable, applies its usual ownership and safety checks to that state
path, and, when the unit does not yet grant the directories, ends with a "Before
starting" notice giving the override below. It never writes the override itself.

1. Stop the service and every other daemon, migration or repair process that can
   write this state. Keep them stopped until the configuration and unit agree.
   Preserve the executable and configuration for rollback. A normal stop leaves
   installed firewall rules in place; do not delete state or withdraw protection
   merely to relocate the database.

   ```bash
   sudo systemctl stop fail2zig.service
   sudo systemctl is-active fail2zig.service   # must report inactive
   ```

2. Select a dedicated real directory outside locations hidden by the unit
   (`ProtectHome=yes` and `PrivateTmp=yes` still apply). Its ancestors must permit
   traversal by the service and must not be writable by untrusted users. For this
   example, inspect `/srv` and verify it is a real root-owned directory without
   group/world write permission. The following commands must create a new,
   previously unused parent, not reuse a symlink or shared directory:

   ```bash
   sudo bash -eu -o pipefail <<'ROOT'
   test ! -e /srv/fail2zig-state
   test ! -L /srv/fail2zig-state
   install -d -o fail2zig -g fail2zig -m 0750 /srv/fail2zig-state
   ROOT
   ```

   The parent must exist before service startup. `ReadWritePaths` grants namespace
   access; it does not create the directory, change ownership or override a
   read-only underlying mount. The daemon requires its own UID to own the parent
   and database, a parent without group/world write permission, and private
   database files. A root shell's successful write is not a service access check.

3. For an existing installation, first verify the old native database and every
   existing `-wal`/`-shm` sibling: regular files, one link each, no symlinks, and
   only the expected root or service UID as owner. Reject unexpected objects
   before copying or changing ownership. With every writer still stopped, copy
   the entire set to a private backup and to the new parent. The block below is
   for the default old path; substitute the actual old path if it differs. For a
   fresh installation omit this block and let the daemon create the database.

   ```bash
   sudo bash -eu -o pipefail <<'ROOT'
   umask 077
   test -f /var/lib/fail2zig/state.bin
   backup=$(mktemp -d /var/backups/fail2zig-state.XXXXXXXX)
   for suffix in '' -wal -shm; do
       old="/var/lib/fail2zig/state.bin${suffix}"
       if test -e "$old"; then
           cp -p -- "$old" "$backup/"
           cp -p -- "$old" /srv/fail2zig-state/
           chown fail2zig:fail2zig "/srv/fail2zig-state/state.bin${suffix}"
           chmod 0600 "/srv/fail2zig-state/state.bin${suffix}"
       fi
   done
   printf 'Stopped-state backup: %s\n' "$backup"
   ROOT
   ```

   Never copy only the database while a writer is active, drop sidecars to make
   a copy start, or recursively chown/chmod a shared tree. Keep the old set and
   backup untouched until continuity is checked; do not run daemons against both
   copies. Preserve any older upgrade backups with their matching binary.

4. Set `state_file = "/srv/fail2zig-state/state.bin"` in `[global]` of the config
   used by `ExecStart`. Run `sudo systemctl edit fail2zig.service` and add this
   drop-in:

   ```ini
   [Service]
   ReadWritePaths=
   ReadWritePaths=/srv/fail2zig-state /run/fail2zig
   StateDirectory=
   ```

   The empty assignments clear the inherited lists. The new list contains
   only those two explicit `ReadWritePaths` entries;
   `RuntimeDirectory=fail2zig` remains in effect. Clearing `StateDirectory` stops
   systemd creating the unused default parent; it does not remove an existing
   directory or its rollback state. Keep `ProtectSystem=strict` and the remaining
   hardening. If you configured another writable output such as `log_target`,
   account for that exact destination separately rather than granting `/srv`,
   `/var` or `/` wholesale.

5. Reload the unit, inspect the effective settings, validate the config and start:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl cat fail2zig.service
   sudo systemctl show fail2zig.service -p User -p Group -p ReadWritePaths -p StateDirectory
   sudo fail2zig --validate-config --config /etc/fail2zig/config.toml
   sudo systemctl start fail2zig.service
   sudo fail2zig status
   sudo fail2zig list
   sudo fail2zig history
   ```

   Confirm the expected saved bans, deadlines, history and source continuity, then
   check them again after a controlled restart. Configuration validation alone
   does not exercise the service's mount namespace or its ability to create
   SQLite sidecars. If startup still fails, inspect the effective unit, the
   configured parent and mount, and the service journal before changing access.
   Default installations need no drop-in.

## A second installation in the same network namespace

The daemon owns one nftables table named after its installation. A clean stop leaves that
table and its rules in place so the next start reconciles them; after `fail2zig firewall
withdraw` the table stays with empty sets. A second installation started in the same
namespace with a different state directory finds a table carrying the reserved name that
its own state does not own and refuses with `ForeignState`, which is the ownership check
working. Before starting a second installation, or after moving a state directory, remove
the previous installation's table once its daemon is stopped and withdrawn:

```bash
sudo nft list tables | grep ' f2z_'
sudo nft delete table inet f2z_<hash>
```

An in-place upgrade on the same state directory is unaffected.

## Host firewall reloads

A reload of the host firewall that removes the daemon's table does not need a fail2zig
restart. Debian's stock `/etc/nftables.conf` starts with `flush ruleset`, so
`systemctl reload nftables` and `systemctl restart nftables` delete every table, including
the daemon's `f2z_<hash>`. `systemctl stop nftables` (which runs `nft flush ruleset`),
`nft delete table inet f2z_<hash>` and `nft destroy table inet f2z_<hash>` have the same
effect. The daemon sees the change in the nftables event stream, audits the
table, finds it gone, installs it again and replays every live ban from its state
database. Until the first audit of the new table, `fail2zig status` reports protection
`unknown` with cause `InstallationLost`; then the cause clears and the confirmed counts
rise as the replay proceeds. Bans are not enforced between the deletion and their replay.

A table that is still present but damaged is not repaired. If its chain, rules or a set
were removed, for example by `nft flush table inet f2z_<hash>`, the audit refuses it as
`ForeignState` and enforcement stops. Stop the daemon, delete the table and start it
again; the start installs the table and replays every live ban:

```bash
sudo systemctl stop fail2zig
sudo nft delete table inet f2z_<hash>
sudo systemctl start fail2zig
```

Find the table name with `sudo nft list tables | grep ' f2z_'`.

## Upgrading existing state

Stop the daemon and all other state writers before installation. Preserve the
executable, configuration and a coherent backup of the native database with its
WAL/SHM siblings. An older binary cannot read newer checkpoint and marker data.
Rollback requires the matching backup and binary, not an executable swap.

v0.4.7 is the minimum supported upgrade source. The first start of this release
upgrades a state last written by v0.4.9 (schema 28) to schema 29 in place. A state
last written by v0.4.8 (schema 26) first takes the step to schema 28, and one
written by v0.4.7 (schema 25) the steps to 26 and 28. Schema 29 drops the table
that kept one row for every log line read and adds the counters the state-file
page budget reads. States last written by v0.4.6 or earlier are not a supported
upgrade path; upgrade them through v0.4.7 first, or start from a fresh state.

- Before each change it writes a coherent, verified copy of the database to a
  backup. It needs free space of twice the database size plus 32 MiB, and refuses
  to start if that backup file already exists. Move an old backup aside only when
  it is not the sole copy of earlier state.
- The backup before the schema 29 step is `<state_file>.pre29-backup`; a v0.4.8
  state also gets `<state_file>.pre27-backup`, and a v0.4.7 state
  `<state_file>.pre26-backup` as well.
- Each step commits in one transaction, so an interrupted upgrade leaves the state
  at the schema it last committed. The schema 29 step copies the whole file for its
  backup, so its time grows with the state. A start killed during that copy copies
  again at the next start; a start killed after the backup's rename and before the
  commit needs the step in the
  [upgrade guide](../guides/upgrading.md#if-the-start-was-killed-between-the-rename-and-the-commit).
  The log reports completion and the backup path.

v0.4.9 and older binaries refuse a schema 29 database with their schema-version
message, so an older binary cannot be started on upgraded state without
restoring the backup.

To roll back, stop the daemon, restore the backup the upgrade wrote over the state
file, remove the upgraded database's `-wal`/`-shm` files and reinstall the binary
that last wrote that state: v0.4.9 for `.pre29-backup`, v0.4.8 for
`.pre27-backup`, v0.4.7 for `.pre26-backup`. If you copied the backup into place instead of moving it, move the
backup file aside before the next upgrade, because an existing backup file refuses
the start.

A file source that cannot resume does not stop the daemon. This covers a file
truncated in place below its saved position, a rotated-out file removed while it
still held unread bytes, and a log replaced by a different file whose previous file is
gone. The daemon pauses that source, restores bans for every
jail, enforces every other enabled jail, sends `READY=1` and keeps running, so
`systemctl is-active fail2zig` reports `active` and protection reports degraded
with cause `SourcePaused`. `fail2zig status` and the startup journal line name the
source and print the exact `fail2zig repair-source` command for those losses.
A file whose saved prefix changed on the same inode also pauses under `refuse`.
Status and the startup journal give the reason `prefix_changed` and explain that
repair does not apply. Configuration,
storage, firewall and schema refusals still stop the start. A rotated-out file that
was read to its end before it was removed does not pause anything.

The jail's `on_truncation` key chooses what happens next (see `fail2zig.toml(5)`):

- `"refuse"`, the default, keeps the source paused. For a repairable loss, run the printed
  `repair-source` command (see `fail2zig(1)`). It works while the daemon is
  running and withdraws no jail's rules; the offline form is for a daemon that
  cannot start. `status` still introduces the command with `stop fail2zig, then
  run:`; stopping is optional.
- `"restart"` resumes the source without pausing and records a durable
  continuity-loss event, shown by `fail2zig status`. A replaced log resumes at offset
  0 of the new file. While the log is absent the source reports `missing` and waits,
  then resumes when the file appears.

Under either setting, records written after the saved position and removed before
they were read, or left in a replaced file that is gone, were never read and cannot be
recovered.

If storage is unhealthy when the daemon stops, it leaves installed firewall rules
in place and logs how many remain; the next start reconciles them. A healthy stop
also leaves installed rules in the kernel with their timeouts; run
`fail2zig firewall withdraw` first when the table must be empty.

The installer changes ownership only for the configured native SQLite state path
and refuses active writers, unsafe state directories and legacy binary state. Follow the
[state upgrade boundary](migration-continuity.md#upgrading-fail2zig-state) before
replacing an installation; never delete state to bypass a refusal. Released
v0.3.0 binary state has no automatic converter, and releases before v0.4.7 are not
an upgrade source: upgrade them through v0.4.7 first, or start from a fresh state.

## Daemon log file and rotation

By default the daemon logs to stderr, which the journal collects under the unit;
nothing needs rotating. To log to a file, set an absolute path:

```toml
[global]
log_target = "/var/log/fail2zig/fail2zig.log"
```

The shipped unit runs as `fail2zig` with `ProtectSystem=strict`, so the service
cannot write under `/var/log` until the unit grants it. Add an override with
`sudo systemctl edit fail2zig.service`:

```ini
[Service]
LogsDirectory=fail2zig
```

systemd then creates `/var/log/fail2zig`, owned by the service user, and makes it
writable for the service. Without the grant the daemon exits with
`log target '/var/log/fail2zig/fail2zig.log' unusable: ...; refusing to start`.
Changing `log_target` needs a restart, not a reload.

The daemon reopens its log file when it receives `SIGUSR1`, so a rotation tool
moves the old file away and then signals the daemon. A `logrotate` stanza, saved
as `/etc/logrotate.d/fail2zig`:

```
/var/log/fail2zig/fail2zig.log {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    postrotate
        systemctl kill --signal=USR1 --kill-whom=main fail2zig.service
    endscript
}
```

- `delaycompress` keeps the just-rotated file uncompressed, so nothing is lost if
  the daemon writes one more line before it reopens.
- `--kill-whom=main` needs systemd 252 or newer; older versions spell it
  `--kill-who=main`.
- Do not use `copytruncate`; the reopen makes it unnecessary.
- If the reopen fails, the daemon logs `log target reopen failed` and keeps
  writing to the file it already had open.

This stanza rotates the daemon's own log. The logs fail2zig watches are rotated by
their own services; see the [log file lifecycle](../guides/log-lifecycle.md).

## SELinux and AppArmor

fail2zig is qualified live on Debian 13, which ships with AppArmor enabled and no
profile for fail2zig, so the daemon runs unconfined by AppArmor and is confined
by the systemd unit's own hardening. fail2zig ships no AppArmor profile and no
SELinux policy module, and it has not been qualified on a host with SELinux in
enforcing mode.

On such a host, treat the following as the access a policy must allow. It is the
same access the shipped unit grants:

| Access | Why |
| --- | --- |
| Read the configured log files (`CAP_DAC_READ_SEARCH`) | File sources. |
| Run `/usr/bin/journalctl` and read the journal | Journal sources. |
| Netlink sockets with `CAP_NET_ADMIN` | The nftables backend. |
| Run `iptables`, `ip6tables` and `ipset` | Only with the `iptables` or `ipset` backend. |
| Read and write `/var/lib/fail2zig` | The state file. |
| Create and serve a Unix socket in `/run/fail2zig` | The administrative commands. |
| Read `/etc/fail2zig` and `/usr/share/zoneinfo` | Configuration and time zone data. |
| Outbound DNS queries to `dns_server` on `dns_port` | Only when a custom jail has a host-name rule subject or a host name in `ignoreip` or `ignore_file`. |
| Listen on the metrics port | Only when `metrics_enabled = true`. |

If the daemon starts under systemd on a permissive host and fails on an
enforcing one, look for denials in the audit log (`ausearch -m avc -ts recent` on
SELinux, `journalctl -k | grep -i apparmor` on AppArmor) before changing fail2zig's
configuration. Reports from enforcing hosts are welcome as issues.

## Uninstalling

The installer has no uninstall option. Remove fail2zig in this order.

1. **Decide what happens to the bans.** A normal stop leaves the installed
   firewall rules in place so that protection survives a restart. To lift every
   ban first, while the daemon is still running:

   ```bash
   sudo fail2zig firewall withdraw
   ```

2. **Stop and disable the service.**

   ```bash
   sudo systemctl disable --now fail2zig
   ```

3. **Remove what the daemon left in the kernel.** Everything fail2zig creates is
   named `f2z_` followed by 24 hexadecimal characters. The rules are not saved
   anywhere by fail2zig, so a reboot also removes them, unless your own firewall
   tooling saved the running ruleset.

   With the nftables backend it is one table:

   ```bash
   sudo nft list tables | grep f2z_
   sudo nft delete table inet f2z_0123456789abcdef01234567
   ```

   With the iptables or ipset backend it is a chain of that name in both
   `iptables` and `ip6tables`, a jump to it at the top of `INPUT`, and with ipset
   two sets named `<name>_4` and `<name>_6`:

   ```bash
   sudo iptables -S INPUT | grep f2z_
   sudo iptables -D INPUT <the rest of the printed rule, after "-A INPUT">
   sudo iptables -F f2z_0123456789abcdef01234567
   sudo iptables -X f2z_0123456789abcdef01234567
   sudo ipset destroy f2z_0123456789abcdef01234567_4
   ```

   Use the name your host shows. The jump rule carries a comment, so delete it by
   repeating the rule exactly as `iptables -S INPUT` prints it, with `-D` in place
   of `-A`. Repeat the `iptables` commands with `ip6tables`, and destroy the `_6`
   set as well.

4. **Remove the installed files.**

   ```bash
   sudo rm /etc/systemd/system/fail2zig.service
   sudo rm -r /etc/systemd/system/fail2zig.service.d
   sudo systemctl daemon-reload
   sudo rm /usr/local/bin/fail2zig
   sudo rm /usr/local/share/man/man1/fail2zig.1 /usr/local/share/man/man5/fail2zig.toml.5
   sudo rm -r /usr/local/share/doc/fail2zig
   ```

   The `fail2zig.service.d` directory exists only if you added an override.

5. **Remove configuration and state, if you are not coming back.** The state
   directory holds every ban, read position and the history; the configuration
   directory holds your jails.

   ```bash
   sudo rm -r /etc/fail2zig /var/lib/fail2zig
   ```

6. **Remove the service account.**

   ```bash
   sudo userdel fail2zig
   ```

   `userdel` also removes the `fail2zig` group when no other user belongs to it;
   otherwise run `sudo groupdel fail2zig`.

If you installed with a different `FAIL2ZIG_PREFIX`, or configured a custom
`state_file`, `socket_path` or `log_target`, remove those paths in place of the
defaults above.

## Build from source

Zig 0.17.1 is required. A ReleaseSafe build puts the combined executable in
`zig-out/bin/fail2zig`:

```bash
zig build -Doptimize=ReleaseSafe
```

Release maintainers use `make release-all` to build both targets before the
[release workflow](../../.github/workflows/release.yml) verifies and publishes
them. A cross-build alone does not qualify live kernel enforcement.
