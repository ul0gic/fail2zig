# Changelog

What changed in each fail2zig release, newest first. Each entry says what the
change means for someone running the daemon. The full notes for supported
releases, with upgrade steps, known limitations and verification scope, are in
[RELEASE_NOTES.md](RELEASE_NOTES.md).

Direct upgrades to 0.5.6 require v0.5.0 or later. From v0.4.14, install
and start v0.5.5 first. The [upgrade guide](docs/guides/upgrading.md) covers
earlier installations. Entries marked retired have no supported downloads
or rollback path.

Each group heading ends with its type in braces: `{feat}`, `{perf}`, `{fix}` or
`{sec}`. The website uses it to colour the group.

## 0.5.6 — 2026-12-24

**Extend bans to published ports and keep status available during slow queries**

Upgrading from 0.5.5 requires no configuration or database changes.
Check the [release notes](RELEASE_NOTES.md) if you read JSON status fields
or send commands directly to the control socket.

### Added {feat}

- `protect_published_ports` On nftables hosts, you can extend bans to
  ports published by Docker, Swarm and Podman and to manual port forwards.
  The setting defaults to off. See the [container guide](docs/guides/container-hosts.md)
  for log requirements, limits and verification.

### Fixed {fix}

- `filters` Web access filters ignore query strings. Mail and ProFTPD
  filters skip more temporary errors. MariaDB failed logins count even
  when the hour has one digit.
- `list --sort` Sorting works with 16,384 bans. An incomplete page now
  produces an error instead of a potentially empty list.
- `status` Slow storage queries no longer block health and status
  replies. Unavailable history shows as unknown.

### Performance {perf}

- `ignore list` The daemon sizes the copy for the entries it reads.
- `files` The daemon saves its position across ordinary log lines without
  writing an event row for each one.
- `firewall` Recounting active bans reuses the result of the first lookup.

## 0.5.5 — 2026-12-17

**List bans that share an address and distinguish unknown counts from zero**

Upgrading from 0.5.4 requires no configuration or database changes.
Scripts that read `jails`, `list` or `ignore add` need to handle `null`
for unavailable counts and confirmations in [JSON reply schema 2](docs/reference/api.md#what-may-change-between-releases).
Compare the running daemon's reply versions in `version --output json`
with the new executable's versions in `upgrade-check --output json`.

### Fixed {fix}

- `list` Two bans on the same address in one jail now appear once each
  across pages. Retiring a jail no longer skips bans in other jails.
  [#151](https://github.com/ul0gic/fail2zig/issues/151)
- `jails` When a firewall read fails, enforcing jails show an unknown
  count until the next successful read. Prometheus omits the affected
  samples. [#152](https://github.com/ul0gic/fail2zig/issues/152)
- `startup` Clearing expired bans counts as progress during recovery.
  This keeps systemd from timing out a large upgrade from 0.4.14 while
  cleanup is advancing. [#150](https://github.com/ul0gic/fail2zig/issues/150)
- `nftables` The daemon detects and repairs changes to a ban's deadline
  even if the address stays in place. It allows for rounding and the
  time it takes to observe the entry.
- `custom rules` Only the subject must be eligible for a ban. A rule
  can match a client even when the logged server address is `127.0.0.1`.

## 0.5.4 — 2026-12-16

**Log repair during recovery and clearer upgrade reports**

Upgrading from 0.5.3 requires no configuration or database changes.

### Fixed {fix}

- `repair-source` The suggested repair command includes the absolute path
  to a nondefault configuration file. Repeating a completed repair during
  recovery returns the recorded result without applying the repair twice.
- `upgrade-check` The report distinguishes the database schema from the
  report format. The database does not record which version wrote it, so
  `state.written_by` is `null`.
- `history` If retention deletes the entry a cursor points to, the next
  page returns a conflict. Restart the query to read the remaining history.
- `firewall` Polling starts earlier to allow time for inspection. The
  threshold for reporting stale results stays the same.
- `http` Adjusting the system clock no longer changes how long the server
  waits for a request or how it limits incoming connections.

## 0.5.3 — 2026-12-16

**Linux cleanup and clearer proof coverage**

Upgrading from 0.5.2 requires no configuration or database changes.

### Changed {feat}

- `linux` Removed unused platform paths from the system call wrappers.
  Both x86_64 and AArch64 Linux remain supported.

### Fixed {fix}

- `docs` The [proof index](tests/proofs/index.yaml) and
  [control register](docs/security/control-register.md) agree on which
  threats each control addresses. The register explains what the cases
  observed and where the evidence ends.
- `tests` All 16,384 records in the history qualification now fit within
  the one-hour test window.

## 0.5.2 — 2026-12-15

**Keep reading at tracking capacity and finish removing a jail's firewall entries**

A full tracking pool could stop log processing when a new address appeared.
The daemon now replaces the oldest partial count without scanning the pool.
Removing the last enforcing jail also leaves a record of any firewall work
that still needs to finish. Read the [upgrade guide](docs/guides/upgrading.md)
before restarting. The first start can need extra database space.

### Fixed {fix}

- `tracking` A new partial count can displace the oldest of 16,384 entries
  without interrupting a batch. A ban clears partial counts for the addresses
  it covers across all jails. After expiry, a full threshold applies again.
- `logs` A record held for an active ban slot keeps its first receipt time
  across restarts. Restarting cannot give it a fresh detection window.
  A full correlation rule holds the affected record and lets earlier
  completed records commit.
- `reload` The daemon verifies outstanding firewall changes even after the
  last enforcing jail leaves the configuration. Other jails' claims on a
  shared address survive. Memory stays charged until retirement finishes.
- `client` A lost reply after sending a change can leave the outcome unknown.
  The client prints the request ID so you can check the audit before retrying.
  Oversized JSON pages return 413. Reduce `--limit` and try again.
- `export` Without `--since`, the JSON header reports the actual lower bound
  of zero, including for empty exports. `records_since_us` still describes
  the retained history.
- `rule-test` A line that needs a correlation partner reports a miss with
  reason `correlation_required`. Only the running daemon pairs records.
- `upgrade` A partial count exactly at the end of its detection window
  remains eligible during the upgrade check and conversion, as it does
  during normal operation.

### Changed {feat}

- `configuration` Validation and the upgrade check require 1 to 64 enabled
  jails. An enabled file or journal jail using the retired `recidive` filter
  fails validation. Migration reports it as unsupported and configuration
  import leaves it disabled.
- `iptables` The backend requires both `iptables-restore` and
  `ip6tables-restore` under `/usr/sbin` to accept new bans.
- `storage` The first start can build two indexes over the partial counts.
  The schema stays at 30. Keep an offline backup and check free space.

## 0.5.1 — 2026-12-12

**A source check before a migration is staged, and stricter reads of stored ban records**

A maintenance release with two fixes. A migration cutover now compares the
stopped fail2ban database with its plan before it stages anything, and the
daemon refuses an inconsistent stored ban record where it used to leave it out
of a reply. The state format is unchanged from 0.5.0.

### Fixed {fix}

- `migrate` **Cutover checks the stopped fail2ban database against the plan.**
  On 0.5.0, a ban that fail2ban placed or removed between the snapshot and its
  shutdown was not in the import, and a resumed cutover staged the earlier
  copy. Cutover now compares the stopped database with the plan just before
  staging. When they differ it stages nothing and reports `the stopped source
  database differs from the plan; plan again`. Take a fresh snapshot, plan
  again and start a new run.
  ([#143](https://github.com/ul0gic/fail2zig/issues/143))
- `state` **An inconsistent ban record is refused when it is read.**
  `activity offenders` and `activity candidates` left out a stored record whose
  strike count and end reason contradicted each other, so the reply looked
  complete. The command now fails and the record is left as it is. A record
  with an unknown end reason is refused in the same way.
  ([#144](https://github.com/ul0gic/fail2zig/issues/144))

### Documentation {feat}

- `migrate` **The migration guide says when the destination daemon must run.**
  An import that carries permanent bans needs fail2zig running, so cutover can
  check standing capacity before it asks you to stop fail2ban. An import with
  only timed bans can still be staged with the daemon stopped.
- `security` **The security policy puts reporting first.** It now commits to an
  initial assessment within 14 days, and to a fix released before the details
  are published for every report, on a date agreed with the reporter.
- `security` **Three control proofs were added and others corrected.** The
  [control register](docs/security/control-register.md) lists each proof with
  the number of cases that passed.

## 0.5.0 — 2026-12-10

**Active and standing bans, a fixed strike ladder, blocklists and ban analytics**

A feature release that changes how bans are held. A temporary ban is an active
ban with a deadline of at most seven days; a permanent ban is a standing ban
held in kernel sets, outside the pool that temporary bans use. Detection bans
follow one fixed ladder of 1 hour, 1 day, 7 days and then standing, so the ban
length settings and the repeat-offender jail are no longer used. The state
moves to schema 30 on the first start: run `fail2zig upgrade-check` first and
follow the [upgrade guide](docs/guides/upgrading.md).

### Changed {feat}

- `bans` **Detection bans follow a fixed strike ladder.** An address's first
  three detection bans run for 1 hour, 1 day and 7 days, counted across jails.
  The fourth becomes a standing ban. A strike lapses 30 days after the previous
  detection ban ends. `bantime` and the `bantime_increment_*` settings are
  ignored, and so is a jail that read the internal repeat-offender feed. Start,
  `--test-config` and `upgrade-check` name each ignored setting.
- `bans` **A temporary ban lasts at most seven days.** A timed `banip` entry
  longer than that runs for seven days with a warning, and `ban --duration`
  refuses a longer one. Use a standing ban for anything longer.
- `bans` **The active pool holds 16,384 bans.** It held 65,536 bans of both
  kinds. Standing bans have their own limit, `standing_ceiling`, 1,048,576
  entries by default.
- `client` **`list` shows active bans only.** Standing bans are in `standing`,
  and `lookup <address>` shows both for one address. In `list --output json`,
  `strike` replaces `ban_count` and `permanent` is always false.
- `config` **Closed ban records are kept for 90 days by default.**
  `history_retention` was one day by default. It now takes 30 to 365 days, and
  a value outside that range uses the nearest bound with a warning.
- `iptables` **Standing bans on the iptables backend need ipset.**
  `upgrade-check` refuses an upgrade that carries permanent bans without it.

### Added {feat}

- `standing` **Standing bans.** `ban <address> --permanent` adds one, `promote`
  moves an active ban to standing, `release` ends one, and `standing` lists
  them. The kernel holds them in sets, so a large number of them costs the
  daemon little memory.
- `blocklist` **Blocklists.** `blocklist load` reads a file of addresses and
  networks, or a JSON array, into a named standing list. A new edition of a
  name replaces the previous one, and entries in both stay in force during the
  replacement. `--dry-run` shows the count, coverage and capacity result first.
- `lookup` **`lookup <address>` shows every ban that covers an address:** active
  and standing, with the jail, strike, deadline and whether the kernel has
  confirmed it.
- `activity` **Ban analytics.** `activity` shows the bans placed in the last
  hour, 24 hours, 7 days and 30 days with the change against the span before,
  the same counts by jail, and the time from a ban decision to the kernel:
  count, average and slowest. `activity offenders` and `activity candidates`
  list the addresses nearest a standing ban. Administrator only.
- `jails` **`jails` shows failures per jail.** The FAILURES column counts the
  matched lines a jail has counted toward a ban since the daemon started, the
  same number as the metric `fail2zig_jail_failures_counted_total`. JSON
  carries it as `failures`, and it is the eleventh column of plain output,
  which was always 0.
- `export` **`export` writes closed ban records as JSON Lines** for a date
  range, to a new mode-0600 file or to stdout.
- `upgrade` **`fail2zig upgrade-check` reports whether a state can upgrade**
  before anything is changed, and names the settings the new release ignores.
  The installer runs it before it replaces the executable.
- `api` **A stated rule for JSON output.** A release may add keys to a reply
  without changing `schema_version`; a key is removed, renamed or changed in
  meaning only with a new one. See the
  [API reference](docs/reference/api.md#what-may-change-between-releases).

### Fixed {fix}

- `client` **`NO_COLOR` is honored, and a total of one ban reads "1 ban".**

### Performance {perf}

- `startup` **A start with a full active pool is faster.** On the lab host a
  state with 16,384 active bans started in 6.9 seconds, the median of three
  starts; 0.4.14 took 51.0 seconds.
- `memory` **Standing bans cost the daemon little memory.** On the lab host the
  idle daemon used 32,036 KiB with 1,048,576 standing entries and 28,896 KiB
  with none.

## 0.4.14 — 2026-12-06

**Lower memory and CPU use, a recidive fix, and JSON rule records of up to 16 fields**

A maintenance release. The daemon repeats less work while it runs: on the lab
host with 5,000 bans it uses about a quarter less memory than 0.4.13, and less
CPU under steady detections. Recidive no longer misses bans when matched lines
are not kept, and a custom rule can read a JSON record of up to 16 fields. The
state format is unchanged from 0.4.10.

### Fixed {fix}

- `recidive` **Recidive counts a ban when matched lines are not kept.** With
  `history_max_matches = 0`, a ban confirmed by another jail was not counted as
  an attempt, so recidive never banned the repeat offender. The source jail's
  own ban was still enforced. Recidive now counts every confirmed detection ban,
  whatever the matched-line limit.
- `client` **The `list` size errors name flags that exist.** The two errors for
  a list too large to print pointed at a `scopes` command and `--cursor`. They
  now say to narrow the list with `--jail` or `--origin`.
- `firewall` **Kernel replies are decoded without relying on buffer alignment.**
  A debug build could stop at start while it probed the firewall. No release
  build was seen to fail.

### Changed {feat}

- `rules` **A JSON rule record can have 16 fields.** The limit was eight. The
  other custom-rule limits are unchanged; see the
  [custom rules reference](docs/reference/custom-rules.md).
  ([#75](https://github.com/ul0gic/fail2zig/discussions/75))

### Performance {perf}

- `memory` **Lower memory use.** Each tracked ban no longer carries its own copy
  of the firewall installation record. On the lab host with 5,000 bans, resident
  memory at the start of a two-minute run was 104,732 KiB instead of 141,120 KiB
  with 0.4.13, and 117,332 KiB instead of 152,836 KiB at its end.
- `enforcement` **Less work for each ban.** A single nftables ban is confirmed by
  the kernel's acknowledgement, as a batch already was, the worker acts on a
  stored detection without waiting for its next timer, and jail and owner lists
  are republished only when they change. Over the same run, at five detections a
  second, the daemon used 26.9 s of CPU instead of 32.9 s.
- `list` **A `list` page needs less memory.** A page reserved working memory for
  every jail's configured bans. It now reserves it for one jail at a time: about
  125 KiB instead of 2.6 MiB a page on a host with 1,024 configured bans.

## 0.4.13 — 2026-12-04

**Security fixes from the threat model review, and the model published in `docs/security/`**

A security and fix release. A threat model review of 0.4.12 found the problems
this release fixes, and the model is now published with each control and how it
is proven. A log line over 2,048 bytes or a host name that never resolves no longer
stops a jail, eleven built-in filters take the address only from the service's
own field, and a slow administrative command no longer stalls the daemon's other
interfaces. Migration, the installer, the client and the support bundle check
what they rely on before they act. The state format is unchanged from 0.4.10.
Some inputs that 0.4.12 accepted are now refused; read
[Upgrade and compatibility](RELEASE_NOTES.md#upgrade-and-compatibility) before
upgrading.

### Security {sec}

- `sources` **A log line over 2,048 bytes no longer pauses its jail.** A file or
  journal record longer than the 2,048-byte limit paused its source until an
  operator repaired it, so one web request with a long path could stop a web
  jail. The record is now skipped without matching, its position is saved past
  it, and the source keeps detecting. `fail2zig status` counts it in the source's
  `oversized_rejections`, and a warning names the source and the size. A source
  still pauses when it cannot tell where the next record starts.
- `dns` **A host name captured from a log line no longer holds its jail.** A jail
  whose custom rule has `"subject_kind": "hostname"` held each line until the
  resolver gave an address list or said the name does not exist, and read nothing
  else meanwhile, with no deadline. Anyone who could write a log line with a name
  that never resolves could stop that jail. Now a lookup that fails for any reason
  ends at once: the line produces no ban from that name, its position is saved,
  the failure is remembered for 300 s and a warning names the jail, the name and
  the cause; the line is stored as one with no match.
  While the resolver is down, such lines produce no ban, and each distinct name
  that cannot be resolved can still delay its jail by up to the 4-second lookup
  limit.
- `filters` **Eleven built-in filters take the address only from the service's own
  field.** `apache-auth`, `apache-overflows`, `courier`, `dovecot`, `mysqld-auth`,
  `named-refused`, `nginx-http-auth`, `nginx-limit-req`, `postfix`, `proftpd` and
  `vsftpd` searched the line for their field marker, so an address written into a
  user name, request path or referrer could be taken as the peer. Each now
  recognises its service's event and reads the peer only from the field the
  service writes; text after that field is never searched. In Dovecot, Courier
  and MySQL records, where user text can come before the peer, a repeated marker
  means the failure does not count. `fail2zig rule-test` shows the peer each line
  yields.
- `admin` **A slow administrative command no longer stalls the daemon.** While a
  command or a reload waited for storage, the daemon's event loop waited with it,
  so `status`, other commands, the HTTP endpoints and signals were held up. The
  event loop no longer waits: a command is answered when storage finishes it, or
  with outcome `pending` (exit 5) at its deadline, 3 seconds for a ban or unban
  and 2 seconds for a reload. Every reply carries a `request_id`, and the audit
  log records `outcome=pending` and then the final outcome under the same id.
- `config` **The configuration file must be a regular file reached without a
  symbolic link.** Start and reload opened the path like any file, so a link was
  followed and a FIFO could hold the daemon waiting for a writer. Both now refuse
  a path that ends in a symbolic link (`ConfigSymlink`) or names something other
  than a regular file (`ConfigNotRegularFile`), and read the file from the
  descriptor they checked. At start the daemon prints `config: <path>: symbolic
  link; refusing to start`; a reload is `rejected`. Point `--config` at the link's
  target.
- `config` **The daemon's log file cannot be the state database or a watched
  log.** `log_target` was left out of the path collision checks, so the daemon
  could write its log into its own state database or into a log a jail reads. A
  collision now stops the start with `config: <first> and <second> are the same
  file; refusing to start`, and a reload that would cause one is `rejected`.
- `sources` **A watched log that is a symbolic link, or that any user can write,
  is refused.** A link at a log path was followed to whatever it named, and a log
  any local user could write was read like any other. The source now opens the
  log inside its checked directory without following a link at the last
  component, and refuses a file or directory that every user can write; group
  write is allowed. The refused source pauses with `LogPathSymlink` or
  `LogPathWritableByOthers`, the daemon log names the path and a link's target,
  and other jails keep enforcing.
- `exclusions` **Custom-rule jails exclude this host's addresses.** A jail built
  from `rule_files` left the host's own addresses out of its ignore list even
  with `ignoreself` on, so a custom rule could ban the host. A reload with an
  unchanged configuration did not read the addresses again, and a failed read at
  a reload could leave none excluded. Every jail now excludes them unless
  `ignoreself` is off, every accepted reload reads them again and keeps the last
  known set when the read fails, and `fail2zig ignore list` shows them with
  source `self` for custom-rule jails too.
- `exclusions` **A failed read of this host's addresses at start is retried.** The
  daemon started with no host address excluded and stayed that way until a reload
  read them. It now retries from 1 second, doubling to 60 seconds, until a read
  succeeds. Meanwhile `fail2zig status` shows `Host addresses: unreadable
  (<cause>); retrying`, and the log records the addresses once they are read.
- `client` **`fail2zig` checks the daemon's socket before it sends anything.** The
  client connected to the socket path and sent the request without checking who
  listened there. It now refuses a symbolic link, a directory not owned by root
  or the socket's owner or that others can write, and a listener whose kernel
  credentials are neither the socket owner's nor root's. It prints `refusing
  socket <path>: <reason>` and sends nothing.
- `client` **Text from the daemon and the configuration is escaped in client
  output.** Some `config` fields and daemon error messages reached the terminal
  as raw bytes, and an error message was copied into JSON output unencoded.
  Control bytes now print as escapes such as `\x1B` and `\n` in table and plain
  output, and JSON output encodes them, so it stays valid JSON.
- `client` **The self-ban guard refuses when it cannot read every host address.**
  With more than 256 host addresses, addresses that changed during the read or a
  failed read, `fail2zig ban` checked only the addresses it had read, or none. It
  now refuses with `error: refusing to ban <target>: host address discovery was
  incomplete (<cause>)` and exits 1, unless you pass `--force`.
- `client` **`--timeout` covers the whole command.** The timeout applied to each
  send and receive, so a daemon that answered slowly, a little at a time, could
  hold a command well past it. Each request now has one deadline from connect;
  past it the client prints `Daemon did not respond within <timeout>ms. Check
  daemon health.` and exits 3.
- `nftables` **A table of the same name in another family no longer changes the
  daemon's view.** Kernel change events were matched on table and set name only,
  so a change to a same-named table in another nftables family counted as a
  change to the daemon's own `inet` table. Family, table and set must now all
  match; other events leave status, the ban count and `list` unchanged.
- `systemd` **The `systemctl status` line no longer shows log paths, and stays
  current.** The daemon's status line, which every local user can read, named a
  paused log's path; it stopped changing once the daemon was ready, and a
  log-only daemon showed `Enforcing`. It is now updated while the daemon runs,
  reads `Enforcing`, `Log-only`, `Degraded (<cause>)` or `Unknown (<cause>)`, and
  names paused, broken or waiting sources by jail and cause, never by path.
- `http` **The HTTP listener closes idle connections on its own timer.** A client
  that sent nothing was closed only when another client connected, and a burst of
  connections was accepted, closed and logged until the kernel's queue was empty.
  An idle client is now closed 5 to 6 seconds after it connects, and the listener
  accepts at most 16 connections each time it wakes, so a waiting client is still
  answered after a burst.
- `state` **A stored source position is used only with the types it was written
  with.** Fields were converted from SQLite values before their storage type was
  checked, so a damaged or edited state file could supply a position of another
  type. A field of the wrong type now stops ingestion with `InvalidRecord` before
  the source moves.
- `admin` **Every administrative change writes an audit line.** `firewall
  withdraw`, `migrate activate` and `migrate rollback` wrote none. They now log,
  for example, `audit: command="firewall withdraw"`, and every audit line ends
  with `request=<id>`.
- `migration` **Migration reads a plan only from a file its user or root owns.**
  `migrate` commands read the plan from any file, and staging read the fail2ban
  database snapshot again after the plan had been checked against it. A plan must
  now be a regular file owned by the user running the command or by root that no
  one else can write; otherwise the command prints `PlanFileUnsafe` or
  `NotRegularFile` and stops. Staging imports from the recovery copy whose hash
  matched the plan. `migrate plan` writes the file with mode 0600, as before.
- `migration` **Cutover refuses a filter or action that changed after planning.**
  The plan's filter and action fingerprints were taken apart from the files
  checked for drift, so a file added after planning, such as a new
  `filter.d/sshd.local`, went unnoticed. The plan now records every filter and
  action it classified, absent ones included, and `validate`, the cutover's first
  step and its staging step refuse any change, for example with `migrate cutover:
  plan drifted: filter-changed:sshd`, and ask for a new plan. Each fail2ban
  configuration file must be a regular file of at most 1 MiB, checked on the
  descriptor that is read.
- `migration` **Imported bans respect this host's exclusions.** Activation put
  every imported ban live without checking the destination jail's `ignoreip` and
  this host's addresses. An excluded ban is now skipped inside the activation
  transaction, the activation report and `migrate status` list each one under
  `skipped_excluded` with its reason, and the daemon log counts them.
- `install` **The installer recognises a running daemon by its executable and
  state, not its name.** Any process named `fail2zig` stopped the install. It now
  stops when `fail2zig.service` is active, a process runs the installed
  executable, a process holds the state file open, or a process in the
  installer's mount namespace runs as the `fail2zig` account, and the message
  names the service or the PID.
- `install` **A root install stages only in root-controlled directories.** A root
  run now stages only under directories owned by root that others cannot write
  without the sticky bit, so a `TMPDIR` in a user's home stops it with `staging
  directory is not owned by root`. A symbolic link or a file that is not regular
  at a destination is refused before its owner or mode changes.
- `install` **The installer accepts only release tags and bounds each download.**
  `--version` and `FAIL2ZIG_VERSION` must have the form `vMAJOR.MINOR.PATCH`, the
  leading `v` optional. Each file needs exactly one `SHA256SUMS` entry, matched as
  a literal name. Each download has a size bound and a time bound per attempt,
  and all staged files together are bounded; the
  [installation guide](docs/operations/installation.md#download-time-and-size-bounds)
  lists them. The installer stops before changing anything and names the bound.
- `diagnostics` **The support bundle collects as the `fail2zig` account and redacts
  more.** Run as root, `fail2zig support-bundle` read the configuration, state and
  logs as root and ran `nft` from the caller's `PATH`. Root now reads only the
  journal; a child process drops to the `fail2zig` account to collect, parse and
  redact the rest, and `nft --version` runs only from `/usr/sbin/nft`. Words that
  start with `/` become `<path>` except configured log paths, host names in
  address fields and this host's name become `<host>`, and warnings from a
  JSON-format log file are kept. The file is written as `.partial` and renamed
  only when complete, so a failed run leaves no file. Without a `fail2zig`
  account, a root run writes nothing.
- `paths` **Checking a path no longer mounts it.** 0.4.12 looked up file status
  by path without the flag that keeps the kernel from triggering an automount,
  so checking a configured path on an automount point could mount it. Every such
  lookup now passes `AT_NO_AUTOMOUNT`.

### Fixed {fix}

- `dns` **An allowlist host name with an answer that can never be used no longer
  holds its jail.** An answer over a bound (`capacity`), a malformed or oversized
  reply (`invalid`) or a record with a zero TTL (`zero_ttl`) repeats on every ask.
  Such an exclusion now leaves the line without a ban instead of holding it. A
  network or resolver failure still holds the line until a definite answer, as
  before. A TCP connection the resolver closes is now reported as `unavailable`,
  not `invalid`, and a UDP datagram too short to carry the query's id is ignored
  instead of ending the lookup.
- `journal` **A `journalctl` run that exits 0 is a success even when it writes to
  stderr.** Any stderr output paused the jail's journal source. The exit status now
  decides: the run's entries are processed and its cursor saved, the stderr text is
  discarded unread, `fail2zig jails --output json` reports `source_stderr_present`,
  and the daemon logs the byte count at most once a minute. A non-zero exit, a
  signal or the 5-second deadline is still a failure, retried and then paused.
- `admin` **A manual ban in a log-only jail is refused when another jail enforces.**
  `fail2zig ban` refused a log-only jail only when no jail enforced, so in a mixed
  configuration it installed the ban. It now checks the selected jail: the request
  is `rejected` with exit 1, the audit records the refusal, and nothing is stored or
  sent to the firewall, for an address and a network alike.
- `sources` **A glob that matches more than 8 files no longer pauses the jail.** A
  jail still reads at most 8 files. Files it already reads keep their places and
  checkpoints, free places go to new matches in path order, and `fail2zig status`
  shows the rest in a `Limited:` row with the number of unread files. While files
  wait, a file read to its end that has not grown for 5 minutes gives up its place
  but keeps its saved position, also across restarts, and is read from where it
  stopped if it grows again, so rotated copies no longer keep new logs unread. The entry and depth limits of discovery still pause the
  source.
- `sources` **A rename-rotated copy that still matches the glob is not read again
  from its start.** After a restart, a rotated copy such as `auth.log.1` whose old
  path held a new file lost its saved position and was attached as a new match,
  read from byte zero in dated logs, which counted its failures a second time. It
  now keeps its saved position and is recognised by device and inode under its new
  name; it is read again only from where it stopped, if it grows.
- `socket` **One control connection is kept for administrators, and a refused
  connection says why.** Members of the service group could hold all 8 socket
  connections and refuse `fail2zig` commands from root. The last free connection
  is now kept for root and the daemon's uid. A connection without a slot gets
  `daemon busy: all control connections in use; retry` and `fail2zig` exits 3 with
  that message; it used to report a malformed response.
- `socket` **Restoring the socket directory's mode restores admin access without a
  restart.** A running daemon whose socket directory is opened to others refuses
  new connections and reports the `admin` component `degraded`. After the owner
  and mode were restored it stayed refused until some command connected, so
  `/api/health` kept answering 503. The daemon now checks the path every second
  while it refuses, and resumes on the same socket within a second of the repair.
- `admin` **`list` no longer fails on its first page while bans change.** A ban
  added or released while the daemon copied the first page made it answer 409,
  `cursor expired or observation changed; restart pagination without a cursor`,
  though no cursor was sent. The daemon now copies a page sent without a cursor
  again from the new ban set, up to 3 attempts. If the bans keep changing past
  that, it answers 409, `ban set or configuration changed during the query; run it
  again`. Only a query that sent a cursor is told to drop it.
- `admin` **After `applied`, `list` shows the change.** A `ban` or `unban` could
  answer `applied` before `list` showed the new state. A command that changes
  bans now replies once the ban list is updated. If that update fails, the
  outcome is `partial` (exit 4): the change is confirmed in the kernel and `list`
  does not show it yet.
- `filters` **Apache 2.4 authentication failures are counted.** `apache-auth` and
  `apache-overflows` missed failures in Apache 2.4's default error-log format,
  which puts a message ID such as `AH01617:` after the `[client address:port]`
  field. `apache-auth` now counts Basic authentication failures (AH01617), unknown
  users (AH01618) and Digest password mismatches (AH01792 and AH01794), as well as
  the older messages without IDs, and `apache-overflows` reads the same client
  field.
- `sources` **A log created again on the same inode restarts under
  `on_truncation = "restart"`.** When a log was deleted and created again and the
  filesystem gave it the same inode, the source paused with `prefix_changed` even
  though the jail asked for `restart`. It is now read again from the start and a
  loss event is recorded. Under the default `refuse` it still pauses, and status
  names `prefix_changed`.
- `status` **Status no longer offers a repair that cannot work.** For a source
  paused because the start of its file changed (`prefix_changed`), `status`
  printed a `repair-source` command the daemon would refuse. It now says that
  repair does not apply, and JSON shows `repair: null`. A file truncated below its
  saved position still gets the command.
- `nftables` **A deleted firewall table is installed again without a restart.**
  When another program deleted the daemon's nftables table, status kept showing
  the earlier protection as current until the next audit, and that audit failed
  without installing the table again, so only a restart put the bans back. A ban
  removed with `nft destroy element` also stayed in the daemon's view until the
  next audit. Any change to the table by another program now marks protection as
  not current at once; a missing table is installed again and every live ban is
  put back from the state file. Status shows protection unknown with
  `InstallationLost`, then active again, and the log records the loss and the
  re-install.
- `reload` **A reload right after another one applies.** Each applied reload left
  storage rebuilding for a moment, and a reload sent within about 2 seconds was
  rejected with `reload failed before publication: PersistenceUnavailable;
  current generation retained`. It now waits for the rebuild, up to 2 seconds,
  and applies. Past that it is rejected with `reload refused: storage is still
  recovering from the previous change; retry`.
- `reload` **A reload that changes only `log_level` applies it.** It answered
  `noop` and the old level stayed. It now answers `applied` and the new level
  takes effect.
- `reload` **A failed reload says the running configuration was kept only when it
  was.** Every failed reload answered `current generation retained`, including
  one whose commit outcome was unknown. That is now said only for a reload rolled
  back before commit, as `nothing was committed and the running generation is
  kept`. When the outcome is unknown the reply is `uncertain` (exit 5) and asks
  you to check `fail2zig status`.
- `reload` **A refused `reload` prints the daemon's error.** In JSON mode the
  client copied the daemon's error text to standard output as if it were a
  reload report, so a monitor-group member running `fail2zig --output json
  reload` got output that was not JSON; plain and table output showed
  `unparseable`. Such an error now goes to standard error, as
  `{"error":{"code":403,"message":"mutation requires root or daemon uid"}}` in
  JSON mode or as the message itself, with exit 1. `ignore add` and `ignore
  remove` print such an error the same way.
- `systemd` **A failed readiness notification is sent again.** The daemon counted
  `READY=1` as delivered before sending it, so if the send failed, systemd never
  saw readiness and stopped the service at its start timeout. The daemon now
  repeats the send until one succeeds, and logs the first failure and the late
  delivery once each.
- `migration` **A rollback interrupted by a power loss can be finished.** The
  rollback recorded its marker after it moved the restored fail2ban database into
  place, without syncing the staging directory, so after a power loss a rerun
  could not tell that the move had happened. The restored database's SHA-256 is
  now recorded and synced first, and a rerun completes an interrupted move when
  the fail2ban database matches it; a database that changed in any other way
  stays failed. A full disk while recording, or a source directory the process
  cannot search, ends the run as a retryable failure (exit 1) with nothing moved.

### Changed {feat}

- `dns` **Status shows a jail waiting on an unresolved host name.** A jail held by
  a host-name exclusion while the resolver failed looked healthy. `fail2zig
  status` now shows `Waiting: <jail> <path> (DnsUnresolved: <cause>, held
  <age>)`, `fail2zig jails` shows its source health as `waiting (DnsUnresolved:
  <cause>, held <age>)`, and JSON carries `resolver_cause` and `held_ms`.
- `install` **A dry run says what it downloads and runs.** `install.sh --help` and
  the installation guide now state that `--dry-run` downloads and verifies the
  release into a staging directory, runs the verified executable once with
  `--test-config` when a configuration exists, and changes nothing installed.
  The installer logs that run before it starts it.

### Performance {perf}

- `memory` **Lower memory use.** The daemon packs SQLite's page buffers into
  shared blocks. On the lab host with 5,001 bans, the idle daemon uses 143,564 KiB
  of resident memory instead of 164,256 KiB on the same build without the change,
  and with 65,536 bans its peak falls by 12,784 KiB.

### Documentation {feat}

- `docs` **The threat model is published.** `docs/security/` holds the
  [threat model](docs/security/threat-model.md), the guarantees fail2zig makes,
  what it does not guarantee and what it assumes, the threats at each trust
  boundary, every control with what you see when it acts and the proof that shows
  it, and the accepted risks.
- `docs` **The AArch64 release is described as it is checked.** The README and
  the installation, architecture and verification documents now say the AArch64
  executable is cross-built and checked to be a static AArch64 binary, but never
  run, so no runtime or kernel behaviour is qualified on it.
- `docs` **Output formats and warnings are documented.** The references list the
  JSON fields of `list` and `history` items and of `config --output json`, where
  durations are whole seconds. They also give the warnings that
  `--validate-config` and start log for a deprecated `backend` key or a state
  file on volatile storage, and the start-up steps the daemon reports to systemd.
- `docs` **Source limits are documented.** The configuration reference now states
  the journal reader's 5-second deadline, retries and pause, the 1-second wait
  after an empty read, the 2,048-byte limit on decoded text, the 8-file and
  discovery limits for globs, and each DNS reply bound with its cause. A lookup has
  one repeated question in total within its 4 seconds, not two attempts of 2 s
  each.

## 0.4.12 — 2026-12-01

**A start-up fix for thousands of bans; built with Zig 0.17.1 for x86_64 and aarch64**

A fix and toolchain release. A daemon that had to put thousands of bans back into
the kernel at start could refuse to start in 0.4.11; it now starts, and it starts
and restarts faster. fail2zig is now built with Zig 0.17.1 and released for x86_64
and aarch64 only. The installer can upgrade an existing installation again, and
`rule-test` and ban tables are faster on large inputs. The state format is
unchanged from 0.4.10, and how bans are detected and enforced is unchanged.

### Removed {fix}

- `release` **ARM hard float and MIPS are no longer released.** A release ships
  `x86_64-linux-musl` and `aarch64-linux-musl` and has 10 assets. On any other
  architecture the installer stops before changing anything. Hosts on
  `arm-linux-musleabihf`, `mips-linux-musleabi` or `mipsel-linux-musleabi` stay on
  0.4.11.

### Changed {feat}

- `build` **Built with Zig 0.17.1.** Building from source needs Zig 0.17.1 instead
  of 0.14.1. Commands, configuration and the state format are unchanged.

### Security {sec}

- `storage` **Updated embedded SQLite from 3.53.4 to 3.54.1** to include
  upstream security fixes. None of the fixed flaws can be reached from logs,
  configuration or the administrative socket.

### Fixed {fix}

- `startup` **The daemon starts when it must restore thousands of bans.** At start
  the daemon recorded the kernel's acknowledgement of each group of up to 1,024
  restored bans in one storage transaction. With thousands of bans that
  transaction could exceed its work limit: the daemon stopped with `startup
  recovery failed: Interrupted; refusing to start`, and systemd restarted it in a
  loop. Acknowledgements are now recorded in groups of at most 64. On the lab
  host, a 5,001-ban state on which 0.4.11 failed 34 of 34 attempts starts in
  16.5 seconds. ([#134](https://github.com/ul0gic/fail2zig/issues/134))
- `install` **The installer upgrades an existing installation again.** From v0.4.9
  to v0.4.11, the installer's download path refused every host that already had a
  configuration, with `configuration does not validate with this release`, even
  when the configuration was valid: it ran the downloaded executable before making
  it executable. It now runs the check, and when a configuration is invalid it
  shows the validator's own message.
  ([#133](https://github.com/ul0gic/fail2zig/issues/133))

### Performance {perf}

- `startup` **Faster start and restart with many bans.** Start-up no longer pauses
  between its checks of each log source, and repeats less work while it restores
  bans. On the lab host, restarting with 5,001 bans takes 3.4 seconds instead of
  18.7 seconds with 0.4.11.
- `rule-test` **Large files are much faster.** Testing a rule against a
  400,000-line sshd log takes 1.7 s instead of about 9 s with 0.4.11. The result
  is the same.
- `list` **Ban tables are written in blocks.** `list` and `history` tables went out
  one cell and one padding space at a time. On the lab host, `list` of 5,001 bans
  into a terminal takes 0.28 s instead of 0.65 to 0.94 s. The output is unchanged.

## 0.4.11 — 2026-11-17

**`history` keeps working after retention, and the documentation an operator needs**

A fix release. `history` no longer fails once retention has removed the first
record, a WebSocket endpoint that never served events is gone, and the
documentation gains a troubleshooting guide, an FAQ and uninstall steps. The state
format is unchanged from 0.4.10, and how bans are detected and enforced is unchanged.

### Fixed {fix}

- `history` **`history` works after retention has pruned.** With no `--cursor`,
  `history` failed with `500 query source failed` once `history_retention` had
  removed the first record, which on the default configuration is about a day
  after a host's first ban. It now starts at the oldest retained record. No stored
  data was lost. ([#131](https://github.com/ul0gic/fail2zig/issues/131))
- `history` **An expired cursor says so.** A cursor that points before the oldest
  retained record answers 409, `cursor expired or observation changed; restart
  pagination without a cursor`, instead of the same 500.

### Removed {fix}

- `http` **`/events` is gone.** The endpoint only ever answered `400 websocket not
  enabled`; no release served an event stream. It now answers 404 like any unknown
  path.
- `config` **`websocket_max_clients` is deprecated.** The key had no effect. It is
  still accepted, so an existing configuration starts, and it logs a warning that
  asks you to remove it. The fail2ban importer no longer writes it.
- `release` **One notice file fewer.** A release now has 13 assets:
  `COPYING.date-profile` is no longer shipped, and the installer removes a copy
  left by an earlier release.

### Documentation {feat}

- `docs` **Troubleshooting.** A new guide maps each startup refusal, degraded
  cause, paused source and refused command to its cause and the command that
  resolves it.
- `docs` **FAQ, uninstall, log rotation and security modules.** New pages and
  sections answer the common questions, remove an installation completely, rotate
  the daemon's own log file under the shipped unit, and state the SELinux and
  AppArmor position.
- `docs` **Complete key and flag reference.** The configuration manual gains the
  twelve keys it lacked, including `timestamp` and the time zone keys, and
  `rule-test` documents `--journal-since` and `--journal-executable`.
- `docs` **Migration flag corrected.** An enabled jail is refused while
  `compatibility_pending` is true; `compatibility_manifest` blocks nothing by
  itself. The reference said either did.

## 0.4.10 — 2026-11-16

**A state file that stays bounded and a source that resumes by itself**

A storage release. A log source picks up again by itself after a wait or a storage
failure, `jails`, `status` and the storage cause tell the truth, the state file no
longer grows with every log line read, and a full state file costs new bans for a
while instead of stopping protection. How bans are detected and enforced is unchanged.

### Fixed {fix}

- `sources` **A source resumes without a restart.** After an ordinary wait or a storage
  failure on a log that kept growing, the source reads on from where it stopped, keeps
  the time it first received the line and counts the line once. In 0.4.9 the jail
  admitted no new bans until the daemon was restarted.
- `jails` **`jails` agrees with `status` after a restart.** Both read the same clock, so
  `jails` no longer shows protection as unconfirmed while `status` shows it active.
  ([#128](https://github.com/ul0gic/fail2zig/issues/128))
- `status` **The real storage cause.** A storage failure in the middle of a batch of
  records is reported as `StorageFull`, `Busy`, `StorageIo` or `ReadOnly`, not as
  `RestoreRequired`. When a jail is unhealthy, `Cause:` names that jail's source error
  instead of `unknown`, and the source appears as a `Waiting:` or `Broken:` row.
- `storage` **The state file stops growing with log volume.** The table that kept one row
  for every log line read is gone. A record is kept only while something needs it, and
  the transaction that admits a source's next records deletes the ones before them.
- `enforcement` **Firewall evidence is settled only from a fresh reading.** Settling a
  pending removal from an older cached firewall reading could store evidence dated
  before the action it settles, and every later start refused with `InvalidEffect`. The
  daemon takes a new reading first and the store rejects such a write.
- `enforcement` **Each jail's ban ends at its own time.** When two jails ban the same
  address, the shorter ban's bookkeeping ends at its own deadline while the longer ban
  stays in the firewall.
- `reload` **A removed jail can return with changed settings.** Adding a jail back with a
  different `maxretry` or `bantime` while another jail still bans the same address no
  longer stops enforcement work, and removing a jail deletes its source bookkeeping.
- `unban` **A shared unban reports `applied`.** `unban --jail` on a ban that another jail
  also holds returns `applied` once that jail's hold is released, while the other
  jail's ban stays in the firewall; it returned `partial` (exit 4) before.
- `sources` **An undated log starts at its end.** A log whose lines carry no timestamp,
  with no saved position, is read from its end when first found, so old lines are not
  counted as new; a file that appears later under the same pattern is read from its
  beginning.
- `configuration` **Quoted jail names.** `[jails."my jail"]` and `[jails.'my jail']` name
  the jail by the text between the quotes; a double-quoted name with a backslash is
  refused.
- `docs` **Example escalation doubles.** `deploy/fail2zig.toml.example` sets
  `bantime_increment_factor = 2` with multiplier 1, so repeat bans double up to the
  one-week cap; before, every repeat ban was a constant two hours.
- `docs` **Documentation follows the code.** `migrate status` lists its required
  `--backend`, `repair-source` lists exits 3 and 5 of its online form, the jail-name
  and `logpath` rules state what validation accepts, and the migration continuity page
  states that cutover carries no log position.

### Added {feat}

- `status` **Used pages.** `status` adds `Used pages: <used> of <pages> allocated`, JSON
  adds `state_file_used_pages` and `/metrics` adds `fail2zig_state_file_used_pages`:
  the pages in use, without the free pages the file keeps for reuse.
- `storage` **A page budget for the state file.** New work waits once used pages, plus
  the pages owed to bans and actions already admitted, reach 262,144 pages (1 GiB).
  Sources show `waiting (StorageCapacity)` without pausing; a manual `ban`, `ignore add`
  and a new `reload` are rejected with that cause; expiry, unban and cleanup keep
  writing and installed rules stay enforced. Under pressure the daemon gives up
  consumed history and memory first, counts and logs it, starts on a full file and
  resumes intake by itself. SQLite's own limit is 64 MiB higher. [Read the resource
  boundaries](docs/architecture.md#resource-boundaries)
- `recovery` **`repair-effect-evidence`.** An offline command that checks a stopped state
  for firewall evidence dated before its action and, with `--apply`, returns those
  actions to pending after writing a private backup. [Read the upgrade
  guide](docs/guides/upgrading.md)
- `escalation` **Capped per-address memory.** Escalation memory and retired retry rows
  hold at most 65,536 rows each. At the cap the least recently written address without
  a live ban is forgotten and logged; a ban never waits for a memory row.
  `bantime_increment_decay = 0` still disables forgetting by time.

**Schema 29 upgrade** On first start, a v0.4.9 state (schema 28) upgrades to schema 29
after `<state_file>.pre29-backup` is written; v0.4.8 and v0.4.7 states take their
earlier steps first. The step copies the whole state once for the backup, needs free
disk of twice the file plus 32 MiB, and drops the per-line table, so a state 0.4.9
filled recovers its pages. A start killed during the copy heals by itself; a start
killed between the backup's rename and the commit needs the operator step in the
[upgrade guide](docs/guides/upgrading.md). v0.4.9 and older refuse schema 29 with
`UnsupportedSchema`; rollback restores the backup with the v0.4.9 binary.

**Known limits** New work waits before the file is physically full. Under page
pressure, history and escalation memory can be given up before `history_retention`
would remove them. A full filesystem is outside the page budget: the daemon pauses
with `StorageFull` and recovers when space returns, but does not start on a full
filesystem. With the per-line table gone, a line counts twice if a defect or a manual
edit moves a source position backwards.

## 0.4.9 — 2026-10-26

**Matched lines in history, configured paths and many-jail startup**

A hardening release. `history` and `list` show the log line that triggered each
ban, every tool takes its paths from the configuration, and configurations with
more than ten jails start under the shipped service unit. How bans are detected,
enforced and stored is unchanged.

### Added {feat}

- `history` **Show what triggered a ban.** `history --details` and `list --details` show
  the stored matched line for each event, wrapped onto continuation rows in the terminal
  and complete in JSON as `matches`. `history_max_matches` (default 10, global and per
  jail) sets how many lines are kept per address; `0` keeps none.
  ([#123](https://github.com/ul0gic/fail2zig/issues/123))
- `status` **Missing log sources in `status`.** A configured log path with no file
  appears as a `Missing:` row, and JSON adds `missing_sources`.

### Changed {feat}

- `paths` **Configured paths are used everywhere.** Administrative commands and `migrate`
  use the configured `socket_path` when `--socket` is not given. A start refused because
  the service cannot write a configured directory names the directory and the unit
  override that grants it. The installer accepts a custom `state_file` and `socket_path`
  and prints the exact unit override; no fail2zig tool edits the unit.
  ([#124](https://github.com/ul0gic/fail2zig/issues/124))
- `startup` **More than ten jails start under the shipped unit.** The daemon raises its
  open-file soft limit to the hard limit the service grants, up to `native_fd_ceiling`,
  whose default is now 8192. 0.4.8 refused such configurations with `NativeFdAdmission`.
- `jails` **Large jails are disabled and removed in bounded steps.** The release of a
  jail's bans resumes after a restart, so a jail holding tens of thousands of bans no
  longer stops startup or reports done early.

### Security {sec}

- `http` **`/api/bans` returns 403.** Ban lists, history and firewall inventory over the
  socket require uid 0 or the daemon's uid; `fail2zig` group members keep aggregate
  status and metrics. Monitoring that read `/api/bans` must use `fail2zig list` as root.
- `sshd` **The SSH client address comes only from the connection's own field.** An
  address inside a user name or other client-supplied text no longer selects who is
  banned.

### Fixed {fix}

- `dns` **DNS cache space is freed when results expire,** including across restarts, for
  custom rules that resolve host names.

**Schema 28 upgrade** On first start, a v0.4.8 state (schema 26) upgrades to schema 28
after `<state_file>.pre27-backup` is written; a v0.4.7 state takes the v0.4.8 step
first. The step adds columns and tables only, so its time does not grow with the state.
v0.4.8 and older binaries refuse schema 28 with `UnsupportedSchema`; rollback restores
the backup with the v0.4.8 binary.

**Known limits** Above about twenty jails the default `native_memory_ceiling_mb` (512)
refuses startup with `NativeMemoryAdmission`; raise it for larger configurations. A
file write refused near the state file's size cap can be reported as `RestoreRequired`
instead of `StorageFull`.

## 0.4.8 — 2026-10-22

**Capacity, log lifecycle and parity**

Built on the report of a production install whose PortSentry jail stalled at 2,048 bans.
All jails share one pool of 65,536 tracked addresses and 65,536 live bans, a missing log
is told apart from a truncated one, every ban carries a visible origin, and a healthy
stop leaves installed rules in the kernel.

### Capacity and log lifecycle {feat}

- `capacity` **One shared tracking pool.** 65,536 tracked addresses and 65,536 live bans
  across all enabled jails, not per jail. A live ban holds no tracking entry. A jail
  that reaches a limit shows `waiting (RetryCapacity)` in `jails` and resumes as room
  frees instead of pausing. ([#117](https://github.com/ul0gic/fail2zig/issues/117))
- `file input` **A missing log is not a truncation.** A log absent at start or deleted
  while the daemon runs shows `missing (FileNotFound)` in `jails`; the source stays
  healthy, protection is not degraded, and reading resumes when the file appears.
  Truncation and replacement remain continuity-loss events under `on_truncation`. [Read
  the log file lifecycle](docs/guides/log-lifecycle.md)
  ([#118](https://github.com/ul0gic/fail2zig/issues/118),
  [#107](https://github.com/ul0gic/fail2zig/issues/107))
- `storage` **State file ceiling raised to 1 GiB.** Was 256 MiB. `status` shows the file
  size and page use against the ceiling and the tracking pool against its limits. The
  file never shrinks; freed pages are reused inside it.

### Configured bans and origins {feat}

- `policy` **Configured ban lists with a visible origin.** `banip` in `[defaults]` and
  per jail bans addresses and CIDRs while they are listed, applied at start and on
  `reload`. Every ban carries one origin, `detection`, `manual` or `config`, shown by
  `list`, `history` and `firewall show`; `list --origin` filters on it. `ban` and
  `unban` on a config ban are refused.
  ([#103](https://github.com/ul0gic/fail2zig/discussions/103))
- `exclusions` **Timed entries and expiring exclusions.** `banip` and `ignoreip` entries
  take an optional duration (`"198.51.100.0/24 1d"`) that runs once from first apply.
  `ignore add --for` records an exclusion that lapses on its own, `ignore list` shows
  EXPIRES, and `ignoretime` sets the default life of an entry without one.
- `safety` **Lockout guard and `ignoreself`.** The host’s own addresses join every
  jail’s ignore list with source `self`. `ban` refuses a loopback, host or SSH-peer
  address before it opens the socket and names `--force` as the override. The guard is a
  client-side refusal, not an ignore rule.
- `escalation` **Escalation decays.** `bantime_increment_decay` (default 30 days,
  measured from the ban’s end) resets escalation to the base `bantime`; `0` disables it.
  After a manual `unban`, failures count from zero while escalation memory is kept.

### Operator commands {feat}

- `repair` **`repair-source` runs online.** Through the daemon’s socket while it is
  running, with the same token and durable outcome as the offline form, so acknowledging
  a loss no longer withdraws any jail’s rules.
- `reload` **Jails are added and removed on `reload`.** An added jail starts in the same
  reload; a removed jail’s bans are lifted, its elements removed and its history kept.
  One invalid jail rejects the whole reload and leaves every running jail unchanged.
- `firewall` **`firewall withdraw`.** Removes every rule the daemon realized and holds
  enforcement off until the next start; `status` reports `DEGRADED (FirewallWithdrawn)`.
  Run it before stopping when the table must be empty.
- `diagnostics` **`support-bundle` and per-jail metrics.** One redacted JSON file for a
  bug report, with addresses hashed unless `--include-addresses` is given. New series
  `fail2zig_jail_bans_active`, `fail2zig_jail_bans_total`,
  `fail2zig_jail_failures_counted_total`, `fail2zig_jail_ignored_detections_total`,
  `fail2zig_jail_source_state`, `fail2zig_jail_pool_evictions_total`,
  `fail2zig_state_file_bytes` and `fail2zig_state_file_pages`.
- `logging` **Audit lines, JSON logs and help everywhere.** One audit line per mutation
  with target, caller UID and outcome. `log_format = "json"` writes one JSON object per
  daemon log line. Every command has `help <command>` or `--help`; a mistyped command
  exits 2 with a suggestion. Refusals that are not outcome objects go to standard error.
- `security` **Threat model published with the source.** `docs/security/threat-model.md`
  records assets, trust boundaries and each threat with its control. [See the site
  threat model](docs/security/threat-model.md)

### Kernel-confirmed enforcement {perf}

- `nftables` **Installs confirmed by the kernel, drift by events.** Each install batch
  is confirmed by the kernel’s acknowledgement and drift is detected from nf_tables
  change events, with a full audit of the owned set every 60 seconds instead of a
  readback after every mutation. On Debian 13 (kernel 6.12, 8 vCPU, 16 GiB),
  idle CPU use at 65,536 installed bans fell from 21 % to 12 % of one core.
  At 20,000 bans it measured 3.5 %.
- `ingest` **Grouped commits and batched installs.** Admitted records commit in groups
  with one fsync and pending bans install in batches on all three backends. Ingest
  through one file source went from 5 to 79 records per second on the same host, with
  bans enforced inside the burst and no acknowledged record lost or re-read after `kill
  -9`.
- `restart` **Installed rules survive a healthy stop.** Every element carries its kernel
  timeout, so a stop at 65,536 bans takes about one second, and a restart reinstalls
  live bans in batches: readiness in 373 s at 65,536 bans on the same 8 vCPU host. These
  are measurements on that host, not guarantees.

**Schema 26 upgrade** On first start, schema 25 upgrades to 26 in one transaction after
`<state_file>.pre26-backup` is written; the backup needs free space of twice the
database size plus 32 MiB and an existing backup refuses the start. Every existing ban
gets origin `detection`. v0.4.7 is the only supported upgrade source; a v0.4.6 state
goes through v0.4.7 first. v0.4.7 and older binaries refuse schema 26 with
`UnsupportedSchema`; rollback restores the backup with the v0.4.7 binary. See the
[installation guide](docs/operations/installation.md) and [upgrade
guide](docs/guides/upgrading.md).

**Behavior changes** The default `native_memory_ceiling_mb` is now 512; a configuration
that sets 256 explicitly must raise it or the daemon refuses with
`NativeMemoryAdmission`. A healthy stop leaves installed rules in the kernel and no
longer unbans anyone; run `firewall withdraw` first for an empty table.

**Known limits** `status` does not yet list a missing log; `jails` and
`fail2zig_jail_source_state` do. The per-ban footprint did not shrink (about 6 to 7 KiB
of state per live ban). The full-pool eviction path is proven on the component rig only.
Event-driven drift detection is nftables-only; ipset and iptables keep their readback
cadence. Large curated lists are not a job for bans; a list loader is under design in
discussion #120. Live qualification is x86_64 only.

## 0.4.7 — 2026-10-14

**Stabilization at 2,000 bans**

Built on the reports from a production install running 2,000 bans. Idle CPU at that size
drops from about 56 % of one vCPU to under 3 %, a healthy stop takes one second instead
of 49, file sources that lose data on a reboot resume under a per-jail policy, and
per-jail exclusions are managed at runtime. v0.4.7 is the oldest supported release and
the required hop for a v0.4.6 state before v0.4.8.

### Steady-state cost {perf}

- `idle` **Idle CPU at 2,000 bans under 3 %.** The jail view is published only when it
  changes, effect owners are confirmed by key lookup, and the journal source waits one
  second after an empty poll instead of spawning `journalctl` seven times a second.
  Measured on a one-vCPU, 4 GiB Debian 13 host with 2,000 nftables bans: mean 2.61 %,
  maximum 6.0 % over five minutes.
  ([#99](https://github.com/ul0gic/fail2zig/discussions/99),
  [#108](https://github.com/ul0gic/fail2zig/issues/108))
- `stop` **A healthy stop takes one second.** Realized rules are withdrawn in batches:
  about one second in 32 turns instead of 49 seconds in 2,000 at 2,000 bans.
  ([#109](https://github.com/ul0gic/fail2zig/issues/109))

### Operator control {feat}

- `file input` **Per-jail `on_truncation` policy.** `refuse` (the default) pauses the
  source until `repair-source` acknowledges the loss while the daemon keeps running;
  `restart` resumes at the new start of the file and records a durable continuity-loss
  event. Both cover a log truncated in place and a log replaced after its previous file
  is gone, as PortSentry does at every start. `status` lists paused sources and loss
  events. ([#98](https://github.com/ul0gic/fail2zig/issues/98),
  [#112](https://github.com/ul0gic/fail2zig/issues/112))
- `exclusions` **Runtime exclusions.** `ignore add`, `ignore remove` and `ignore list`
  manage per-jail entries that survive restart and reload and merge with the configured
  `ignoreip`. An existing ban stays until its deadline unless `--unban` is given. Each
  jail holds at most 128 entries, configuration and runtime combined.
  ([#103](https://github.com/ul0gic/fail2zig/discussions/103))
- `reload` **`ignoreip` edits apply with a reload.** Literal ignore-list edits no longer
  return `restart_required`, and a jail can be added or enabled on an existing state
  without recreating it. ([#110](https://github.com/ul0gic/fail2zig/issues/110),
  [#113](https://github.com/ul0gic/fail2zig/issues/113))
- `portsentry` **Stealth and UDP detection qualified.** PortSentry 2.0.7 `--stealth -m
  pcap -i <interface>` detection for TCP SYN, FIN, NULL and XMAS scans and for UDP, in
  addition to `--connect`, each through ban, blocking while banned and expiry. Legacy
  1.2 and other 2.x versions stay unqualified. [Read the setup
  guide](docs/guides/portsentry.md)
  ([#75](https://github.com/ul0gic/fail2zig/discussions/75))

### Fixes {fix}

- `storage` **Committed receipts are cleaned behind held bans.** Held receipts are set
  aside and deleted once their ban and retry window end, and everything behind them is
  cleaned in order. Long or permanent bans previously retained every receipt behind the
  oldest live ban until the state cap paused ingestion.
  ([#104](https://github.com/ul0gic/fail2zig/issues/104))
- `enforcement` **An expired lease is never dispatched.** A ban whose lease had already
  ended was re-sent with a past deadline, refused by nftables and treated as backend
  uncertainty, which paused ingestion under short ban times. Such an owner now takes the
  expiry path. ([#111](https://github.com/ul0gic/fail2zig/issues/111))
- `file input` **A recreated log resumes.** A log recreated while the daemon runs is
  read without loss, and the old, unlinked file retires instead of counting against the
  source limit. ([#114](https://github.com/ul0gic/fail2zig/issues/114))
- `nftables` **Coherent set readback.** The set is read back as one coherent netlink
  observation and an interrupted dump is retried instead of trusted; `stats` reports the
  retries.

**Schema 25 upgrade** On first start, a state last written by v0.4.6 (schema 24)
upgrades to schema 25 after `<state_file>.pre25-backup` is written; the upgrade needs
free space of twice the database size plus 32 MiB and resumes if interrupted. v0.4.6 was
the only supported upgrade source for this release, and rollback restores the backup
with the v0.4.6 binary. Saved detection generations are rekeyed once at the first start.

**Known limits at 0.4.7** The state file was capped at 256 MiB (raised to 1 GiB in
v0.4.8) and never shrinks. A stopped daemon left its empty reserved nftables table, so a
second installation on the same host refused to start with `ForeignState`. At 2,000 bans
one status sample in 300 could report protection knowledge about five seconds old during
idle; stale status is not confirmation of current kernel protection. Admin refusals were
printed on standard output (moved to standard error in v0.4.8). Live qualification is
x86_64 only.

## 0.4.6 — 2026-09-28

**Clearer operator commands and output** (retired: downloads and tag removed)

Sort ban lists numerically, inspect published runtime statistics on demand, and
distinguish configured jail mode from observed protection. Command output and help are
clearer.

### Operator commands {feat}

- `ban lists` **Optional numeric IP sorting.** `fail2zig list --sort` orders IPv4 before
  IPv6 in table, plain and JSON output. The default order is unchanged.
- `diagnostics` **Runtime statistics on demand.** `fail2zig stats` and `stats --details`
  show the worker's published snapshot, its age and counters accumulated since daemon
  start.

### Output clarity {fix}

- `jails` **Configured mode and observed protection are separate.** Unknown ban counts
  remain unknown, and detailed jail information stays complete on narrow terminals.
- `logging` **Quieter routine logs.** Periodic effect-view diagnostics now log at debug
  level; use `stats` when needed.

**Upgrade** Upgrading from v0.4.5 keeps schema 24. Upgrade and restart the daemon to use
`stats`. See the [installation guide](docs/operations/installation.md) and [upgrade
guide](docs/guides/upgrading.md).

## 0.4.5 — 2026-09-27

**Storage recovery and protection continuity** (retired: downloads and tag removed)

Repairs load-triggered storage intervention, populated-state restart and recovery after
a truncated file source. Expiry cleanup and firewall readback handling improve under
load; reload and migration rollback preserve other protection owners. No new
integrations.

### Fixes {fix}

- `storage` **Ingestion continues through the reproduced load incident.** Bounded
  retention and recovery work repaired the 199-ban storage intervention. The final
  short-incident qualification covered 210 bans and packet controls; it does not
  establish sustained-load latency.
- `restart` **Populated state restores original ban deadlines.** Startup extends its
  systemd notification timeout while making progress, without reporting readiness early.
- `file input` **Truncated sources have an explicit recovery path.** Offline
  `repair-source` acknowledges a continuity break. It cannot recover log entries lost to
  truncation.
- `firewall` **Less repeated readback and settlement work.** Expiry and cleanup work
  improve under load, and transient backend uncertainty no longer pauses otherwise
  healthy ingestion. nftables, iptables and ipset remain supported.
- `ownership` **Reload and migration rollback retain other owners.** Generation-changing
  reload preserves live bans and absent-owner history; migration rollback releases only
  its own decisions.
- `CLI` **Firewall help lists `--details`.** The already-supported flag now appears in
  `firewall --help` usage.

**Schema 24 upgrade and rollback** On first start, native schema 23 upgrades to 24 after
a coherent pre-upgrade backup is created. Keep that backup with the matching old binary.
Older binaries refuse upgraded state; restoring the backup loses decisions made since it
was taken. Stop the daemon and follow the [installation and upgrade
guide](docs/operations/installation.md). For truncated file input, use the documented
[fail2zig(1) repair-source procedure](docs/man/fail2zig.1); missing logs cannot be
recovered.

**Known limits** A sustained workload on a small HDD-backed VM installed every subject
but had p95 append-to-kernel latency of 57 seconds. A separate 400-ban restart hold can
report stale protection knowledge and degraded status; observed runs retained 400
reported active bans and healthy storage, but the cause and full duration remain under
investigation. Stale status does not confirm current kernel protection. Live-kernel
release qualification is Debian 13 x86_64; the other four architectures have cross-build
and emulated checks.

## 0.4.4 — 2026-09-23

**Recovery, enforcement and retention fixes** (retired: downloads and tag removed)

A bug-fix release for startup on populated state, firewall expiry readback, prompt ban
reconciliation and bounded retry history. No new features or configuration options.

### Fixes {fix}

- `startup` **Populated state recovers at startup.** Removes a stale maintenance fence
  and page-at-a-time delay that could prevent the daemon from becoming ready.
  ([#84](https://github.com/ul0gic/fail2zig/issues/84))
- `firewall` **Expected element expiry stays transient.** Elements that expire between
  readback passes no longer put otherwise healthy enforcement into persistent
  intervention. Structural or foreign firewall changes remain unsafe.
  ([#83](https://github.com/ul0gic/fail2zig/issues/83))
- `enforcement` **New bans continue through reconciliation.** Advances reconciliation
  after full readback and reclaims spent effect records after their live work is
  settled. ([#85](https://github.com/ul0gic/fail2zig/issues/85))
- `storage` **Old retry detail can be reclaimed.** Eligible history is cleared before
  accumulated rows block new decisions. Current owners, retained confirmations and
  unsettled actions stay protected.
  ([#86](https://github.com/ul0gic/fail2zig/issues/86))

**Preserve a coherent rollback backup** Schema remains 23 and the stored record format
is unchanged. Older binaries cannot read checkpoint and marker data introduced in
v0.4.3. Restore a matching binary and coherent state backup for rollback; swapping only
the executable is insufficient. [Read the current upgrade
guide](docs/guides/upgrading.md)

## 0.4.3 — 2026-09-22

**PortSentry scan detection and more resilient ingestion** (retired: downloads and tag
removed)

Connect PortSentry’s scan events to durable fail2zig enforcement, keep processing
malformed file logs, and avoid cleanup failures that could stop affected ingestion.

### Features {feat}

- `portsentry` **A qualified scan-detection recipe.** PortSentry v2.0.7 history-file
  input supports TCP-connect scan detection with IPv4 and IPv6. The Debian 13
  qualification covered nftables bans, expiry and restored connectivity. Ignored,
  pre-threshold and sensor-blocked records are excluded. [Read the setup
  guide](docs/guides/portsentry.md)
  ([#81](https://github.com/ul0gic/fail2zig/issues/81))

### Fixes {fix}

- `storage` **Escalation history cleans up in the correct order.** Fixes SQLite
  foreign-key errors during escalation-history cleanup that could stop affected
  ingestion. ([#79](https://github.com/ul0gic/fail2zig/issues/79))
- `file input` **Malformed encoding no longer stalls file ingestion.** Invalid bytes are
  replaced and processing continues, with source progress preserved and replacements
  reported. Journal input remains strict.
  ([#80](https://github.com/ul0gic/fail2zig/issues/80))

**Preserve your rollback state** Schema remains 23, but older binaries cannot read the
extended processor checkpoints and marked dispositions. Rollback requires a coherent
pre-upgrade state backup and its matching binary. Swapping only the executable is
insufficient. [Read the current upgrade guide](docs/guides/upgrading.md)

## 0.4.2 — 2026-09-21

**Firewall observability and clearer operator diagnostics** (retired: downloads and tag
removed)

See what fail2zig intended to install, what its latest firewall inspection verified, and
where fail2zig-owned protection is attached.

### Features {feat}

- `firewall` **Read-only firewall observation.** `firewall show` reports the daemon’s
  latest retained inspection of fail2zig-owned kernel protection without refreshing,
  repairing or changing firewall state.
- `commands` **Expandable operator tables.** `--details` expands table output for
  `status`, `jails`, `list` and `firewall show` with identifiers, thresholds, counters
  and verified structure or placement when available. Plain and JSON output are
  unchanged by the flag.
- `nftables` **Native kernel inspection.** nftables observation communicates directly
  with the kernel and does not require the `nft` executable.

### Diagnostics and maintenance {fix}

- `health` **More stable protection-health reporting.** Routine worker activity retains
  the last verified protection view, while actual storage, source, clock, expiry and
  firewall-readback faults remain visible.
- `maintenance` **Focused cleanup and test fixes.** Matching client and daemon versions
  render more clearly, cleanup no longer treats ignored or unenforceable evidence as
  retry work, and startup/import test coverage is tighter.

**Observation boundary** This is a bounded retained snapshot of fail2zig-owned
protection in the daemon’s current network namespace—not a live ruleset scan or proof of
packet reachability. A successful query means the request was answered, not that
protection is healthy. [Read the command
reference](docs/reference/cli-fail2zig-client.md#firewall-observation)

## 0.4.1 — 2026-09-18

**Reliable SSH journal startup and better diagnostics** (retired: downloads and tag
removed)

Built-in SSH journal jails can again discover trusted executable paths when no explicit
profile is supplied, while status and startup failures provide more useful causes.

### Fixes {fix}

- `journald` **Trusted SSH executable discovery restored.** Built-in SSH jails use a
  bounded catalog of standard root-owned executable paths when `journal_executables` is
  omitted. Explicit profiles remain exact overrides; custom journal rules still require
  one.
- `diagnostics` **Actionable startup and health causes.** Status, jail, storage and
  firewall diagnostics retain more context, including source failures, journal child
  results and saved backend or namespace conflicts.

## 0.4.0 — 2026-09-16

**One executable. Durable native state.** (retired: downloads and tag removed)

Daemon and administration now share one executable. Native SQLite persistence keeps
source progress and protection state durable, configuration accepts readable durations,
and the service runs under a dedicated account.

**Upgrade note** There is no automatic converter for 0.3.0 binary state. Preserve the
old installation for rollback and plan the protection transition. This is separate from
supported fail2ban schema-4 migration. The installer never starts or restarts services;
custom state paths require explicit handling. [Read the current upgrade
guide](docs/guides/upgrading.md)

### Features {feat}

- `commands` **Daemon, administration and migration in one executable.** Use `fail2zig
  <command>` instead of `fail2zig-client`. The same binary includes offline `rule-test`
  and the supported inspect/snapshot/plan/validate/cutover/status/rollback workflow. No
  separate client asset ships.
- `persistence` **Native runtime state moves to embedded SQLite.** Durable receipts,
  source checkpoints, retries, protection ownership, effect intent and confirmed history
  share one store. Pinned SQLite C is statically embedded; no database server, SQLite
  CLI or shared SQLite library is required.
- `configuration` **Readable configuration durations.** Use quoted values such as
  `"24h"` and `"1h30m"` for bantime, findtime, escalation cap and jitter. Integer
  seconds remain valid. Only bantime accepts `"permanent"`; CLI duration and timeout
  arguments remain numeric.

### Service identity {sec}

- `installation` **A dedicated non-login service account.** The unit runs as `fail2zig`,
  with a configurable service/monitor group. Group access is read-only; root or the
  daemon UID administers protection. Guarded offline ownership transitions cover
  verified default native SQLite paths and WAL/SHM siblings.
- `privileges` **Explicit capability and HTTP boundaries.** The daemon retains
  NET_ADMIN, NET_RAW and DAC_READ_SEARCH. NET_RAW supports the iptables ipset extension
  and permits raw IP sockets. HTTP shares these privileges and defaults to loopback;
  disabling metrics removes HTTP/WebSocket while IPC remains available.

### Qualification and limits {fix}

- `release` **Five static architecture builds retained.** Selected live Debian 13 x86_64
  checks preceded the version-only update from the unpublished 0.3.1 candidate. Rebuilt
  0.4.0 artifacts passed native/emulated checks. ARM64, ARM and both MIPS byte orders
  have cross-build, ELF and QEMU smoke evidence; non-x86 hardware enforcement and Ubuntu
  remain untested.
- `known limits` **Keep default loopback ignores.** A matching loopback SSH failure with
  ignores removed can lead to storage intervention. Firewall effects stay in the
  daemon’s current network namespace; custom namespace selectors and service overrides
  that move it between namespaces are unsupported.

## 0.3.0 — 2026-09-09

**More reliable enforcement and recovery** (retired: downloads and tag removed)

Observe-only operation becomes explicit, repeat-offender escalation works on a default
install, and journald polling no longer blocks the event loop. Includes MIPS release
binaries.

**Upgrade note** Older state files load unchanged; the first save writes v4.
Hand-managed configurations may need permissions corrected to `0640`.

Validated on a Debian 13 host with the shipping static binary. Thanks to @mwriter for
the first external bug report (#45).

### Security {sec}

- `config` **Unsafe configuration permissions are rejected.** A world-writable or
  non-root-group-writable `config.toml` is now **refused at load** with its mode and the
  fix (`chmod 0640`); a non-root owner warns. The installer already writes
  0640; hand-managed configs may need the chmod.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))

### Features {feat}

- `firewall` **Explicit observe-only operation when no firewall is available.**
  `on_no_backend = "fail-closed" | "log-only"` (default `fail-closed`). With
  `log-only`, a host with no usable backend runs `DEGRADED` observe-only instead of
  exiting; the cause (missing `CAP_NET_ADMIN`, no nf_tables, transient) is in `status`,
  `/api/status`, `/metrics` and the event stream. A config whose jails are all log-only
  needs no backend and runs unprivileged. Never silent, never the default.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `recidive` **Repeat offenders escalate without a separate log file.** `recidive` is
  fed in-process from confirmed enforced bans in the other jails via a new `internal`
  source. No log file, no `logpath`; the shipped default config escalates
  repeat offenders for the first time.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `config` **Configuration errors point to the exact location.** Errors carry
  `file:line:col`, key and section (`config: /etc/fail2zig/config.toml:37:1: UnknownKey
  (key 'logpaht' in [jails.sshd])`); duplicate keys in a section are rejected;
  `--validate-config` prints one resolution line per jail. `backend` is accepted as a
  deprecated fail2ban alias of `source` (`systemd` → journald) with one warning per use;
  the importer emits `source` (#45).
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `release` **MIPS binaries join the release targets.** `mips-linux-musleabi` and
  `mipsel-linux-musleabi` static binaries (soft-float MIPS32r2), built and smoke-tested
  under qemu in CI. No real-hardware report yet; `install.sh` detects both
  byte orders. ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))

### Performance {perf}

- `journald` **Journald polling stays off the blocking path.** journald polling no
  longer blocks the event loop: `journalctl` runs as a non-blocking child on the loop,
  no threads added. IPC p99 under journald load **4 ms** (was 21 ms).
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `ipc` **Status requests return faster.** Status round-trip p99 **under 1 ms** (was 3–6
  ms): client and response buffers are pooled at startup instead of mapped per
  connection. ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))

### Fixes {fix}

- `state` **Observe-only entries stay unenforced after a restart.** A log-only would-ban
  was persisted as a real ban and **reinstalled in the firewall** by reconcile after a
  restart; expiry then called the backend to unban it. State v4 records
  enforcement; reconcile and expiry act only on enforced entries. v1–v3 files load; the
  first save writes v4. ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `journald` **Journald polling retains entries and closes descriptors.** One file
  descriptor leaked per poll in the loop-driven path, and entries logged
  between service start and the first poll were dropped as history. Both found
  on the real-box gate, both under regression tests.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `persist` **Volatile state paths produce a startup warning.** `state_file` under
  `/run` or tmpfs now warns at startup that state will not survive a restart; every save
  logs path and bytes (found on the demo box after 94 days of silently wiped
  state). State was also saved twice on SIGTERM.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `firewall` **Firewall startup failures explain their cause.** Detection names its
  cause (`KernelUnsupported` / `PermissionDenied` / `Transient`) and the nftables probe
  is a read-only `GETGEN`, so a missing `CAP_NET_ADMIN` is reported at detect time
  instead of as a generic init failure; non-root no longer reads `NotAvailable`. Known
  startup failures exit 1 with the cause and no error-return-trace.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))
- `client` **Client output handles long values and closed pipes.** Every table column
  sizes from its longest value; `Protection: DEGRADED (<cause>)` rendered; a closed
  stdout pipe (`| head`) is a quiet exit.
  ([d45a91d](https://github.com/ul0gic/fail2zig/commit/d45a91d))

## 0.2.2 — 2026-06-06

**Log rotation fixes and clearer jail health** (retired: downloads and tag removed)

Fixes a protection failure when file jails share a directory. Each jail now reports the
log source it actually reads and the health of that source.

**Upgrade note** Drop-in binary replacement. State v2 migrates to v3 on the first
checkpoint. The log-rotation fix affects file sources; journald sources were not
affected.

### Security {sec}

- `watcher` **File jails keep watching after log rotation.** Multiple file jails
  watching the same directory could **silently stop banning after the first log
  rotation** — a real protection failure. inotify dedups the parent-directory
  watch, but the watch table mapped one directory to one jail, so after a rotate the
  other jails stopped consuming events. Affects v0.2.1 and earlier; journald sources
  were never affected. Disclosed via a release-notes security callout; an e2e harness on
  a real host now locks it in.
  ([ced6e0e](https://github.com/ul0gic/fail2zig/commit/ced6e0e))

### Features {feat}

- `status` **Jail status reports the actual source and its health.** Honest per-jail
  capability and health surface. `status`, `/api/status`, `/metrics`, and the
  WebSocket stream now report each jail's *resolved* log source and read-health,
  populated `Total bans` / `Jails` rollups, and a `DEGRADED` state. The SOURCE label
  comes from the live source that owns the jail, so it can't disagree with runtime
  behavior — a journald-only `sshd` jail reports `journald (sshd)`, not the `auth.log`
  it never reads, and a file jail with an absent log shows its configured path so a typo
  stays visible. Observability only; banning logic unchanged.
  ([56cdd51](https://github.com/ul0gic/fail2zig/commit/56cdd51))

### Performance {perf}

- `startup` **Cold startup drops to about 20 milliseconds.** Cold start down to **~20
  ms** (was ~98 ms) via lazy state-tracker initialization — the ceiling-derived
  entry table is allocated on first use rather than at boot.
  ([ced6e0e](https://github.com/ul0gic/fail2zig/commit/ced6e0e))

### Fixes {fix}

- `health` **Detached log sources affect protection status.** File-source read-health
  now drives `DEGRADED` honestly — a structural was-attached→detached signal,
  so quiet, rotating, and not-yet-created logs never false-flag as unhealthy.
  ([ced6e0e](https://github.com/ul0gic/fail2zig/commit/ced6e0e))
- `state` **Lifetime ban counts survive restarts.** `Total bans` is now a persisted
  per-jail lifetime counter. It had been a per-process count that reset on
  restart and could read *less* than `Active` once restored bans came back. It now
  persists (state v2→v3, back-compat seeded), counts new bans only, and stays `≥ Active`
  across restarts; `/metrics` and the human surface read the same value.
  ([56cdd51](https://github.com/ul0gic/fail2zig/commit/56cdd51))
- `firewall` **Backend errors identify the failure.** Backend-unavailable errors now
  carry cause-distinct messages (no kernel nf_tables / missing `CAP_NET_ADMIN` /
  transient), a batch-error fix in `drainAck`, and a clean fail-closed exit with no
  error-return-trace.
  ([ced6e0e](https://github.com/ul0gic/fail2zig/commit/ced6e0e))
- `memory` **Unused memory-budget scaffolding is removed.** Removed the dead
  `BudgetAllocator` / `MemoryPool` byte-budget scaffolding — the state-tracker
  entry cap with eviction is the sole memory-ceiling mechanism, and the docs now say
  exactly that. ([ced6e0e](https://github.com/ul0gic/fail2zig/commit/ced6e0e))

## 0.2.1 — 2026-05-31

**Consistent versions, more precise documentation** (retired: downloads and tag removed)

The daemon and client report consistent versions. Documentation now describes the
state-tracker entry cap and direct nftables integration accurately.

### Fixes {fix}

- `version` **Both binaries use one version source.** Version reporting is consistent
  across every surface. The string had been hardcoded in four places that
  drifted — the shipped v0.2.0 `fail2zig-client` reported `0.1.1`. `build.zig` now holds
  a single `fail2zig_version` injected into both binaries via a generated
  `build_options` module; a regression test pins them to the same source.
  ([fe8a332](https://github.com/ul0gic/fail2zig/commit/fe8a332))
- `cli` **The client displays the daemon version.** `fail2zig-client version` now shows
  the daemon version. The daemon emitted `version` while the client parsed
  `daemon_version`, so the daemon line was silently dropped; the field name is now
  contract-pinned by a test.
  ([fe8a332](https://github.com/ul0gic/fail2zig/commit/fe8a332))
- `docs` **Memory and nftables documentation matches the implementation.**
  Memory-ceiling documentation reconciled with reality: the ceiling bounds the
  state tracker via a ceiling-derived entry cap with eviction, the parser hot path is
  zero-alloc — not a per-component byte budget. Also documented that the **nftables
  userspace package is not required** ; fail2zig programs nf_tables directly via
  netlink, verified on a box with `nft` absent.
  ([fe8a332](https://github.com/ul0gic/fail2zig/commit/fe8a332))

## 0.2.0 — 2026-05-31

**Configured filters and actions take effect** (retired: downloads and tag removed)

Fixes false bans by applying each jail’s configured filter and honoring observe-only
actions. Adds journald sources, ARMv7 binaries, and build-provenance attestations.

**Upgrade note** Unknown filters now fail closed. Review each jail’s configured filter
and action when upgrading.

### Security {sec}

- `filter` **Each jail uses its configured filter.** Critical severity: the runtime
  now applies each jail's **configured filter**. It had been matching every jail with a
  permissive default (`<*><IP>` — "any line containing an IP"), so benign IP-bearing
  lines could ban: sshd's `Server listening on 0.0.0.0` on restart banned
  `0.0.0.0`/`::`, and a successful login counted as an attempt. Unknown filters now
  **fail closed** ; a guard never bans unspecified/loopback addresses.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `release` **Release binaries include build-provenance attestations.** SLSA
  build-provenance attestation on every released binary (verifiable with `gh attestation
  verify`), plus supply-chain hardening of CI: every Action SHA-pinned, the one
  third-party release action replaced with native `gh release create`, per-job
  least-privilege permissions.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `ipc` **Group members can use the local client.** Socket and `/run/fail2zig` are
  chowned to `root:fail2zig` (dir 0750, socket 0660) so `fail2zig`-group members use the
  client without root, matching the SO_PEERCRED model; degrades safely when the group is
  absent. ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))

### Features {feat}

- `source` **SSH jails can read the systemd journal.** journald log source for sshd
  jails. A jail can set `source = journald` (or leave the default `auto`) to
  read auth events from the systemd journal instead of a text logpath — the
  modern-distro path where `/var/log/auth.log` doesn't exist. `auto` resolves by file
  *existence*, so the default sshd jail protects out-of-box on a journald-only host.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `status` **Status distinguishes enforcement from observation.** Enforcement posture in
  `status`: `Protection: active | log-only | mixed`, and per-jail `action`
  + `enforcing` in `jails` — computed from the same resolver the ban path uses, so it
  can't disagree with actual behavior.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `release` **ARMv7 binaries join the release targets.** armv7 (`arm-linux-musleabihf`)
  release binaries now cross-compile and build in the CI + release matrices.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))

### Fixes {fix}

- `action` **Observe-only jails leave the firewall unchanged.** `banaction` is now
  honored at runtime. A `log-only` jail records a would-ban + metrics but no
  longer mutates the firewall or emits `ip_banned`; previously `banaction` was parsed
  and then ignored, so `log-only` jails created real bans.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `install` **Configuration validation works on a fresh install.** Fresh-install
  onboarding: `--validate-config` no longer hard-fails on a missing
  runtime socket dir (created at startup), which broke the documented quickstart on
  every fresh box. Verified on a clean Debian 13 install.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))
- `build` **32-bit ARM builds handle counters and time values correctly.** 32-bit ARM
  cross-compile fixed (#16): metrics u64 counters use a conditional `Counter`
  (lock-free on 64-bit, mutex-guarded on 32-bit), and width-dependent `timeval` casts
  corrected. `mips-linux-musl` remains blocked on a Zig libc limitation.
  ([2de416e](https://github.com/ul0gic/fail2zig/commit/2de416e))

## 0.1.1 — 2026-05-21

**Per-jail settings are applied correctly** (retired: downloads and tag removed)

Retry thresholds and ban durations now follow each jail’s settings. Fractional
ban-escalation values are accepted by the TOML parser.

**Upgrade note** Drop-in binary replacement. State v1 migrates to v2 on the first
checkpoint, with no data loss.

### Fixes {fix}

- `state` **Each jail uses its own thresholds and ban durations.** Per-jail `maxretry` ·
  `findtime` · `bantime` · `bantime_increment` are now actually applied. In v0.1.0 they
  were parsed and accepted but silently ignored — every jail received `[defaults]`.
  Per-jail `StateTracker` instances now route matches through the right thresholds.
  State file format bumped to v2; v1 files migrate on first checkpoint.
  ([7f4b486](https://github.com/ul0gic/fail2zig/commit/7f4b486))
- `config` **Ban escalation accepts fractional values.** TOML parser now accepts
  fractional values for `bantime_increment_multiplier` and `bantime_increment_factor`.
  Both fields are `f64` in the schema, but the parser was reading them as integers —
  `factor = 1.5` for a softer escalation curve now works.
  ([2c5ca20](https://github.com/ul0gic/fail2zig/commit/2c5ca20))

## 0.1.0 — 2026-04-24

**The first public release** (retired: downloads and tag removed)

A static musl binary with compiled log parsers, firewall integration, a local client,
and built-in metrics. Released under AGPL-3.0-or-later.

| Measure | Value | Note |
| --- | --- | --- |
| Parse throughput | 5.96M l/s | 271× target |
| Ban latency p99 | 932 ns | p50 365 ns |
| Binary (musl x86_64) | 877 KB | stripped |
| Resident memory | 22 MB | 64 MB ceiling |

### Features {feat}

- `engine` Single static musl binary · zero runtime dependencies · 877 KB stripped
  ([5a85cc2](https://github.com/ul0gic/fail2zig/commit/5a85cc2))
- `core` epoll / timerfd / signalfd event loop · inotify log watcher with rotation +
  copytruncate handling ([98cd331](https://github.com/ul0gic/fail2zig/commit/98cd331))
- `parser` Comptime-specialized parsers · no regex engine in the process ·
  zero-allocation hot path verified with `FailingAllocator`
  ([ec31dee](https://github.com/ul0gic/fail2zig/commit/ec31dee))
- `firewall` Pure netlink for nftables (no libnftnl, no shell-out) · argv for iptables +
  ipset ([ec31dee](https://github.com/ul0gic/fail2zig/commit/ec31dee))
- `state` Fixed-arena state tracker with three eviction policies · atomic CRC-checked
  persistence · per-IP 128-slot ring buffer
  ([a9e77dc](https://github.com/ul0gic/fail2zig/commit/a9e77dc))
- `config` Native TOML parser + full `--import-config /etc/fail2ban` pipeline ·
  translates filter.d regexes · maps action.d backends · emits validated TOML
  ([3af15fd](https://github.com/ul0gic/fail2zig/commit/3af15fd))
- `filters` 15 built-in comptime filters: sshd, nginx-*, apache-*, postfix / dovecot /
  courier, named, vsftpd, proftpd, mysqld, recidive
  ([3af15fd](https://github.com/ul0gic/fail2zig/commit/3af15fd))
- `cli` `fail2zig-client` — status / ban / unban / list / jails / reload · table, JSON,
  plain output · bash / zsh / fish completions
  ([2130f37](https://github.com/ul0gic/fail2zig/commit/2130f37))
- `metrics` Built-in HTTP/1.1 server · `/metrics` (Prometheus), `/api/bans` (JSON),
  `/events` (WebSocket, RFC 6455)
  ([2130f37](https://github.com/ul0gic/fail2zig/commit/2130f37))
- `demo` Live internet-exposed honeypot at
  [fail2zig.com/demo](https://fail2zig.com/demo) · real sshd + nginx attack surface ·
  three-pane dashboard ([1803321](https://github.com/ul0gic/fail2zig/commit/1803321))
- `release` Static musl binaries for x86_64 + aarch64 · SHA256SUMS · hardened systemd
  unit · `scripts/install.sh` one-shot installer
  ([1340cae](https://github.com/ul0gic/fail2zig/commit/1340cae))

### Security {sec}

- `parser` High severity: IPv4-mapped IPv6 canonicalization closes ban-evasion by
  peer-format flipping ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `ipc` Medium severity: `umask(0o117)` around `bind()` closes the socket-permissions
  race window ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `http` security headers on every response · 5s per-client read
  deadline · 100/sec accept rate cap
  ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `fuzz` Fuzz corpora for parser · IP parser · IPC protocol · TOML config — all with
  `FailingAllocator` to surface unbounded allocation as `OutOfMemory`
  ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `systemd` Hardened unit: `CAP_NET_ADMIN + CAP_DAC_READ_SEARCH` only ·
  `ProtectSystem=strict` · `NoNewPrivileges` · seccomp filter · `systemd-analyze
  security` 2.4 ([7df630f](https://github.com/ul0gic/fail2zig/commit/7df630f))
- `license` AGPL-3.0-or-later · trademark asserted on "fail2zig" name + logo ·
  vulnerabilities reported via GitHub Private Security Advisories
  ([ef16d7c](https://github.com/ul0gic/fail2zig/commit/ef16d7c))

### Performance {perf}

- `bench` Parse throughput **5.96M lines/sec** (271× the 22K target) · ban latency p50
  365 ns / p99 932 ns (1000× under the 1ms target)
  ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `memory` Hard memory ceiling held across 50K unique IPs: 21,845 entries resident,
  15,606 evictions — ceiling never exceeded
  ([8bfc74f](https://github.com/ul0gic/fail2zig/commit/8bfc74f))
- `binary` Static musl binary **877 KB** (x86_64) / **832 KB** (aarch64) — well under
  the 5 MB ceiling ([1340cae](https://github.com/ul0gic/fail2zig/commit/1340cae))

### Fixes {fix}

- `ws` Critical severity: use-after-free in `ws.dispatchFrame` on close / binary
  frames ([b101619](https://github.com/ul0gic/fail2zig/commit/b101619))
- `filter` High severity: sshd filter matched clean disconnects, causing operator
  self-ban during honeypot bring-up
  ([b101619](https://github.com/ul0gic/fail2zig/commit/b101619))
- `state` High severity: restored bans on restart now re-installed into the firewall;
  previously the state tracker held them but the kernel didn't enforce
  ([dc916a9](https://github.com/ul0gic/fail2zig/commit/dc916a9))
- `state` High severity: `bantime_increment` now wired from `[defaults]` to the state
  tracker (was silently ignored)
  ([3d866c7](https://github.com/ul0gic/fail2zig/commit/3d866c7))
- `ws` Broadcast wiring + event schema aligned to the documented `type / ts / payload`
  envelope; dashboard counters now tick in real time
  ([4d75186](https://github.com/ul0gic/fail2zig/commit/4d75186))
- `ipc` daemon and client socket-path defaults unified on
  `/run/fail2zig/fail2zig.sock`
  ([2130f37](https://github.com/ul0gic/fail2zig/commit/2130f37))
- `build` `@bitCast` size mismatch (i128 → u64) resolved via `@truncate`
  ([2130f37](https://github.com/ul0gic/fail2zig/commit/2130f37))
