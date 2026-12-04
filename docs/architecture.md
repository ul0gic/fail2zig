# Runtime architecture

fail2zig is one native executable containing the daemon, administration commands, rule
testing and migration tools. Zig application code statically embeds pinned upstream SQLite C.
Runtime installation does not require Python, a SQLite service, the SQLite CLI or a shared SQLite
library.

Selected live release qualification runs on Debian 13 x86_64 using the stripped
`x86_64-linux-musl` executable. The ARM64
artifact is cross-built and its ELF is checked to be static and stripped; nothing runs
it, so it carries no runtime, real-hardware or kernel-enforcement claim. Journal input uses journald and `journalctl`; iptables
and ipset enforcement use those host tools with fixed argument arrays; nftables enforcement talks
directly to the kernel through netlink. The SSH defaults passed isolated log-only journal-origin and restart checks
on Debian 13 and Ubuntu 24.04, covering split-session and single-executable SSH layouts.
These checks do not qualify Ubuntu kernel enforcement or a full platform release.

## Processing and durable state

File and journal records enter bounded native ingestion. A complete record receives a durable
receipt before processing. Detection, policy, retry state, source progress and enforcement intent
are committed consistently; in-memory publication and source acknowledgement follow the commit.
Original event and receipt times survive retry and restart.

File records are committed in groups. The records that one poll turn of one file source
yields, up to 64, are written in one write transaction (`BEGIN IMMEDIATE`, one savepoint
per record, one `COMMIT`) with one `fsync`. The batch is also bounded by the source's
workspace: about 24 records of the maximum 2,048-byte line, or 63 typical lines. Within
a group:

- each record still gets its receipt and retry step inside the transaction;
- the same transaction deletes the records of that source's previous frame that nothing
  still needs;
- the source is acknowledged for those records only after the `COMMIT` returns, so a
  `kill -9` at any point never loses or re-reads an acknowledged record.

There is no latency floor: a lone record commits in its own turn without waiting for
company. A refused record is rolled back to its own savepoint, alone; the records before
it commit, and its cause is shown. Journal sources keep one commit per record. Every
commit uses `synchronous=FULL`, and one storage worker writes them all.

SQLite stores source checkpoints, retry state, policy state, active ownership, enforcement intent
and confirmed history. One daemon owns the state lock. Incompatible state, corrupt state, missing
required consumers or unsafe semantic generations cause startup refusal rather than a silent reset.

SQLite does not enforce column types, so the daemon checks each source checkpoint field's
storage class when it reads it: a cursor or checkpoint payload that is not a BLOB, or a
checkpoint revision that is not an INTEGER, is refused with the cause `InvalidRecord`
and ingestion pauses instead of resuming from a converted value.
Storage failure pauses affected ingestion while retained protection and administrative health
remain observable.

## Sources and detection

### File sources

File sources preserve exact saved positions and source identity across restart and rotation.
Operators select an explicit timestamp contract appropriate to the log format. Lost continuity or
unsafe replay becomes visible intervention rather than an invented position.

A file truncated in place below its saved position is refused rather than re-read. The
`repair-source` command acknowledges one such truncation, records a replayable token
outcome and changes only that source's position:

- It asks the running daemon over the administration socket first. The daemon runs the
  repair inside its storage worker on the open state, so the state lock is never
  contended and every jail's rules stay installed, then resumes the paused source.
- When the socket is absent or refuses the connection, the same repair runs offline
  under the state lock.

### Malformed encoding

Malformed-file repair replaces invalid encoding sequences and embedded NUL/CR with U+FFFD
for matching, while preserving the original raw hash, byte range, receipt and source
generation.

- Damaged address tokens cannot supply a ban target; an intact address can still match
  when another field contains replacement text.
- Decoded output remains bounded: overflow rejects the complete record instead of
  matching a truncated prefix.
- Disposition, diagnostic counters and cursor movement commit together.
- Encoding warnings are rate-limited without printing raw payloads.

The repair reads legacy processor checkpoints; older binaries cannot restore its
extended checkpoints.

### Schema upgrades

Current state uses SQLite schema 29. The first start of this release upgrades older
state one step at a time:

| State last written by | Steps                          |
| --------------------- | ------------------------------ |
| v0.4.9 (schema 28)    | One step, to 29                |
| v0.4.8 (schema 26)    | To 28, then 29                 |
| v0.4.7 (schema 25)    | To 26, then 28, then 29        |

Each step writes and verifies its backup (`.pre26-backup`, `.pre27-backup`,
`.pre29-backup`) and then commits in its own transaction, so an interruption leaves the
state at the last schema committed. The schema 29 step renames its backup into place
before its commit. v0.4.7 is the oldest release that upgrades; a state last written by
an earlier release cannot be upgraded.

The schema commit is not the end of startup. The store's remaining checks, the receipt
limit and the receipt clock, run after it, and so does the rest of daemon start. A start
refused after that commit leaves a valid schema 29 file that the previous binary refuses
with `UnsupportedSchema`. Fix the cause and start this release again, or follow
[Roll back](guides/upgrading.md#roll-back) in the upgrade guide: restore the matching
backup and reinstall the binary that wrote it. Reverting the binary alone is not a
supported rollback.

A start killed between the schema 29 backup's rename and its commit refuses later
starts with `SchemaBackupExists`; the upgrade guide gives the
[recovery steps](guides/upgrading.md#if-the-start-was-killed-between-the-rename-and-the-commit).

### Journal sources

Journal sources validate four things about each entry:

- the local machine identity
- the root UID
- the transport
- an exact list of root-owned executable paths

A client-controlled journal tag alone cannot authorize a detection.

Built-in SSH jails can discover a bounded standard profile when `journal_executables` is
omitted; discovery verifies path components and resolves trusted symlinks. Explicit
profiles keep their configured spelling and order, and custom journal rules require one.
Effective paths and journal queries remain part of persistent source identity: changing
a profile or SSH layout can require intervention, never a silent reset of protection
history.

### Rules and policy

Built-in and bounded custom rules produce typed subjects rather than executable command strings.
Ignore policy, DNS results, recurrence and finite, permanent or escalating bans are native state.
Attacker-controlled log content is data and is never evaluated as code or shell syntax.

### Ignore lists and the host's own addresses

A jail's effective ignore list joins:

- its configured `ignoreip`
- its runtime entries
- with `ignoreself` (on by default), the host's own addresses, with source `self`

A jail with custom rules applies the same rule: its ignore snapshot points at the
daemon's current host list, which stays out of the snapshot's payload and generation.

The self list is every IPv4 and IPv6 address of every interface, loopback included,
read with one `NETLINK_ROUTE` `RTM_GETADDR` dump; `/proc` is never read. The dump runs at
start and inside every reload that is not rejected and needs no restart, including one
with unchanged configuration. A reload whose only change is the host list reports
`applied`. Once a list has been read, nothing refreshes it on a timer.

When the dump fails:

- At start, the daemon logs one warning, starts with an empty self list and retries the
  dump on the worker tick, 1 s later and then with the wait doubled up to 60 s, until a
  dump succeeds. `status` reports the failure meanwhile, and a success is published the
  way a reload publishes it.
- At a reload, the last list stays and the reload outcome names the cause.

The administrative client reads the same list with the same code for its lockout guard,
which refuses `ban` of loopback, a host address, the caller's SSH peer or a network
containing one unless `--force` is given. The guard is a convenience; authorization
stays the socket's peer-credential check.

### Timed entries

Timed `banip` and `ignoreip` entries, and undated `ignoreip` entries that take
`ignoretime`, keep their first-applied time and deadline in `config_timed_entries`,
keyed by list, jail, canonical address and duration.

- A ban lease or ignore deadline is always read from that row and never computed again
  from the current time, so a reload or restart never restarts a period.
- A changed duration has no row and starts a fresh one.
- An entry removed from the file loses its row at the next apply.

The daemon rebuilds a jail's ignore list when its earliest deadline passes and deletes
expired runtime entries once a second; an expired configured entry stays listed as
`expired`.

### Durations

Native duration strings normalize to seconds before policy construction. The four supported
fields are `bantime`, `findtime`, `bantime_increment_max_bantime` and
`bantime_increment_jitter`; integers remain seconds. Fixed month/year constants and checked
arithmetic preserve the existing field bounds and default/jail inheritance. This changes no
persisted schema or CLI duration syntax.

## Enforcement

A policy decision is not reported as installed protection. fail2zig persists typed effect intent,
dispatches it outside the record transaction and confirms it from the backend. On nftables the
confirmation is the kernel's acknowledgement of the atomic batch; on ipset and iptables it is an
exact owned-kernel readback. Uncertain outcomes remain visible and are reconciled without
claiming success.

Multiple jails can own the same protected subject. Removing or expiring one owner does not release
another owner's protection. Scope includes the subject and address family plus protocol, ports,
interface and enforcement target where the backend supports them.

### Ban origins

Within one jail, every live ban has exactly one origin: `detection`, `manual` or `config`.
It is stored on the ban's owner row, every owner revision and every confirmed history
event.

- A `banip` entry takes over any existing ban of its address in its jail as a `config`
  ban, permanent or ending at the entry's stored deadline.
- `ban` takes over a detection ban as `manual`, extended to the requested duration.
- A detection on a `manual` or `config` ban is receipted and counted and changes no owner.
- `ban` and `unban` of a `config` ban are refused.

With one origin per ban, an unban is never hidden behind a second, longer ban of another
origin. Each takeover is one owner revision and one history event. The origin is state,
not firewall structure: the kernel holds one set per address family, shared by every
jail. States upgraded from v0.4.7 give every existing ban origin `detection`.

### Keeping the view of the kernel current

The enforcement view follows storage incrementally: a commit that changes up to 64 scopes
(one ingest frame) is folded into the view in place, and only an unattributed change (for
example a migration activation) rebuilds it from storage.

On nftables the kernel inventory is a shadow: the last complete readback, kept current by:

- the acknowledgements of the daemon's own batches;
- the kernel's own change events: the daemon subscribes to the nf_tables notification
  group and reads every element added or removed in its table and every change to the
  table, its chain, rules and sets;
- the daemon's own expiry schedule, since the kernel removes expired elements silently.

The daemon recognises its own objects by address family, table name and set name, in both
the event stream and the readback. Its table is in the `inet` family, and nftables scopes
a table name by family, so an event about a same-named table in `ip`, `ip6` or any other
family is about a different table and leaves the shadow and status unchanged. The
daemon's own echo events are recognised by the port id of the socket that sent the batch
and skipped; every socket the daemon changes the table through, including the
short-lived ones for scoped rules and withdrawals, has its port recorded.

The whole table is read back as one audit every 60 s, and at once:

- after the event socket overflows;
- after a gap in the kernel's generation ids;
- after an event the daemon cannot decode;
- after another process changes the table, its chain, rules or sets (`nft delete table`,
  `nft flush ruleset`, `nft flush table`);
- at admission, reload, jail retirement and withdrawal.

An interrupted dump is retried. On iptables and ipset the inventory is the two-pass
agreement over tool output, re-read on a 5 s cadence or as soon as a ban deadline passes.

A foreign removal of a live ban's element, for example after `nft flush set` or `nft
destroy element`, is seen in the event stream and the ban is dispatched again within the
next effect slice; a foreign element added to the owned set is reported as an unowned
entry. Status reports the age of the last audit and whether the event stream is healthy,
so the actual detection latency is visible.

### When the table disappears

When an audit finds the daemon's table gone, the daemon installs it again without a
restart. This is what a host firewall reload does: Debian's stock `/etc/nftables.conf`
starts with `flush ruleset`, which deletes every table, including the daemon's. The
daemon then:

1. forgets its view of the kernel and reports protection `unknown` with cause
   `InstallationLost`;
2. runs admission again, which creates the table, sets, chain and drop rules only when no
   table of that name exists and then verifies its marker;
3. clears the cause at the first clean audit of the new table, and dispatches every live
   ban in the state database again in batches.

Bans are not enforced from the deletion until each is replayed. An audit that fails
because the table disappeared while it was being read reads the table once more and, if
it is gone, takes the same path. The storage health gate stays healthy throughout, and a
tool that deletes the table repeatedly costs one full replay each time.

A table that is still present but damaged, with its chain, rules or a set removed (for
example by `nft flush table`), is not replaced: the audit refuses it as `ForeignState`
and enforcement stops until an operator deletes the table and restarts the daemon.

### Installing a ban

A new ban is dispatched from the inventory (no separate pre-read on nftables; the tool
transports keep theirs because their mutations are several invocations) and marked in
memory as sent. Pending host bans are installed together, up to 1,024 in one dispatch.

- On nftables one dispatch is one atomic kernel batch, further limited to what fits in
  its 512 KiB message buffer. Its proof is the kernel's acknowledgement of the batch end,
  which the kernel sends only after the whole batch committed; no readback is taken to
  prove an acknowledged install.
- On ipset and iptables the proof is the one readback that follows the dispatch.

### Recording the outcome

Kernel commit and durable publication are two separate boundaries. The kernel commits
the batch first. The daemon then records the outcome in the state file in commits of at
most 64 bans, each carrying the same kernel proof (the acknowledgement time or the
readback), and halves the commit size, down to one ban, when a commit is rolled back by
an interruption it can retry.

One acknowledged batch can therefore take several state commits, and an interruption
between them leaves part of the batch installed in the kernel but not yet recorded as
settled. Those bans stay pending in the state file and nothing reports them as
confirmed. When effect work resumes, in the running daemon or at the next start, they
are dispatched again and settled from that dispatch's proof. On nftables a batch
replaces an element that is already present by deleting and adding it inside the same
atomic batch, so the ban stays in the kernel throughout.

Other failures resolve as follows:

- A mutation whose acknowledgment times out is settled by the next readback that
  postdates the send.
- A kernel-rejected nftables batch is a non-mutation retried from a fresh readback.
- Transient readback and mutation signals (an interrupted dump, a two-pass disagreement,
  a timeout) retry with bounded backoff and never pause ingestion.
- A scoped rule group whose parts are missing, duplicated or dated inconsistently (an
  interrupted multi-command mutation) is repaired by re-dispatch, bounded to rules that
  validate as the daemon's own; anything else remains foreign.

The durable intent is written at ingest; each ban's outcome is one commit that records
the dispatch time, the observation, the confirmation and the action-target settlement
together.

### Expiry and scheduling

Expiry follows the entry's kernel representation:

- nftables set elements and ipset entries carry the deadline as a kernel timeout, so the
  daemon prepares up to 64 due entries per commit and settles up to 64 per commit from a
  readback that shows them absent.
- Scoped rules on every backend and iptables host rules carry no timeout and are deleted
  explicitly.

Live dispatches alternate with completed expiry batches while the expiry backlog exceeds
the live backlog; otherwise one expiry batch follows four live dispatches. Expiry runs
continuously when nothing live is pending. Preparing a batch and obtaining its absence
readback retain that batch's turn until settlement. Explicit removals precede
bookkeeping; ready settlements and readbacks needed to settle prepared removals precede
preparation of more expiries. All these phases count toward the expiry backlog.

Background work is bounded per commit:

- Retry-subject retirement handles up to eight subjects per commit.
- Spent-scope pruning examines up to 64 scopes from a resumable key cursor per commit
  and halves that batch after a clean rollback on work-budget interruption.

A quiet worker (confirmed view, caught-up history, no maintenance progress, no new
commits) publishes owners and runs maintenance once per second. Sources are still polled
every 100 ms, and a source with waiting records gets up to four poll turns per wake,
each turn of a file source being one group commit. Maintenance runs on a 250 ms cadence
under load. With `synchronous=FULL` every commit is an `fsync`, so sustained throughput
is bounded by the storage's sync latency; group commit spreads one `fsync` over the
records of a file source's poll turn.

### Stop, restart and withdrawal

A stop leaves the daemon's realized rules in the kernel, where they keep their timeouts,
and keeps owners and deadlines; the log reports how many rules stayed. The stop-time
history drain is bounded to two seconds; the next start resumes it. The next start
reconciles what it finds, so a restart with the rules present keeps protection
throughout and only reinstalls what is missing before READY.

Only some rules carry their own deadline into the kernel, so a finite ban whose
deadline passes while the daemon is stopped ends in one of two ways:

| Backend   | Host ban (address only)                                   | Scoped rule (protocol, ports, interface or target)         |
| --------- | --------------------------------------------------------- | ---------------------------------------------------------- |
| nftables  | Set element with a kernel timeout: the kernel removes it at the deadline | No kernel timeout: stays and keeps blocking            |
| ipset     | Set entry with a kernel timeout: the kernel removes it at the deadline   | No kernel timeout: stays and keeps blocking            |
| iptables  | Rule with no kernel timeout: stays and keeps blocking      | No kernel timeout: stays and keeps blocking                |

A rule that stays blocks its address past the ban's deadline for as long as the daemon
is down. Deadlines are stored as absolute times, so a restart does not extend a ban.
At the next start the overdue ban is due for expiry: the daemon deletes a rule that
stayed and settles a kernel-expired element from a readback that shows it gone, and the
enforcement view does not report ready while any expiry is due. If the daemon is not
started again, those rules stay until an operator removes them, for example with
`fail2zig firewall withdraw` before the stop. While the daemon runs but its storage is
unhealthy, it still tries to remove each finite rule whose deadline has passed.

Withdrawal is an explicit operator act. `fail2zig firewall withdraw` removes every
realized rule in batches with a readback after each, while the daemon runs and whatever
the storage health, and holds enforcement off in memory until the next start:

- Owners and deadlines stay.
- `status` reports protection degraded with cause `FirewallWithdrawn`.
- Reload does not lift the hold; a restart reinstalls live bans.

### Measured cost

Idle cost was measured on `f2z-target` with the nftables backend:

- On Debian 13 with one vCPU, 4 GiB and kernel 6.12.111+deb13-amd64, with 2,000
  installed bans: over a 5 minute window of 301 one-second intervals the daemon used a
  mean of 2.61 % CPU, a median of 2.0 % and a maximum of 6.0 %, and its journal child
  processes a further 1.36 % mean.
- On the same VM resized to 8 vCPU and 16 GiB, with 65,536 installed bans: a cold restart
  (every element reinstalled) reached readiness in 373 s and idled at 12 % of one core
  over 3 minutes, against 371 s and 21 % before installs were confirmed by
  acknowledgement and drift by events. With 20,000 bans the daemon spent 3.5 % of one
  core over 2 minutes, 2.1 s of it per audit. Ingest through one file source went from 5
  to 79 records per second with bans enforced as they were decided.

These are the figures measured on that host, not a guarantee for other hosts.

### Network namespace

Firewall effects are limited to the daemon's current network namespace. The daemon does not enter
another namespace, and custom namespace selectors or service overrides that move it between
namespaces remain unsupported.

## Administration and privileges

The local Unix socket uses peer credentials for authorization. Read-only monitoring remains
available to the configured service/monitor group; mutations require root or the daemon UID. Status distinguishes
policy decisions, installed protection, uncertainty and degraded dependencies.

### How a request is handled

One event loop thread serves the socket, the HTTP endpoints, timers and signals; one
storage worker owns the SQLite connection and every transaction. An administrative
command or a reload, from the socket or from `SIGHUP`, is checked and parsed on the
loop, handed to the worker, and the loop goes back to serving. It never waits for the
worker. When the worker finishes, it wakes the loop through an eventfd and the loop
writes the reply.

One administrative command and one reload are in flight at a time; another is rejected
with `administration already in progress` or `reload already in progress` until the
first has its reply. Each has a reply deadline kept by a loop timer:

| Request                                         | Reply deadline |
| ----------------------------------------------- | -------------- |
| Most commands                                   | 3 s            |
| `ignore add --unban`                            | 4 s            |
| `firewall withdraw` and the migration steps     | 10 s           |
| Reload                                          | 2 s            |

If the worker has not started the request by then, it is withdrawn and rejected with
nothing changed. If the worker is still running it, the caller gets outcome `pending`
and the worker finishes it later. A caller that disconnects does not stop the worker,
and nothing is written to the closed connection.

The reply names one of these outcomes, and the audit line repeats it:

| Outcome | What happened |
| --- | --- |
| `rejected` | Nothing was committed; the store rolled back cleanly and the running generation is kept. |
| `uncertain` | A commit or rollback failed, so whether the change landed is unknown; storage reopens before the next change. |
| `partial` | The change committed and a later step failed: a revision read-back, or kernel confirmation within the deadline. |
| `pending` | The reply deadline passed while the worker still holds the request. |

Every administrative and reload reply carries a `request_id`: the id the client sent,
or a fresh one for `SIGHUP`. The `generation` in a reply is the generation the daemon
is running, never one that was not committed.

### Audit log

Every mutation request writes one `info` log line with scope `audit` once its outcome is
known, carrying the command, target, jail, the peer uid from the socket credentials,
the outcome and `request=<id>`.

- A request answered `pending` writes a line with `outcome=pending` at its deadline and
  a second line with the same id and the final outcome when the worker finishes it, so a
  late outcome links to the request that started it.
- This covers `firewall withdraw`, the activation and rollback steps of
  `fail2zig migrate` (`migrate activate`, `migrate rollback`) and a raw `setting_batch`
  request (`setting batch`, always rejected); these four carry `target=-`, as `reload`
  does.
- A request refused while it is still being parsed (a malformed body or a missing field)
  writes no audit line.

The durable record of a mutation remains its `admin_requests` row; `firewall withdraw`
has none, so its audit line is the only record of the caller. With
`log_format = "json"` (restart-only, default `text`) every log line is one JSON object
with `ts`, `level`, `scope` and `msg`, plus the audit keys as fields.

### Reload and jail retirement

A reload validates the whole proposed configuration first; any failure rejects it and
the running generation is untouched. It then, in order:

1. applies policy transitions, ignore lists (including `ignoreself`, `ignoretime` and
   duration changes, rebuilt with a freshly read self list, or the last one when the
   read fails), escalation decay, `banip` lists and added jails;
2. commits the generation;
3. removes jails last, so a failed reload never has to recreate a removed jail.

An added jail is built by the same per-jail construction as at start. A removed jail is
fenced from new work by a durable retirement intent, and then:

- Bounded Store transactions release its owners, one revision each, and retire its
  retry admission, private consumer state, timed entries and operational record groups.
- Confirmed history, source-order headers and saved runtime ignores survive.
- Elements with no remaining owner are withdrawn from the shared kernel sets, which stay
  in place.

Retirement finishes only after verified kernel absence and completion of the Store
cleanup; the daemon then logs `native: jail=<name> removed: <n> bans lifted`. A start
that finds state for a jail the configuration no longer names retires it the same way
before validating owners, instead of refusing with `UnconfiguredStateOwner`.

A configured jail with `enabled = false` is also retired at startup. It keeps
confirmed history, runtime ignore entries and configured ignore deadlines; its
retry/source state and firewall ownership follow the same bounded retirement lifecycle
as a removed jail. An interrupted retirement resumes before fresh admission, even if
the jail was re-enabled meanwhile. Re-enabling admits fresh operational state after
retirement completes.

### What status reports

Status separates what the daemon knows from what is installed. `active_bans` is what
the kernel inventory holds: on nftables the shadow kept by acknowledgements and events,
on the tool transports the last complete readback.

`knowledge` describes how current that inventory is, with `confirmed_at_us` and
`knowledge_age_ms` alongside:

| `knowledge` | When                                                                                                                                                       | Effect                                                      |
| ----------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `fresh`     | The last audit is within the verification cadence plus one wake (60 s on nftables with events, 5 s otherwise) and, on nftables, the event stream is healthy |                                                             |
| `stale`     | After an overflow, a missed audit or a foreign change to the table, until the audit that follows                                                          | Keeps the last count; protection is `degraded`              |
| `none`      | Before the first readback, while a lost table is installed again, or under a fatal backend cause                                                          | The count is absent, never zero; protection is `unknown`    |

`pending_bans`, `overdue_removals`, `overdue_bookkeeping` and their oldest ages describe
work not yet confirmed; a served backlog does not degrade protection. Expiry is split by
what the kernel holds:

- An expired rule the last readback still shows installed (`overdue_removals`,
  deletion-class entries) keeps blocking traffic and degrades protection with cause
  `EffectRemovalOverdue`.
- An element the kernel already removed and the daemon has not yet booked
  (`overdue_bookkeeping`) does not.

Effect-changing transactions still invalidate the expiry authority before commit and the
next readback restores it. Stalled workers, clock uncertainty and a fatal backend cause
degrade protection. Jail `source_healthy` describes the source independently of storage
and firewall health; it does not by itself establish enforcement.

### Service account and capabilities

The shipped systemd unit uses the non-login `fail2zig` user and group. It restricts
filesystem access, syscalls and capabilities while retaining the access required to read
configured logs, own SQLite state and manage the selected firewall. All-log-only
configurations can run without firewall capability when started appropriately.

| Capability            | Why the service keeps it                                                                        |
| --------------------- | ----------------------------------------------------------------------------------------------- |
| `CAP_NET_ADMIN`       | Enforcement                                                                                     |
| `CAP_DAC_READ_SEARCH` | Reading protected logs and the journal                                                          |
| `CAP_NET_RAW`         | The iptables ipset extension; it also grants raw IPv4/IPv6 socket authority. The unit excludes AF_PACKET |

HTTP still shares these capabilities; dedicated UID operation is not a separate
monitoring process or privilege broker. Configuration and executable files remain
administrator-owned; the native state parent/database must belong to the daemon UID.

The installer refuses ownership changes with an active writer, and limits automatic transitions
to the default SQLite directory, database and WAL/SHM siblings. Custom state paths require explicit
operator handling and matching systemd write access. It does not start or restart services.

## Resource boundaries

Records, decoded text, queues, retry subjects, live source incarnations, database pages and
administrative frames have explicit limits. Critical receipts, active owners and unresolved effect
intent are not evicted to satisfy a ceiling. Exhaustion pauses new admission or reports degraded
health instead of silently losing protection.

### Defaults

The default configuration admits:

- at most 64 enabled jails;
- eight file incarnations per jail;
- one shared pool of 65,536 tracked retry subjects and up to 65,536 live bans across all
  enabled jails; a banned subject does not consume tracking capacity.

Native reservation checks cover configured memory and descriptor budgets. SQLite uses a
separate bounded heap (64 MiB, counted in the admission figure) with a 32 MiB page cache
inside it and a page limit; required history and recovery anchors remain pinned.

### Cleaning up spent records

Spent enforcement records are removed in bounded background steps. A banned scope
qualifies once its owners no longer hold a lease, the kernel entry is confirmed absent
and no firewall work or action outcome is unsettled.

- Confirmed history keeps its own copy of the scope and ban decision, so it stays
  readable after the scope is removed and ages out on its own retention.
- Obsolete owner revisions, intents and observations of a still-active scope are
  reclaimed the same way; each intent keeps at most four observations.
- Settled firewall targets left by a pruned or replaced decision are reclaimed by the
  obsolete-row pass, which gets a turn after each pruning or partial scanning step.
- Active and permanent bans are kept.

If an owner expires before its action outcomes settle, verified effect reconciliation
marks those unresolved outcomes superseded. This also repairs existing absent effects;
it preserves confirmed history and does not record an expired decision as a confirmed ban.

### Admission and backpressure

Admission reserves room for every live ban to expire, be released or be confirmed, so
terminal transitions never meet a row limit. A request that would break that reserve, or
that needs retry room the tracking pool cannot make (below), is refused as retryable
backpressure:

- the source keeps its receipt;
- the jail reports its source unhealthy with the cause (`ReserveBackpressure` or
  `RetryCapacity`) in `status` and `jails`;
- ingestion resumes once expiry or retirement frees space.

### The tracking pool

The tracking pool is the shared `retry_states` table, one row per jail and address. Its
admission checks three numbers, and only when a failure adds a new row or bans an address
that has no live ban:

- **Live bans: 65,536.** A failure that would ban another address while 65,536 rows
  hold a live ban is refused with `RetryCapacity`. Nothing is evicted for it.
- **Tracked rows: 65,536.** Rows without a live ban are tracked, and that includes a
  ban whose lease has lapsed and that retirement has not yet removed. A new row while
  65,536 or more rows are tracked must first evict one.
- **Total rows: 131,072.** A new row while the table holds 131,072 rows must also
  first evict one.

The tracked count is not a strict maximum. Admission checks it only when it adds a row,
and a live ban whose lease lapses becomes a tracked row without passing admission, so
the tracked count can rise above 65,536 when bans lapse; the total stays at or below
131,072, because a new row past it is always preceded by an eviction or refused.
Rows leave through retirement or eviction. Retry subjects whose lease and retry window
have both lapsed are retired one per maintenance turn regardless of load.

To evict, the commit that admits the new row takes the 16 rows with the oldest last
activity whose lease is not live, across all jails (a lapsed ban awaiting retirement
counts), and evicts the first of them whose firewall entry is settled absent, moving its
decision rows to the retired tables as retirement does.

- A candidate whose rule is still installed or not yet confirmed removed is skipped.
- If all 16 are skipped, nothing is evicted and the failure is refused with
  `RetryCapacity`, even when an evictable row exists further down; it is admitted on a
  later attempt, once those removals have settled.
- A subject with a live ban is never evicted.

Evictions are counted per jail since start and logged at most once per jail per 60 s.

### Escalation and history

Escalation decay is a runtime parameter of the retry admission, never part of the
stored policy or any generation. When a subject's last ban ended more than
`bantime_increment_decay` ago (default 30 days, `0` disables), reading its escalation
history deletes the summary and starts its count at zero. A permanent or live ban never
ends, so a count never decays during a ban. After `unban`, the subject's failure window
and ban-decision state are cleared so new failures count from zero; its escalation
summary is kept.

At 235,929 confirmed events, consumed history older than every consumer's checkpoint may
be pruned before its retention age, with a warning; history still pinned by a consumer
or unsettled work is never removed. Retry decision details are reclaimed separately once
no current owner, retained confirmed event or unsettled action needs them. Cleanup is
bounded by rows and stored bytes; the 262,144-row admission limit still applies to
retained details.

### State file pages

The state file has two page limits:

- **Capacity: 262,144 used pages** (1 GiB of 4 KiB pages), where used pages are the
  file's pages minus the free pages SQLite keeps for reuse. A file at or past the
  capacity starts.
- **SQLite's own limit, `max_page_count`:** 16,384 pages above the capacity, 278,528
  pages, so the file can reach 1 GiB plus 64 MiB on disk, besides its WAL. Startup
  refuses a file already past it with `StorageLimit`.

The daemon runs no VACUUM and does not enable `auto_vacuum`, so the file does not
shrink; rows removed by cleanup free pages for reuse inside it. `status` and `/metrics`
report the file's bytes, its allocated pages and its used pages.

Every write is admitted by its class:

- New work, called intake: a record frame, the start of a recidive history event, a
  manual ban, a `banip` addition, a new reload, `ignore add` and migration activation.
  Intake is admitted only while used pages, plus the pages already owed to work admitted
  earlier, plus a fixed bound for the operation fit in the capacity. Owed pages are
  counted for live bans, bans not yet confirmed in the kernel and unsettled actions,
  from counters the state file keeps.
- Work already promised (settlement, expiry, unban, the outcome of an admin command, an
  accepted reload, the history checkpoint, startup) and work that frees space (deletes,
  eviction, shedding) are not refused at the capacity; they are bounded by SQLite's
  limit.

### When intake reaches the capacity

Sources wait with the cause `StorageCapacity` and keep their position without pausing.
A manual ban, `ignore add` and a new reload are rejected with that cause, and `banip`
applies its removals and keeps its additions pending. The daemon stays ready: rules
already in the kernel stay enforced, expiry and unban are recorded, and cleanup keeps
running.

While used plus owed pages exceed the capacity, the daemon gives up consumed material in
this order:

1. spent bookkeeping;
2. the detail rows of retry decisions and confirmed events;
3. consumed history events;
4. per-address escalation memory.

It never gives up live bans, counted attempts, pending work, checkpoints, confirmed
events a consumer has not read, or recidive records above the history checkpoint. Rows
given up are counted by kind and logged. Intake reopens by itself once used plus owed
pages fall 1,024 pages below the capacity. A daemon started on a file at the capacity
starts with intake waiting.

### When the filesystem is full

The page budget does not cover the filesystem. When the filesystem itself is full,
SQLite reports `StorageFull`, a retryable storage failure: ingestion pauses and the
daemon retries after a delay that starts at 1 s and doubles with each recovery attempt
up to 30 s. A recovery attempt moves through storage, state, ownership and sources,
and storage returns to healthy when the last step completes; a commit that is still
refused pauses it again. Rules already in the kernel stay in place while storage is
paused, and `fail2zig status` shows the storage phase and its cause. A start on a full
filesystem refuses.

### What the state file keeps

A record stays in the state file only while something needs it:

- it is the latest record of its source;
- it triggered a decision whose ban is live or not yet settled;
- an action intent names it;
- it is a recidive record the history consumer has not yet checkpointed.

The transaction that admits a source's next frame deletes the rest of that source's
previous frame, and a periodic pass of at most 256 record groups per turn deletes what
time releases. A settled ban is kept small: once an intent is applied or expired only
its latest observation is kept, and the bounded maintenance walk clears the evidence
text of retry decisions and confirmed events whose ban ended more than
`history_retention` ago (seconds, default 86400).

### Per-address memory

Per-address memory has an eviction threshold, separate from the tracking pool. The
retired retry rows (`retry_retired`) and the escalation summaries
(`confirmed_policy_summaries`) are each trimmed back toward 65,536 rows. A write that
leaves a table above 65,536 rows, and a maintenance turn that finds no earlier
maintenance work to do, examines the 32 rows of that table at the oldest end of its
insertion order:

- A row whose address has no retry decision and no firewall entry still present or
  unsettled is deleted, up to the number of rows over the threshold.
- A row whose address still has one is held: it is moved to the newest end, not deleted.
- When all 32 examined rows are held, that pass deletes nothing and the table stays
  above 65,536 rows until a later pass finds idle rows, so 65,536 is not a strict
  maximum.

Admission never waits for a memory row. Evictions are counted and logged at most once a
minute per table. An evicted address that returns is treated as a first offender, also
with `bantime_increment_decay = 0`, which disables forgetting by time only.

### Known limits

- Intake waits before the file is physically full, by the owed pages plus the
  operation's bound, and reopens only 1,024 pages below the capacity.
- Under page pressure, history, evidence and escalation memory can be given up
  earlier than `history_retention` and the memory caps would otherwise keep them.
- A full filesystem, the WAL and SQLite's temporary files are outside the page
  budget.
- The daemon keeps no table of lines already read; the committed source checkpoint
  is the only protection against reading a line twice. A line presented again
  after its record was deleted, for example after a manual edit of the state or a
  defect that moves a source position backwards, counts again.
- Each upgrade step at the first start on an older state copies the whole file once
  for a backup and needs free disk of twice the file plus 32 MiB. After the upgrade
  the only way back to the earlier release is that backup; see the
  [upgrade guide](guides/upgrading.md).

### Inspection cache

The CLI inspection path uses an optional observation cache owned by the coordinator and
borrowed by the effect manager.

- Existing complete readbacks publish at most 256 pointer-free entries; failures retain
  the prior sample and update attempt metadata.
- A separate cache mutex bounds copying to one page/sample. IPC serializes the copied
  page after unlocking and performs no kernel inspection.
- Cursors bind a process and observation identity, page limit and a 60-second
  pagination lifetime.

Complete readback, sample truncation, inventory membership and durable confirmation
remain separate facts.

A fixed `exact_v1` structure proof is attached only after two complete matching
inspector passes establish the owned installation. The passes may differ only by set
elements whose kernel timeout could have elapsed between them; any other difference is a
change and leaves enforcement uncertain. Cache metadata carries that proof with the
observation; failures retain it and absent observations clear it.

The query projects only the validated scaffold (tables, chains, sets, attachment and
base rules), plus a chain/set placement for each sampled entry. Dynamic scope rules
retain their canonical protocol/port/network projection and are subject to the existing
sample/page bounds. The JSON additions are nullable `structure` and per-item
`placement`; no proof means no inferred structure. Backend-native set key types are
`ipv4_addr`/`ipv6_addr` for nftables and `hash:ip` for ipset, whose family is reported
separately. These are normalized observations, not general host ruleset enumeration or
assertions about packet reachability.

Cache and transient-page costs use actual Zig type sizes in resource admission.
Optional cache admission or allocation failure makes inspection unavailable while
preserving the baseline enforcement resource contract. It never evicts durable state
or changes readiness. This path adds no persistence schema or telemetry history.

## Migration boundary

Supported fail2ban migration uses `migrate inspect`, `snapshot`, `plan`, `validate`, `cutover`,
`status` and `rollback`. Unsupported enabled protection and unsafe continuity block activation
before mutation. The workflow does not point fail2zig at foreign live state or promise exact
compatibility with fail2ban's private Python APIs and extension behavior.

See [command migration](operations/command-migration.md) for the operator workflow and
[migration continuity](operations/migration-continuity.md) for the state that can and cannot be
carried across cutover.
