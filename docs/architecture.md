# Runtime architecture

fail2zig is one native executable containing the daemon, administration commands, rule
testing and migration tools. Zig application code statically embeds pinned upstream SQLite C.
Runtime installation does not require Python, a SQLite service, the SQLite CLI or a shared SQLite
library.

Releases are static executables for x86_64 and AArch64 Linux. Enforcement is tested on
Debian 13 x86_64; the AArch64 executable is cross-built and is not run before release. The
built-in SSH jails' journal defaults are also tested on Ubuntu 24.04, in log-only mode.

Journal input uses journald and `journalctl`. iptables and ipset enforcement run those host
tools with fixed argument arrays. nftables enforcement talks to the kernel directly through
netlink.

## Processing and durable state

The daemon assigns each complete record a receipt time before filtering it.
For files, one storage worker processes up to 64 records from one file in a
single SQLite transaction. The file reader's workspace usually holds 63
typical lines or about 24 lines of the maximum 2,048 bytes. Each record has
its own savepoint.

Every line goes through the filter's time and eligibility checks. When a
new, eligible file line matches nothing and the filter keeps no correlation
state, the worker can save its progress without storing a separate event
or receipt row. A single checkpoint covers consecutive lines. The same
transaction saves any partial failure counts, ban decisions and firewall
work, and removes older source records that are no longer needed.

The reader acknowledges only the completed lines covered by a successful
commit. If a line [waits for a correlation key or active ban slot](#admission-and-backpressure),
the worker saves its first receipt time and stops the checkpoint before
that line. A restart retries it at its original age.

Journal sources commit progress one record at a time. All commits use
`synchronous=FULL`.

SQLite stores source checkpoints and receipts beside the four forms of ban state:

| State | What it establishes |
| --- | --- |
| Placement | A durable claim to block an address or CIDR, with its origin, term and current state. When the claim ends, its closed record carries the episode into history. |
| Membership | The entries of an edition of a blocklist, attached to its placement. |
| Firewall evidence | The wanted and confirmed kernel state for an active scope or a standing set. |
| Detection evidence | The pending failures for an address and jail that can reach a new detection decision. |

One daemon owns the state lock. The storage worker commits receipt progress,
detection decisions and placement changes before publishing them.

SQLite does not enforce column types, so the daemon checks each source checkpoint field's
storage class when it reads it: a cursor or checkpoint payload that is not a BLOB, or a
checkpoint revision that is not an INTEGER, is refused with the cause `InvalidRecord`
and ingestion pauses instead of resuming from a converted value.
Storage failure pauses affected ingestion while retained protection and administrative health
remain observable.

## Sources and detection

### File sources

File sources preserve exact saved positions and source identity across restart and rotation.
Operators select the timestamp format that matches the log. When the daemon cannot establish
where it stopped, it pauses the source and reports it; it never guesses a position.

A file truncated in place below its saved position is refused rather than re-read. The
`repair-source` command acknowledges one such truncation, records a replayable token
outcome and changes only that source's position:

- It asks the running daemon over the administration socket first. The daemon runs the
  repair inside its storage worker on the open state, so the state lock is never
  contended and every jail's rules stay installed, then resumes the paused source.
- When the socket is absent or refuses the connection, the same repair runs offline
  under the state lock.

### Malformed encoding

For matching, the file reader replaces invalid encoding sequences and embedded
NUL/CR with U+FFFD. It identifies the input by the original bytes and their
position in the file. Repair leaves the receipt time and source generation unchanged.

- Damaged address tokens cannot supply a ban target; an intact address can still match
  when another field contains replacement text.
- Decoded output remains bounded: overflow rejects the complete record instead of
  matching a truncated prefix.
- Disposition, diagnostic counters and cursor movement commit together.
- Encoding warnings are rate-limited without printing raw payloads.

### Schema upgrades

Direct upgrades from 0.5.0 and later keep schema 30. For 0.4.14, install
and start 0.5.5 first. It converts schema 29 behind
a verified backup before source admission. The daemon commits pages of the
conversion with their resume cursor and records the deadline adjustment
instant once. From 0.4.7 through 0.4.13, start 0.4.14 before 0.5.5.
See the [upgrade guide](guides/upgrading.md) for the preflight check, refusal
conditions and rollback.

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
`ignoretime`, keep their first-applied time and deadline in the state file,
keyed by list, jail, canonical address and duration.

- A ban lease or ignore deadline is always read from that row and never computed again
  from the current time, so a reload or restart never restarts a period.
- A changed duration has no row and starts a fresh one.
- An entry removed from the file loses its row at the next apply.

The daemon rebuilds a jail's ignore list when its earliest deadline passes and deletes
expired runtime entries once a second; an expired configured entry stays listed as
`expired`.

### Durations

Configuration durations normalize to seconds at parsing. Active ban terms
are limited to seven days. The strike ladder and the configuration
compatibility warnings are described in the
[configuration reference](reference/config.md#ban-lengths-and-ignored-settings).

## Enforcement

The daemon commits effect intent before it acts and reports confirmation only
from the backend. Acknowledgement or exact readback establishes active kernel
evidence. Independent placements can share one active scope. The surviving
placement keeps the scope blocked when another ends.

### Ban origins

Detection, operator, configured, imported and list placements keep their own
origins. A single host or canonical network prefix is the scope, across all
ports and protocols. Active placements carry a deadline. Standing placements
last until released or withdrawn by their configuration or list.

### Promotion and kernel confirmation

An automatic fourth strike places a standing entry when the address is eligible
for a new detection ban and standing has room. An operator can use `promote`
to move an existing active placement to standing. This keeps the original
placement, origin and strike, and records the operator and time of promotion.

The move starts by saving the pending standing claim. The daemon retires the
active claim after it has confirmed the standing update in the kernel. During
that interval the original kernel ban can still reach its original deadline.
A restart resumes the pending work from the stored claim. See the
[promotion example](reference/cli-fail2zig-client.md#promote-an-active-ban).

### Standing sets

A standing chain runs after the active path. There are separate host, range
and exception sets for IPv4 and IPv6. Range and exception sets each use two
slots per family. The daemon builds a maximal cover in one slot before
retiring the old contents of the other. An ignore entry shared by the enabled
jails takes precedence in the standing chain.

Standing memberships contain no kernel timeout. The daemon checks the
standing sets and a marker that identifies the expected edition. It reloads
sets judged absent, emptied or stale. The check reports assurance for the set
as a whole. Each element is outside periodic active readback.

### Table layouts

On nftables the daemon's table has one of two layouts. The setting
[`protect_published_ports`](reference/config.md#published-ports) selects one:

| Setting | Chain | Runs on | Rules |
| --- | --- | --- | --- |
| Off | `input` | Traffic to this host (hook `input`, priority -1) | The ban rules |
| On | `banned` | Only when another chain jumps to it | The ban rules |
| On | `input` | Traffic to this host (hook `input`, priority -1) | Jump to `banned` |
| On | `published` | Forwarded traffic (hook `forward`, priority -1) | Jump to `banned` when this host rewrote the connection's destination and the packet comes from the side that opened it |

The ban rules are the same in both layouts: a drop for each active set, the jump to
the standing chain, and one drop rule for each timed ban of a network. With the
setting on, both hooks use one list, so a ban cannot apply to one and miss the other.
The sets and the standing chain do not change.

The table itself is the record of which layout is installed; the state file does not
store it. A readback accepts either layout, but only when every chain and rule of it is
present and exact. Any other table is refused as `ForeignState`.

The daemon creates a table with the first layout. When admission finds a layout other
than the configured one, the daemon moves the rules in one kernel transaction and
reads the table again. The kernel applies the transaction whole or not at all, so the
bans stay in force during the change. If the change fails, the daemon logs one warning,
admits the layout that the second read found and keeps placing bans in it. Status then
shows DEGRADED with the cause `FirewallLayoutNotApplied` until a later admission makes
the change.

### Keeping the view of the kernel current

The enforcement view follows storage incrementally: a commit that changes up to 64 scopes
(one ingest frame) is folded into the view in place, and only an unattributed change (for
example a migration activation) rebuilds it from storage.

On nftables the kernel inventory is a shadow: the last complete readback, kept current by:

- the acknowledgements of the daemon's own batches;
- the kernel's own change events: the daemon subscribes to the nf_tables notification
  group and reads every element added or removed in its table and every change to the
  table, its chains, rules and sets;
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
- after another process changes the table, its chains, rules or sets (`nft delete table`,
  `nft flush ruleset`, `nft flush table`);
- at admission, reload, jail retirement and withdrawal.

An interrupted dump is retried. On iptables and ipset the inventory is the two-pass
agreement over tool output, re-read on a 5 s cadence or as soon as a ban deadline passes.

On nftables, a removal event for a live ban schedules the missing element for
repair. A replacement can change the deadline without changing the address.
The daemon compares the reported lifetime with the time left on the stored ban,
allowing for the duration of the observation and one second of rounding. It
repairs deadlines outside that window. An unexpected address in an owned set
is reported as unowned. Status reports the age of the last audit and the
health of the event stream.

### When the table disappears

When an audit finds the daemon's table gone, the daemon installs it again without a
restart. This is what a host firewall reload does: Debian's stock `/etc/nftables.conf`
starts with `flush ruleset`, which deletes every table, including the daemon's. The
daemon then:

1. forgets its view of the kernel and reports protection `unknown` with cause
   `InstallationLost`;
2. runs admission again, which creates the table, sets, chain and drop rules only when no
   table of that name exists, verifies its marker and changes the
   [layout](#table-layouts) if the configuration asks for the other one;
3. clears the cause at the first clean audit of the new table, and dispatches every live
   ban in the state database again in batches.

Bans are not enforced from the deletion until each is replayed. An audit that fails
because the table disappeared while it was being read reads the table once more and, if
it is gone, takes the same path. The storage health gate stays healthy throughout, and a
tool that deletes the table repeatedly costs one full replay each time.

A table that is still present but damaged, with a chain, a rule or a set removed (for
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

After the kernel acknowledges a host batch or the daemon verifies it by readback,
the daemon records the confirmations in one SQLite transaction. Each confirmation
applies only to the revision that requested it. A newer revision stays pending.

An interruption can leave rules in the kernel before the database records their
confirmation. For example, iptables installs up to 256 new rules per commit and
processes IPv4 before IPv6. When work resumes, the daemon checks the kernel,
skips rules already present and installs any missing rules. On nftables it can
replace an existing element by deleting and adding it in the same atomic batch.

Other failures resolve as follows:

- A mutation whose acknowledgment times out is settled by the next readback that
  postdates the send.
- A kernel-rejected nftables batch is a non-mutation retried from a fresh readback.
- Transient readback and mutation signals (an interrupted dump, a two-pass disagreement,
  a timeout, an iptables or ipset tool that exits non-zero) retry with bounded backoff and
  never pause ingestion. Tool output that cannot be parsed is not retried.
- A scoped rule group whose parts are missing, duplicated or dated inconsistently (an
  interrupted multi-command mutation) is repaired by re-dispatch, bounded to rules that
  validate as the daemon's own; anything else remains foreign.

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

Measured on a Debian 13 virtual machine with 8 vCPU and 16 GiB, on the nftables backend:

- A state with 16,384 active bans started in 6.9 seconds, the median of three starts.
- The idle daemon used 32,036 KiB of memory with 1,048,576 standing entries and
  28,896 KiB with none.

### Network namespace

Firewall effects are limited to the daemon's current network namespace. The daemon does not enter
another namespace, and custom namespace selectors or service overrides that move it between
namespaces remain unsupported.

## Administration and privileges

The local Unix socket uses peer credentials for authorization. Read-only monitoring remains
available to the configured service/monitor group; mutations require root or the daemon UID. Status distinguishes
policy decisions, installed protection, uncertainty and degraded dependencies.

### How a request is handled

The daemon runs three threads:

| Thread       | Work                                                                                      |
| ------------ | ----------------------------------------------------------------------------------------- |
| `fail2zig`   | The event loop: the socket, the HTTP endpoints, timers and signals. It serves from memory. |
| `f2z-worker` | The storage worker: detection, enforcement, and every write to SQLite.                    |
| `f2z-reader` | The query reader: the queries that need stored facts, on a read-only connection.          |

An administrative command or a reload, from the socket or from `SIGHUP`, is checked and
parsed on the loop, handed to the worker, and the loop goes back to serving. It never
waits for the worker. When the worker finishes, it wakes the loop through an eventfd.
The loop records the outcome and replies if the caller is still waiting.

Queries work the same way. The loop answers `status`, `health`, `config`, `firewall`
and `stats` itself, because they need only memory. Every other query goes to the reader,
which takes one at a time. Others wait on their connection, and the one that has waited
longest goes next. A query that is blocked in SQLite therefore holds up only the
queries behind it. The loop keeps answering `health` and `status` and taking commands,
and a healthy worker keeps detecting and banning.

The worker itself still depends on SQLite. While the database is locked, detection and
new bans stop, and most commands are rejected or stay `pending`. `firewall withdraw`
still works. `health` and `status` report the failure once the worker has given up
waiting.

When the daemon stops, it does not wait for a query that is still inside SQLite. It
finishes the shutdown work first, logs `stop ended a storage query that had not
finished` and exits. The reader cannot write, so nothing stored is lost.

The daemon has one slot for an administrative command and one for a reload.
A `pending` reply leaves the slot occupied until the request finishes. A second
request for an occupied slot gets `administration already in progress` or
`reload already in progress`. A loop timer sets each reply deadline.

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
- On orderly shutdown, the daemon waits for the worker to exit and records any
  completed outcomes the loop missed. If work remains unfinished, the daemon logs
  `stopped before completion` with the request id and leaves the outcome open.
- This covers `firewall withdraw`, the activation and rollback steps of
  `fail2zig migrate` (`migrate activate`, `migrate rollback`) and a raw `setting_batch`
  request (`setting batch`, always rejected); these four carry `target=-`, as `reload`
  does.
- A request refused while it is still being parsed (a malformed body or a missing field)
  writes no audit line.

A mutation is also recorded in the state file. `firewall withdraw` is not, so its audit
line is the only record of the caller. With
`log_format = "json"` (restart-only, default `text`) every log line is one JSON object
with `ts`, `level`, `scope` and `msg`, plus the audit keys as fields.

### Reload and jail retirement

A live reload validates the entire proposal. A rejected proposal leaves the
running generation in place.

1. The worker prepares policies, ignore lists and new jails. It builds each
   new jail as it would at startup and checks that the additions
   [fit alongside jails still retiring](architecture/memory-model.md).
   For `ignoreself`, a failed host address refresh leaves the last list in use.
2. The Store commits the generation, ignore updates and retirement intents
   together. Each intent prevents new work for that jail.
3. The worker publishes the new policies and jails and marks changed `banip`
   lists for reconciliation.

A successful reply confirms the reload. The removal log can come later,
after the daemon finishes the following work.

- Bounded Store transactions release its owners, one revision each, and retire its
  retry admission, private consumer state, timed entries and operational record groups.
- Confirmed history, source-order headers and saved runtime ignores survive.
- Elements with no remaining owner are withdrawn from the shared kernel sets, which stay
  in place.

The daemon reports removal only after the Store has closed the retiring placements.
It verifies withdrawal for exclusive entries and keeps the deadlines of surviving
claims on shared addresses. Standing detection bans survive jail removal.

Startup also completes withdrawals left by earlier releases, even if the jail's
retirement intent has already gone. It uses the saved installation and namespace.
If a surviving claim needs a new kernel entry or a shorter timeout, the daemon
validates the remaining jails before it can apply that change. A cleanup-only
start cannot install bans.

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

One kernel entry can enforce several placements. The daemon matches live
placements to a fresh inventory for the per-jail counts and the confirmation
shown by `list`. A new placement can arrive while the inventory is stale.
Until the next successful read, the last kernel count is still available
but confirmation for individual placements is unknown.

`pending_bans`, `overdue_removals`, `overdue_bookkeeping` and their oldest ages describe
work not yet confirmed; a served backlog does not degrade protection. Expiry is split by
what the kernel holds:

- An expired rule the last readback still shows installed (`overdue_removals`,
  deletion-class entries) keeps blocking traffic and degrades protection with cause
  `EffectRemovalOverdue`.
- An element the kernel already removed and the daemon has not yet booked
  (`overdue_bookkeeping`) does not.

A transaction that changes kernel state invalidates the expiry view before it commits,
and the next readback restores it. Stalled workers, clock uncertainty and a fatal backend cause
degrade protection. Jail `source_healthy` describes the source independently of storage
and firewall health; it does not by itself establish enforcement.

### Service account and capabilities

The shipped systemd unit uses the non-login `fail2zig` user and group. It restricts
filesystem access, syscalls and capabilities while retaining the access required to read
configured logs, own SQLite state and manage the selected firewall. Ordinary log-only
operation needs no `CAP_NET_ADMIN`. A log-only start that still owes firewall cleanup
from earlier enforcement needs temporary access to the saved backend. If the daemon
cannot verify retirement, startup fails and keeps the unfinished work for the next start.

| Capability            | Why the service keeps it                                                                        |
| --------------------- | ----------------------------------------------------------------------------------------------- |
| `CAP_NET_ADMIN`       | Enforcement                                                                                     |
| `CAP_DAC_READ_SEARCH` | Reading protected logs and the journal                                                          |
| `CAP_NET_RAW`         | The iptables ipset extension; it also grants raw IPv4/IPv6 socket authority. The unit excludes AF_PACKET |

The HTTP listener runs in the same process and holds the same capabilities. Configuration and executable files remain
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

The following limits apply alongside the configured memory and descriptor budgets.

- at most 64 enabled jails;
- eight file incarnations per jail;
- separate pools of 16,384 active bans and 16,384 [partial failure counts](#the-tracking-pool)
  shared across enabled jails, with one count per jail and address;
- 1,048,576 standing entries, before a `standing_ceiling` override.

SQLite has a separate 64 MiB heap limit and a 32 MiB page-cache target within it.
The native admission figure excludes this heap. The [page budget](#state-file-pages)
limits the database file. Required history and recovery anchors remain pinned.

### Cleaning up spent records

The last removal closes a placement after the required kernel observation.
Its compact record carries the cause and times into history. Closed records
age out in bounded transactions. The default retention target is 90 days.
State pressure can remove older closed records early, and the retained window
is reported in status.

### Admission and backpressure

A record that needs a new active ban waits with `RetryCapacity` when all
16,384 active slots are in use. A full tracking pool can still accept a
partial count by replacing its oldest entry. `StorageCapacity` means the
write would exceed the [page budget](#state-file-pages), which reserves
room to confirm, release or expire existing bans.

When all eight keys of a correlation rule are live, a start for another
key waits with `ContextCapacity`. If all active slots are occupied,
`RetryCapacity` can occur after the store has changed the record and its
retry state. In either case, the worker rolls back the waiting record's
changes and preserves its first receipt and clock floor.

The store commits the receipt with any earlier completed
records, even when the waiting record is first in the batch. Retries
and restarts reuse that time, so an undated line can age out while it
waits. The source advances only through the completed records.
A failed rollback or outer commit leaves the whole batch unacknowledged.

The next record can finish a correlation started earlier in the batch.
The worker makes that context available as soon as the first record
succeeds. It adds the batch's counts to the jail totals only after commit.
If the commit result is uncertain, the worker reopens the store and
compares the restored checkpoint with the batch's target revision. A match
confirms the counts. Otherwise the reader can retry from the restored
position. Recovery rebuilds the processor and its correlation contexts
before the reader resumes.

During a wait, `status` reports degraded protection and `jails` shows
the cause. A jail retries the file record it holds before polling sibling
files or [discovering new ones](guides/log-lifecycle.md#reading-position).
Other jails still get their turns.

### The tracking pool

Each partial count belongs to one jail and one address. A live ban covers
the address across all jails. Placing a host or range ban clears every
partial count it covers in the same transaction. A blocklist does this
when its new edition takes effect. A log-only decision clears just the
deciding jail's count.

The daemon advances the source past failures it processes under coverage
without saving a partial count. Once the last covering ban ends, the full
threshold applies again. A delayed failure first processed after expiry
can start that count if its timestamp is still inside the jail's window.
[Strike history](#escalation-and-history) has its own lifetime.

The tracking pool has 16,384 slots across all jails. When the pool is full, a
new partial count replaces the row with the earliest processing time.
The lowest rowid breaks a tie. SQLite indexes the rows by age for eviction
and by address family and address for placement. The replacement and
source progress commit together. The jail admitting the new count reports the
eviction, even when the displaced count belonged to another jail. Active
placements have their own pool.

### Escalation and history

The most recent unforgiven detection placement or closed record for an
address supplies its strike. The strike window remains open for 30 days
after the ban ends. Successive detection bans run for one hour, one day
and seven days. A new qualifying detection at strike four creates a standing
ban when possible, or another seven-day active ban with a reason. Expiry ends
the active placement. The next detection decision drives escalation. Clearing
strikes marks them forgiven and keeps the history. See the
[operator's strike ladder](reference/cli-fail2zig-client.md#active-bans-standing-bans-and-strikes).

### State file pages

The state file uses 4,096-byte pages with no space reserved at the end of
each page. The daemon and offline writers check the layout and set the page
limit on each new connection before enabling WAL. The read-only
[`upgrade-check`](guides/upgrading.md#check-before-you-install) checks the
same limits. An incompatible layout stops admission with
`UnsupportedPageLayout`.

The two limits serve different purposes.

- **Capacity of 262,144 used pages** (1 GiB). Used pages are the file's
  pages minus the free pages SQLite keeps for reuse. Reaching this line
  stops new work and still allows startup, expiry and unban.
- **Allocation limit of 278,528 pages** (1 GiB plus 64 MiB, excluding the
  WAL). SQLite's `max_page_count` includes reusable pages. A file already
  past this limit fails to open for writing with `StorageLimit`.

The daemon runs no VACUUM and does not enable `auto_vacuum`, so the file does not
shrink; rows removed by cleanup free pages for reuse inside it. `status` and `/metrics`
report the file's bytes, its allocated pages and its used pages.

Every write is admitted by its class:

- New work, called intake: a record frame, a manual ban, a `banip` addition, a new reload, `ignore add` and migration activation.
  Intake is admitted only while used pages, plus the pages already owed to work admitted
  earlier, plus a fixed bound for the operation fit in the capacity. The store
  calculates the pages it owes from the active ban count and the space each
  ban can still need for confirmation, retirement and closure.
- Work already promised (settlement, expiry, unban, the outcome of an admin command, an
  accepted reload, startup) and work that frees space (deletes,
  eviction, shedding) are not refused at the capacity; they are bounded by SQLite's
  limit.

### When intake reaches the capacity

Sources wait with the cause `StorageCapacity` and keep their committed position.
A manual ban, `ignore add` and a new reload are rejected with that cause, and `banip`
applies its removals and keeps its additions pending. The daemon stays ready: rules
already in the kernel stay enforced, expiry and unban are recorded, and cleanup keeps
running.

The daemon sheds the oldest eligible closed records when space is needed.
Live bans, pending work and source checkpoints remain. Status reports the
retention that remains against the configured target. Intake reopens after
used plus owed pages fall below the reopening mark.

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

Source receipts and checkpoints persist until their durable consumers no
longer need them. The active and standing placements and their firewall
evidence persist while claims or kernel work remain. Closed ban records and
their retained match text are governed by history retention and page
pressure.

### Known limits

- Intake waits before the file is physically full, by the owed pages plus the
  operation's bound, and reopens only 1,024 pages below the capacity.
- Under page pressure, closed records can be shed before `history_retention`.
  This can shorten the strike memory as well as the displayed history.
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

### Firewall inspection

`fail2zig firewall show` reads a copy of the daemon's last complete kernel readback. The
command never inspects the kernel itself.

- The copy holds at most 256 entries. A failed readback keeps the previous copy.
- Results are paged. A cursor is valid for 60 seconds, and only for the daemon process
  and readback it came from.
- The output includes the structure of the installation (tables, chains, sets and base
  rules) only after two complete readbacks match. The two may differ only by set elements
  whose kernel timeout could have elapsed between them. Until then `structure` and each
  item's `placement` are null.
- Set key types are `ipv4_addr` and `ipv6_addr` on nftables and `hash:ip` on ipset.

The output describes fail2zig's own objects. It does not list the host's other rules or
say whether a packet can get through. If memory for the copy cannot be reserved,
inspection is unavailable and enforcement carries on.

## Migration boundary

Supported fail2ban migration uses `migrate inspect`, `snapshot`, `plan`, `validate`, `cutover`,
`status` and `rollback`. Unsupported enabled protection and unsafe continuity block activation
before mutation. The workflow does not point fail2zig at foreign live state or promise exact
compatibility with fail2ban's private Python APIs and extension behavior.

See [command migration](operations/command-migration.md) for the operator workflow and
[migration continuity](operations/migration-continuity.md) for the state that can and cannot be
carried across cutover.
