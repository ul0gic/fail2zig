---
title: 'Monitoring API'
description: 'The HTTP endpoints, every Prometheus metric, the health and status JSON, and the JSON contract of the administrative commands.'
sidebar_position: 5
category: Reference
audience: operator
last_verified: 2026-12-02
---

fail2zig exposes two read interfaces for monitoring. The HTTP listener serves
metrics, status and health to anything that can reach its address. The local
socket serves the administrative commands, whose `--output json` form is the
interface for scripts. Neither can change protection over HTTP; mutations go
through the socket as uid 0 or the daemon's uid.

## HTTP listener

The listener binds `127.0.0.1:9100` by default. `metrics_bind` takes an IPv4
address. With the listener enabled, the daemon stops at startup if the address
is invalid or the bind fails, for example if the address is unavailable or the
port is already in use. Set `metrics_port` to an available port, set
`metrics_bind` to a valid local address with the intended reach, or set
`metrics_enabled = false` to start without HTTP.
See the [configuration reference](config.md#metrics_enabled).

There is no authentication, no TLS and no peer check. Whoever can reach the
address can read every endpoint, so the bind address is the only access control.
The endpoints are read-only and carry no ban list.

| Endpoint      | Response                                                                                   |
| ------------- | ------------------------------------------------------------------------------------------ |
| `/metrics`    | 200, `text/plain; version=0.0.4`. Prometheus metrics, listed below.                         |
| `/api/status` | 200, `application/json`. The daemon status with paths and addresses redacted.              |
| `/api/health` | 200 when ready, 503 when not, `application/json`.                                          |
| `/api/bans`   | 403, `text/plain`. Ban details are served only through the socket to an administrator.     |
| anything else | 404 `not found`.                                                                           |

```bash
curl --fail http://127.0.0.1:9100/api/health
```

```json
{"schema_version":1,"ready":true,"components":{"config":"ok","storage":"ok","sources":"ok","clock":"ok","enforcement":"ok","admin":"ok"},"cause":null}
```

### Request rules

| Rule                | Value                                                                              |
| ------------------- | ---------------------------------------------------------------------------------- |
| Method              | `GET` only. Any other method, `HEAD` included, returns 405 `only GET`.             |
| Query string        | Ignored.                                                                           |
| Request size        | 8 KiB of headers. A larger request returns 413 `request too large`.                |
| Read deadline       | 5 seconds from accept. The listener checks deadlines once a second, so a client that has not sent a complete request is closed without a response between 5 and 6 seconds after accept, with or without other traffic. |
| Concurrent clients  | 16. A further connection is closed without a response.                             |
| Accept rate         | 100 connections per second. Excess connections are closed and logged.              |
| Accepts per wake-up | 16. Connections still queued are taken on the event loop's next pass, so a burst does not hold the loop away from clients already connected. |
| Response size       | 64 KiB. A larger body returns 500.                                                 |
| Connection          | One request per connection; every response carries `Connection: close`.            |

Every response, errors included, carries `X-Content-Type-Options: nosniff`,
`X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`
and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`. No CORS
headers are sent, so a browser page on another origin cannot read the responses.

### `/api/health`

| Field            | Type           | Meaning                                                                  |
| ---------------- | -------------- | ------------------------------------------------------------------------ |
| `schema_version` | integer        | `1`.                                                                     |
| `ready`          | boolean        | True only when all six components are `ok`.                              |
| `components`     | object         | `config`, `storage`, `sources`, `clock`, `enforcement` and `admin`, each `ok`, `degraded`, `failed` or `unknown`. |
| `cause`          | string or null | The reason given by the first component that is not `ok`.                |

The status code is 200 when `ready` is true and 503 otherwise, so a `degraded` or
`unknown` component also answers 503. An open connection proves neither readiness
nor recent attack activity; read the body.

### `/api/status`

The same object `fail2zig status --output json` prints, in the redacted view that
members of the monitor group see. A field that does not apply is omitted, so test
for presence before reading a value.

| Group              | Fields                                                                                                                                         |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| Identity           | `version`, `runtime` (`"native"`), `generation` (64 hex digits), `mutation_revision`, `schema_version` (`1`).                                   |
| Protection         | `state` and `protection` share a value of `active`, `degraded`, `log-only` or `unknown`. `cause` reports the overall cause, including a storage error or, when nothing else explains it, an unhealthy unpaused source's error. It is `"none"` when clear. `protection_cause` identifies a firewall backend failure, or `FirewallLayoutNotApplied` when the installed rules differ from `protect_published_ports`. |
| Coverage           | `coverage` says what a ban covers: `host`, `host_and_published`, `host_published_unconfirmed` or `unconfirmed`. Omitted when the daemon only logs. See [what a ban covers](cli-fail2zig-client.md#what-a-ban-covers). |
| Bans               | `active_bans` (kernel entries, last known count when `stale`, omitted when `none`), `total_bans` (first kernel confirmations of active placements since daemon start), `decisions_total`. |
| Firewall knowledge | `knowledge` (`fresh`, `stale` or `none`), `confirmed_at_us`, `knowledge_age_ms`, `pending_bans`, `oldest_pending_ms`, `overdue_removals`, `oldest_overdue_ms`, `overdue_bookkeeping`, `dump_interrupted`. |
| Storage            | `storage` (the phase, `healthy` in normal operation), `sqlite_code`, `next_retry_ms`, `committed_records`.                                      |
| Sources            | `jails_active`, `unhealthy_sources`, `missing_sources`, `paused_sources`, and the `sources` array.                                             |
| Backend            | `backend`, `effect_backend`, `effect_stage`, `effect_cause`, `effect_mutation`, `effects_uncertain`, `overdue_effects`.                         |
| Worker and clock   | `worker_busy`, `worker_stalled`, `worker_busy_age_ms`, `worker_heartbeat_age_ms`, `clock_uncertain`, `expiry_overdue`, `expiry_uncertain`, `next_committed_expiry_us`. |
| Resources          | `memory_admission_bytes`, `uptime_seconds` (omitted while the clock is uncertain).                                                             |
| State file         | `state_file_bytes`, `state_file_pages` (allocated), `state_file_max_pages`, `state_file_used_pages` (allocated minus SQLite's free pages).       |
| Tracking pool      | `pool_sample_available`, `pool_sample_pending`, `pool_sample_as_of_us`; with a sample, `pool_tracked`, `pool_banned`, `pool_tracking_limit`, `pool_ban_limit`. |

Each entry of `sources` describes one log source: `jail`, `kind`, `state`,
`loss_events`, and when they apply `path`, `on_truncation`, `cause`, `inode`,
`committed_offset`, `observed_size`, `repair` and `last_loss`. `state` is `reading`,
`paused`, `missing`, `waiting` or `broken`; a `waiting` or `broken` entry has no
`path` and names the jail's source error in `cause`. The
[log file lifecycle](../guides/log-lifecycle.md) explains the states.

Fields ending in `_us` are microseconds since the Unix epoch; fields ending in
`_ms` are durations in milliseconds.

## Prometheus metrics

`/metrics` renders gauges and counters only; there are no histograms. Every
series has `HELP` and `TYPE` lines.

### Daemon-wide

These carry no labels and are all gauges.

| Metric                                    | Meaning                                                       |
| ----------------------------------------- | ------------------------------------------------------------- |
| `fail2zig_up`                             | Always `1` while the listener answers.                        |
| `fail2zig_native_storage_healthy`         | `1` when storage is healthy, `0` otherwise.                   |
| `fail2zig_native_committed_records`       | Records committed by the storage worker.                      |
| `fail2zig_native_worker_busy`             | `1` while the storage worker is working.                      |
| `fail2zig_native_worker_busy_age_ms`      | How long the worker has been busy, in milliseconds.           |
| `fail2zig_native_worker_stalled`          | `1` when the worker is considered stalled.                    |
| `fail2zig_native_worker_heartbeat_age_ms` | Milliseconds since the worker's last heartbeat.               |
| `fail2zig_native_clock_uncertain`         | `1` when the daemon cannot trust its clock.                   |
| `fail2zig_native_expiry_overdue`          | `1` when a ban expiry is overdue.                             |
| `fail2zig_native_expiry_uncertain`        | `1` when expiry state is uncertain.                           |
| `fail2zig_state_file_bytes`               | Size of the state file in bytes.                              |
| `fail2zig_state_file_pages`               | Size of the state file in pages; SQLite's limit is 278,528.   |
| `fail2zig_state_file_used_pages`          | Pages in use: the file's pages minus SQLite's free pages. New work waits near 262,144. |
| `fail2zig_pool_sample_available`          | `1` when a tracking-pool sample has been published.           |
| `fail2zig_pool_sample_pending`            | `1` while a new sample is being taken.                        |
| `fail2zig_pool_sample_as_of_seconds`      | Time of the sample, in seconds since the Unix epoch.          |
| `fail2zig_pool_tracked`                   | Partial failure counts across jails, one per jail and address. |
| `fail2zig_pool_banned`                    | Active ban slots in use.                                      |
| `fail2zig_pool_tracking_limit`            | Tracking capacity, 16,384.                                    |
| `fail2zig_pool_ban_limit`                 | Active ban capacity, 16,384.                                         |

The four pool occupancy and limit gauges and `fail2zig_pool_sample_as_of_seconds`
appear only once a sample is available. Alert on
`fail2zig_pool_sample_available` before relying on them.

### Per jail

These carry the label `jail="<name>"`. A jail's series appear when it starts or is
added by a reload and stop when it is removed.

| Metric                                   | Type    | Meaning                                                              |
| ---------------------------------------- | ------- | -------------------------------------------------------------------- |
| `fail2zig_jail_bans_active`              | gauge   | Live placements confirmed in the kernel. An enforcing jail omits this sample while confirmation is unavailable. |
| `fail2zig_jail_bans_total`               | counter | Bans issued.                                                         |
| `fail2zig_jail_failures_counted_total`   | counter | Failures counted toward a ban.                                       |
| `fail2zig_jail_ignored_detections_total` | counter | Detections skipped by an exclusion or ignore policy.                 |
| `fail2zig_jail_pool_evictions_total`     | counter | Partial counts displaced to admit a new subject in this jail.        |
| `fail2zig_jail_source_state`             | gauge   | `0` ok, `1` paused or unhealthy, `2` missing, `3` blocked.           |

The daemon counts a detection or eviction once its record commits. A
retry after rollback counts only the successful attempt. The jail that
admits a new subject gets the eviction count, even when the old subject
belonged to another jail. The upgrade summary reports conversion losses
separately. A daemon restart resets the counters.

### Useful alerts

```text
fail2zig_native_storage_healthy == 0
fail2zig_native_worker_stalled == 1
fail2zig_jail_source_state == 1
fail2zig_state_file_used_pages > 235929
fail2zig_pool_banned / fail2zig_pool_ban_limit > 0.9
```

The page threshold is 90 % of the 262,144-page capacity. Near the capacity new
work waits with `StorageCapacity` while installed rules stay in the kernel and
expiry, unban and cleanup continue; see
[state and resource limits](config.md#state_file).

## JSON from the administrative commands

Every administrative command accepts `--output json`. Use it for automation and
branch on the exit class, not on table text. The commands and their fields are in
the [administration reference](cli-fail2zig-client.md).

### What may change between releases

Each command has its own reply schema. A release can add commands or keys
without changing existing schema versions. Read the keys you know and
ignore the rest. Removing or renaming a key, changing its type or meaning,
or changing the shape of a reply requires a new `schema_version` for that
command.

Check the commands your script uses before upgrading.

- Run the new executable's `upgrade-check --output json` and read
  `admin_schemas` for the versions it will serve.
- Run `fail2zig version --output json` and read `daemon.admin_schemas`
  for the versions the running daemon serves.

The map lists commands whose replies have moved past schema 1. If a
supported command is absent, its schema is 1. Releases through 0.5.4
omit the entire map. Check that the command succeeded before reading it.
If your reader does not support a reported version, update the reader
before upgrading. Each command emits one current format.

`jails` and `list` return arrays, including `[]` when empty. Their versions
come from the map. An `ignore add` outcome also carries its own
`schema_version`.

### Nullable firewall confirmations

Three commands have used schema 2 since 0.5.5.

| Command | Map key | Fields that can be `null` when firewall confirmation is unavailable |
| --- | --- | --- |
| `jails` | `jails` | `active_bans` for an enforcing jail |
| `list` | `list` | `confirmed` and `enforced` on a live ban |
| `ignore add` | `ignore_add` | `confirmed` on a related ban |

Treat `null` as unknown. A count of zero means the jail has no confirmed
bans. On a live ban, `confirmed: false` means confirmation is pending.
The top-level `enforced` on an `ignore add` outcome remains a Boolean.

Direct socket clients still send version 1 requests. The `scopes` pages
used by `list` and the `ignore_add` outcomes carry reply version 2, even
when all values are known.

### Who may ask what

The socket is mode `0660` and identifies the caller by peer credentials.

| Caller                       | Queries answered                                                                 |
| ---------------------------- | -------------------------------------------------------------------------------- |
| uid 0 or the daemon's uid    | Everything, unredacted, and every mutation.                                      |
| Any other user in the group  | `status`, `config`, `stats`, `ignore list` and loss events, with paths and addresses redacted. |

A group member asking for ban lists, history or the firewall inventory gets code
403, `administrator required for ban, history and firewall details`.

### Pagination

`list` fetches its own pages. If a socket client resumes a `scopes` query
with a cursor from before 0.5.5, the daemon returns code 409. Restart the
query without a cursor. Each page reflects the bans at the time of that
request. A new ban that sorts before the cursor can be absent from the
remaining pages.

`history` and `firewall show` return pages. `--limit` takes 1 to 256 and defaults
to 64. Pass `next_cursor` back with `--cursor` to continue. Stop when
`next_cursor` is null.

For `history`, keep the same `--jail` and `--address` filters between pages.
The cursor marks the last record examined. A scan can reach its limit before
finding a match, so an empty `items` array can still have a `next_cursor`.

- A `firewall show` cursor lives 60 seconds, must be used with the same
  `--limit`, and is void once the retained observation changes.
- A `history` cursor expires when the record it points to is removed.
- A void cursor returns code 409, `cursor expired or observation changed; restart
  pagination without a cursor`. Start again without `--cursor`.

The 1 MiB socket response body includes a one-byte success tag and a four-byte
length. That leaves 1,048,571 bytes for the JSON page. If the page is larger,
the daemon returns code 413, `response exceeds 1 MiB`. Lower `--limit`.

### Protection status

The socket `status` reply includes these objects:

| Object | Fields |
| --- | --- |
| `active` | `held` and `cap`, the observed live count and fixed active cap. |
| `standing` | `available`, `unavailable_cause`, `entries`, `ceiling`, `ceiling_setting`, `promotions_waiting`, `pending`, `sets`, and `load`. Each set reports `name`, `family`, `entries`, `confirmed`, `confirmed_us`, `loaded_us` and nullable `reload` with `percent`. A running list change reports `state` and `percent`, with its `name` redacted for monitoring peers. |
| `records` | `retention_asked_s`, `retention_held_s`, and `records_since_us`. |

`retention_held_s` and `records_since_us` come from the sample dated by
`pool_sample_as_of_us`. Read them together:

| `retention_held_s` | `records_since_us` | Meaning |
| --- | --- | --- |
| number | time | Closed bans are kept back to that time. |
| number | null | No closed ban is kept. |
| null | null | Unknown. The daemon has not read its ban records yet, cannot read them, or its storage is not healthy. |

`promotions_waiting` counts the bans in `list` whose `held` value is set. It is null
until the daemon has published its active bans, and in log-only mode.

`firewall show` carries the same set view as `standing_sets`. The count in each
set is from the state file; standing entries are excluded from the active kernel
sample.

### Ban records

A `lookup` reply carries `coverage` beside `state`, with the values that `status` uses.

One record describes one placement. Find it in `lookup.placements`,
`standing.items`, `history.items`, or an `export` record line. Timestamps are
microseconds since the Unix epoch.

| Key | Type | Meaning |
|---|---|---|
| `id` | string | The placement's number in decimal; unique for the life of the state file |
| `state` | string | `active`, `standing` or `closed` |
| `pending` | boolean | The daemon still owes kernel work for it. A `standing` record with `pending` true is recorded and not yet in its kernel set |
| `origin` | string | `detection`, `manual`, `config`, `import` or `list`. |
| `jail` | string or null | The jail that decided it: detection, a temporary operator ban, a configured entry |
| `list` | string or null | The list's name, for origin `list` |
| `uid` | integer or null | The administrator who placed it, or promoted it by hand |
| `entry` | string or null | The canonical address or range this placement holds. In `lookup` it is the entry that covers the address asked. Null on a list's own record, where `entries` is the count |
| `entries` | integer or null | Origin `list` only: distinct entries in the edition |
| `sha256` | string or null | Origin `list` only: the SHA-256 the loader computed for the file, 64 hex digits. A label; the daemon does not check it |
| `strike` | integer or null | 1 to 4 for origin `detection`, else null. 4 is the fourth strike. With `origin` and `jail` it is the record's compact cause |
| `held` | string or null | `ceiling` or `unavailable`: a fourth strike kept as a 7-day ban |
| `forgiven` | boolean | Its strike no longer counts |
| `term_s` | integer or null | The term in seconds; null when permanent |
| `permanent` | boolean | True when there is no end |
| `placed_us` | integer | When the decision was made |
| `confirmed_us` | integer or null | First kernel confirmation of this address. **Always null while `state` is `standing`** |
| `deadline_us` | integer or null | When the active ban ends; null when it was placed permanent. A promoted record keeps it: it is when the old active entry ends |
| `set` | object or null | `standing` only: `{"name": string or null, "confirmed": boolean, "confirmed_us": integer or null}`, the kernel set that holds the entry and when that set was last confirmed loaded. `name` is `hosts4`, `hosts6`, `ranges4` or `ranges6`, and null for a list, which spans several sets |
| `promoted` | object or null | A promotion by hand: `{"at_us": integer, "uid": integer}`. `term_s` and `strike` keep the original active ban's values |
| `adjusted` | object or null | A deadline the product changed: `{"reason": "upgrade" \| "config" \| "import", "at_us": integer, "original_deadline_us": integer or null}` |
| `end` | string or null | `closed` only: `expired`, `unban`, `release`, `list_replaced`, `list_removed`, `load_abandoned`, `config_removed`, `jail_removed`, `jail_disabled`, `import_rollback`, `log_only` or `before_upgrade` (the release that placed it kept no end, and `ended_us` equals `placed_us`). A word the client does not know is printed as it is, escaped |
| `ended_us` | integer or null | When the end was decided: the deadline, or the operator's request |
| `removed_us` | integer or null | When the kernel was seen without the address; null when that was not observed or another placement kept the entry |
| `seq` | integer or null | `closed` only: the history cursor |
| `match` | string or null | The matched log text, when it is kept and an administrator asks with `--details` |

`export` writes a `type: "header"` object with `schema_version`, `product`,
`version`, `since_us`, `until_us`, `exported_us` and `records_since_us`.
The header gives the bounds sent to the daemon. Without `--since`, `since_us`
is zero, even for an empty export. The separate `records_since_us` is the
end time of the first closed record still held in journal order, or null
when none remain. A later entry can have an earlier end time.
Each placement has `type: "record"`. An export closes with
`{"type":"end","records":1904}`, where `records` counts the record lines.
The closed scan includes bans ended in `[since, until)`. The open scan includes
placements open at the export's start and placed before `until`. If a placement
ends during the export, its closed record can follow the open record under the
same ID. Use the last record for each ID. A failed stream has no end line.

### Errors

A refused or failed query prints one object and exits non-zero:

```json
{"error":{"code":403,"message":"administrator required for ban, history and firewall details"}}
```

| Code | Meaning                                                                                  |
| ---- | ---------------------------------------------------------------------------------------- |
| 400  | The request is malformed: an unknown kind, a bad `--limit`, a malformed cursor.          |
| 403  | The caller is not an administrator, or a mutation came from a uid that may not mutate.   |
| 404  | `unknown jail`.                                                                          |
| 409  | The cursor expired, or the ban set or configuration changed during the query. Without `--cursor` the message is `ban set or configuration changed during the query; run it again`. |
| 413  | The response would exceed 1 MiB.                                                         |
| 500  | `query source failed`: the daemon could not read what the query needs.                   |
| 503  | `query source is not available`: the daemon has not published that view yet.             |

A connection the daemon has no slot for gets code 429, `daemon busy: all control
connections in use; retry`, and `fail2zig` exits 3. An oversized frame or a stalled
request or reply is closed without an error. The limits are in
[socket limits](cli-fail2zig-client.md#socket-limits).

The command's exit status follows the
[exit classes](cli-fail2zig-client.md#exit-classes): a mutation that was applied
without full confirmation exits 4, one whose outcome is unknown exits 5, and every
other refusal exits 1.

### Mutation and reload outcomes

`ban`, `unban`, `ignore add`, `ignore remove`, the `jail` controls, `history reset`,
the online `repair-source`, `firewall withdraw`, the migration steps and `reload`
print one outcome object. The `schema_version` is 2 for `ignore add` and
1 for the other commands. A ban returns an object like this one.

```json
{"schema_version":1,"kind":"ban","outcome":"applied","request_id":"5a7e915a52680c0d8277b795c673dd4267605d7ba1d441984066c0dc501652c3","generation":"c7494c561ce8305611a9f8400696e77ab4cfe21b853525039676cf992dcb0ae1","mutation_revision":42,"enforced":true,"reasons":[]}
```

A reload carries `schema_version`, `outcome`, `request_id`, `generation` and
`reasons`. `request_id` is 64 hex characters: the id the client sent with the
request. The daemon writes the same id as `request=` on the request's audit line.
`generation` is the generation the daemon is running when it replies.

| `outcome` | Code | Exit | Meaning |
| --- | --- | --- | --- |
| `applied` | ok | 0 | Committed and, for a ban or unban, confirmed in the kernel. When the command changes bans, `list` already shows the change. |
| `noop` | ok | 0 | Reload only: nothing changed. |
| `rejected` | 409 | 1 | Nothing was committed; the store rolled back and the running generation is kept. The reason names the cause. |
| `absent` | 404 | 1 | The jail or owner does not exist. |
| `restart_required` | 412 | 1 | Reload only: a changed key applies only at start. |
| `partial` | 507 | 4 | The change committed and a later step failed: kernel confirmation within the deadline, the update of the ban list that `list` reads, or the revision read-back after a reload. |
| `uncertain` | 508 | 5 | A commit or rollback failed, or the kernel outcome is unknown. Storage reopens before the next change. |
| `pending` | 508 | 5 | The reply deadline passed while the daemon is still running the request. Its final outcome goes to the audit line with the same `request_id`. |

The reply deadlines are 3 s for most commands, 4 s for `ignore add --unban`, 10 s
for `firewall withdraw` and the migration steps, and 2 s for `reload`. A request
the daemon has not started by then is `rejected` with `worker did not accept the
request within <n> ms; no state was changed`. Only one administrative command and
one reload run at a time; a second is `rejected` with `administration already in
progress` or `reload already in progress`. The
[troubleshooting guide](../guides/troubleshooting.md#a-command-answers-pending-uncertain-or-partial)
says what to do after `pending`, `uncertain` and `partial`.

### `stats`

`fail2zig stats --output json` reads the worker's published snapshot. Its
counters accumulate from daemon start and reset on restart.

| Field                                                                                   | Meaning                                                       |
| --------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `available`, `reason`                                                                   | Whether a snapshot exists; if not, `not_published`, `backend_unavailable` or `log_only`. |
| `backend`, `uptime_seconds`, `snapshot_age_ms`                                          | The firewall backend and the age of this snapshot.            |
| `knowledge`, `knowledge_age_ms`                                                         | How current the daemon's view of the kernel is.               |
| `view_ready`, `view_entries`, `last_observed_installed`                                 | The daemon's view of its installed bans.                      |
| `pending_live_dispatches`, `overdue_blocking_removals`, `overdue_bookkeeping`           | Work waiting on the kernel.                                   |
| `accepted_readbacks`, `dump_interruptions`, `acknowledged_batches`                      | Kernel readbacks and install batches since start.             |
| `events_applied`, `events_dropped`, `view_rebuilds`, `view_restarts`, `incremental_updates` | How the view was kept current.                             |
| `expiry_batches`, `expiries_prepared`                                                   | Ban expiry work.                                              |
| `retirement_batches`, `retry_subjects_retired`, `retry_subjects_examined`, `retirement_pinned_state`, `retirement_pinned_effect`, `retirement_refused` | Cleanup of partial failure counts whose windows have elapsed. |
