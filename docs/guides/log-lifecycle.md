---
title: 'Log file lifecycle'
description: 'How a file source records its position and what happens on rotation, truncation, replacement and a missing log, with the on_truncation policy and repair-source.'
sidebar_position: 4
category: Getting Started
audience: operator
last_verified: 2026-10-22
---

A file source has one job: read every record once and lose none it has
acknowledged. This page describes how fail2zig keeps that promise through the
ordinary life of a log file, what each view shows, and the one decision the
operator makes per jail. The [fail2zig(1)](../man/fail2zig.1) and
[fail2zig.toml(5)](../man/fail2zig.toml.5) pages are the exact reference.

## Reading position

The daemon saves a checkpoint for each log file, including its inode and
the byte offset through the last completed line. A restart resumes there.
If a line is waiting for capacity, the checkpoint stays before that line
and the daemon retries it with its original receipt time.
Records written after the committed offset and then removed from the file
before they were read were never read; the policies below record that loss, they
do not recover those records.

On the first scan of a log path at startup, the daemon skips complete lines
in undated files without a saved position. If the last line is unfinished,
it starts immediately after the last complete newline, or at byte zero if
the file contains none. It reads the line once its writer completes it.
Files with saved positions resume there.

On later scans, the running daemon reads a newly matched file from the
beginning. A jail waiting for an active ban slot or a correlation key
retries the held record before it checks sibling files and discovers new
ones. If the daemon restarts before it saves a new file's position, the
first scan can skip complete undated lines written during that wait.
This includes a new file at a rotated log's original path.

File records have a 2,048-byte limit including the encoded newline. The reader
scans a longer line in bounded chunks and keeps its checkpoint at the start of
the line until it finds the newline. At a partial EOF it waits for the writer.
On completion, the daemon commits one `rejected-oversized` disposition and the
offset just past the newline. Matching resumes with the next record. After a
restart, an unfinished line is read again from the saved checkpoint.
The reader expects the writer to append to an unfinished line. A rewrite that
keeps the saved prefix and regrows between reads can look like ordinary growth.

Decoded text has its own 2,048-byte limit. A line whose text is longer after
decoding, including any replacement of invalid encoding, is not matched: the
daemon commits it with the disposition `time-rejected-malformed` and the offset
just past it, and counts it as `malformed` in the warning about rejected
records, logged at most once a minute.

Journal sources apply the same 2,048-byte limit to `MESSAGE`, before and after
decoding; a `MESSAGE` that is not valid text is rejected as malformed and its
cursor saved. For a JSON line
over 64 KiB, the reader streams the entry in bounded chunks and checks the
whole object through its newline. The top-level `__CURSOR` can follow the
message. Once the reader verifies the entry and its single cursor, the daemon
commits one oversized rejection at that cursor and continues with the next
entry. A malformed entry or a missing, repeated or invalid cursor pauses the
source at the previous checkpoint.

## Rotation

A rotated-out file stays attached while it exists in its directory and is read to
its end, never skipped. Once it is removed and was read to its end, it is retired,
and the current file resumes at its committed offset. While both exist, each takes
one of the jail's 8 file places ([globs and the file limit](#globs-and-the-file-limit)). A rotated file removed while
it still held unread bytes is a continuity loss with reason
`rotated_unread_removed`, recorded as an event and shown by `status`. Under
`on_truncation = "restart"` the jail no longer pauses on rotation.

## Truncation in place

Same inode, size below the committed offset: reason `truncated`. Under `refuse`,
the default, the source pauses, the daemon keeps running and every other jail
keeps enforcing. `status` shows a `Paused:` block with the jail, path, cause
`ResumeLost` and the reason, for example
`Paused: sshd /var/log/auth.log (ResumeLost: truncated)`, then the exact
`repair-source` command. It applies through the running daemon;
no stop or restart is needed. Under
`restart` the source resumes at offset 0 of the file and records the event.

## Replacement

The writer recreated the file, so a different file sits at the path and the
previous one exists nowhere in its directory. PortSentry does this at every start.
Reason `replaced`; the same policy split as truncation. Under `restart` the
source resumes at offset 0 of the replacement. A file replaced while the daemon
runs is not a loss: the daemon still holds the previous file open, reads it to
its end and then follows the new file, as for a rotation. The `replaced` reason
applies when the daemon starts and its committed file is nowhere in the
directory.

## Changed prefix

Same inode, size at or above the committed offset, but the file's first bytes
differ from what was read: reason `prefix_changed`. It happens when a writer
rewrites the file in place, or deletes the log and creates it again on an inode
number the filesystem reuses. Under `refuse` the source pauses as for
truncation. Status shows `(ResumeLost: prefix_changed)` and explains that
repair does not apply. Check which process rewrote the file. Restoring the
original file contents can reestablish continuity. To accept the loss, choose
`on_truncation = "restart"` for this jail and restart the daemon.
Under `restart` the source resumes at offset 0 and records a
continuity-loss event with reason `replaced`, because the bytes that were read
are no longer in the file.

## Missing file

A log that is absent at start, or deleted while the daemon runs, is reported by
`jails` as `missing (FileNotFound)`. The source stays healthy, protection is not
degraded, one warning goes to the daemon log, and reading resumes when a file
appears at the path. A deleted file that was read to its end is released after
five quiet minutes with nothing lost; one info line records it, and the jail
stays `missing` until a file comes back. `status` shows a `Missing:` row with
the jail and path (JSON `missing_sources`), and the
`fail2zig_jail_source_state` metric reports value `2`. A missing log is not an
error.

## Globs and the file limit

A `logpath` entry can be a glob such as `/var/log/nginx/*.access.log`. A jail
reads at most 8 files across all its entries. A file the jail reads keeps its
place, with its checkpoint, when discovery runs again and across restarts; a newly
matched file never takes over another file's position. Free places go to new
matches in the order of the `logpath` entries, then in byte order of path.

When the matches exceed the free places, the jail keeps reading the files it has
and the others wait unread. `status` shows a `Limited:` row with the jail,
pattern and number of unread files, for example
`Limited: nginx /var/log/nginx/*.access.log (SourceLimit: 3 unread)`, and the
daemon logs a warning, at most once a minute, when the number changes. The source
stays `ok` in `jails` and protection is not degraded. A waiting file is read from
its start once a place frees up.

While files wait, a file read to its end that has not grown for 5 minutes gives
up its place, renamed or not, and the next waiting file takes it. The daemon logs
each release and remembers where the file stopped: if it grows again it waits for
a place and is read from there. After a rotation, a glob over more than four logs
rotated by renaming leaves some successors waiting for up to 5 minutes, until the
rotated copies have been quiet that long. The full rule is in
[glob limits](../reference/config.md#glob-limits).

Discovery visits at most 65,536 directory entries per pass across a jail's
patterns and follows a pattern at most 16 path components deep. A pattern that
exceeds either limit pauses the source with cause `DiscoveryEntryLimit` or
`DiscoveryDepthLimit`; narrow the pattern and restart the daemon.

## Refused paths

A watched log must not be a symbolic link at its last component, and neither
the file nor its directory may be writable by every user; group write is allowed,
and a sticky `/tmp`-style directory is refused. A refused log pauses with cause
`LogPathSymlink` or `LogPathWritableByOthers`, the daemon log names the path and
a link's target, which you configure instead, and other jails keep enforcing.
Whoever may write a watched log decides what it says, so give write access only
to the program that writes it. A path that names something other than a regular
file, such as a directory or a FIFO, pauses with cause `NotRegularFile`.

The check runs each time the source opens the path, so a log replaced by a
symbolic link while the daemon runs is refused at reopen with the same cause. A
refused source shows `paused` in `jails` and `status`, and `status` prints
`Repair: no offline repair applies to this cause; see the daemon log.` instead
of a `repair-source` command. At startup the daemon log carries two lines:

```text
native: log path=/var/log/app.log refused: it is a symbolic link to /srv/app/app.log; configure the target path instead
native: jail=app source=file paused at startup: LogPathSymlink; other jails enforce; no offline repair applies to this cause; see fail2zig status
```

To recover:

1. Fix the path. For a symbolic link, set `logpath` to the target the log names.
   For a writable path, remove the write permission for other users, for
   example `sudo chmod o-w /var/log/app.log`, or on its directory.
2. Restart the daemon: `sudo systemctl restart fail2zig`.
3. Run `fail2zig jails` and confirm the jail's SOURCE HEALTH is `ok`.

`repair-source` does not apply to these causes. Restart the daemon rather than
relying on `reload`, which is not a confirmed way to clear the pause.

## What the views show

`jails` reports SOURCE HEALTH per jail:

| Value             | Meaning                                                                        |
| ----------------- | ------------------------------------------------------------------------------ |
| `ok`              | Reading at the committed offset.                                               |
| `missing (cause)` | No file at the path; healthy, resumes when one appears. JSON `source_missing`. |
| `waiting (cause)` | `ContextCapacity` means a correlation rule holds eight live keys. `RetryCapacity` means the record needs an active ban slot. `StorageCapacity` means the state file needs room for the write and its reserve. Reading resumes automatically at the blocked record. |
| `paused (cause)`  | Status gives the cause and the command for a repairable loss. A changed prefix requires investigation. For a [refused path](#refused-paths), fix the path and restart the daemon. |
| `broken (cause)`  | The source failed; the cause in parentheses names why.                         |

`status` adds `Sources: N unhealthy` and these rows:

- one `Paused:` block per paused source, with its repair command or an explanation;
- a `Waiting:` or `Broken:` row with the cause, for a jail whose source is unhealthy but
  not paused;
- a `Missing:` row per configured path with no file;
- a `Limited:` row per glob with files left unread;
- a `Loss events:` row for every source that resumed under `restart`, including after a
  changed prefix. `--details` lists each retained event, newest first, up to 256 per
  source.

In JSON, `paused_sources` counts the paused sources and `sources[]`
carries, per source, `state`, `cause`, `loss_reason`, `inode`, `committed_offset`,
`observed_size`, `repair`, `loss_events` and `last_loss`.

A reading source with oversized rejections also appears here. Its `oversized_rejections` count is saved
with its cursor. Table output shows positive counts under `Oversized:`. Plain
output reports the count on a `source_rejections` line. Retiring the file cursor
also retires its count. Use
`status --output json`; there is no `--json` flag.

A continuity pause keeps the cause `ResumeLost`; the reason the daemon detected
is a separate detail. `loss_reason` is `truncated`, `prefix_changed` or
`replaced`, and `null` for any other pause, including a rotated file removed
with unread bytes and a pending record that no longer matches the file. For a
log rewritten in place under `refuse`, `status --output json` reports a row like
this one:

```json
{"jail":"sshd","kind":"file","path":"/var/log/auth.log","on_truncation":"refuse","state":"paused","cause":"ResumeLost","loss_reason":"prefix_changed","inode":1835021,"committed_offset":4096,"observed_size":4210,"repair":null,"loss_events":0,"last_loss":null,"oversized_rejections":0}
```

Plain output ends the `source` line with the reason, or `-`:

```text
source	sshd	file	/var/log/auth.log	paused	ResumeLost	refuse	0	-	-	prefix_changed
source_rejections	sshd	file	/var/log/auth.log	1835021	0
```

At startup the daemon log names it after the size:

```text
native: jail=sshd source=file path=/var/log/auth.log paused at startup: ResumeLost (inode=1835021 committed_offset=4096 size=4210 reason=prefix_changed); other jails enforce; no offline repair applies to this cause; see fail2zig status
```

## `on_truncation` rules

The key is per jail only and is rejected in `[defaults]`, so accepting loss is
chosen for each source and never inherited. It applies to file sources only and
covers every `logpath` of the jail. `"refuse"` is the default and pauses the
source. `"restart"` accepts the loss on truncation, a changed prefix,
replacement or a rotated file removed with unread bytes, resumes and records a
continuity-loss event. The diagnostics
are `InvalidTruncationPolicy`, `TruncationPolicyNotFileSource` and
`TruncationPolicyNotAllowedInDefaults`. A change is restart-only; `reload`
reports `restart_required` naming the key. Neither value recovers lost records.

```toml
[jails.portsentry]
filter = "portsentry"
source = "file"
timestamp = "iso8601"
logpath = ["/var/log/portsentry.log"]
on_truncation = "restart"
```

## `repair-source`

`repair-source` acknowledges one loss for one configured file source. The online
form runs through the daemon's socket while it is running, with no jail's rules
withdrawn; it is a mutation and writes an audit line. The offline form runs on a
stopped daemon's state when the socket is absent, and is the path for a daemon
that cannot start. Both print the same text and use the same exit status.

The token identifies the repair. The daemon proposes one of the form
`ack-<inode>-<committed_offset>-<detected_unix_seconds>`. Copy the command from
the status table or the `repair` field in JSON. The command includes `--config`
with an absolute path when the daemon uses a custom configuration. Run it in
Bash if you see `$'...'` quoting. This preserves control characters and non-ASCII
bytes in filenames. Plain output escapes backslashes for scripts.

Repeating the command returns the committed outcome even while the daemon
rebuilds its state after the repair. Reading that outcome leaves the source
position and the mutation revision unchanged.
The newest 256 outcomes are kept; an older token stays reserved and is refused,
and a different token after a successful repair is refused because the source is
no longer truncated. The repair refuses a source with nothing to acknowledge, a
rewritten prefix, a pending receipt, or a checkpoint changed since observation. Exit 0 on success or
replay, 1 on refusal, 2 on usage errors. Through a running daemon it can also exit
3 when the daemon cannot serve the repair, and 5 when the connection fails after
the request was sent; after a 5 the outcome is unknown, so repeat the same command.

```bash
sudo fail2zig repair-source --jail portsentry \
  --source /var/log/portsentry.log --token r1 --acknowledge-truncation
```

Use the command `status` prints; it carries the proposed token.
