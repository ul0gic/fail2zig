# Qualification

The sustained-load run, kept for a release or a specific concern, never hosted
CI. Ruby with the standard library, run as root on a lab host. The release
upgrade check lives with the lab tooling, outside this repository.

Set `sha` to the published release checksum or to the checksum from the
development build being qualified. [Getting the release checksum](../proofs/README.md#run).

## Load

**Needs:** A `-Ddiag` candidate beside the release candidate.

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_PROOF_SHA256="$sha" FAIL2ZIG_BIN=/absolute/path/fail2zig FAIL2ZIG_DIAG_BIN=/absolute/path/diag/fail2zig ruby tests/qualification/load.rb
```

It uses the proof helpers, so it runs in its own network namespace and transient
unit and leaves nothing behind. The daemon is the diagnostic build with its clock
at 30 times real time (`F2Z_DIAG_CLOCK_RATE=30`), so a first strike's hour-long
ban lasts 2 minutes and a second strike's day outlasts the run. About 16 minutes:

- one operator permanent ban, placed first;
- 3 new offenders per second for 10 minutes, each banned at strike 1, and one
  offender repeating every 2 seconds, which is banned again at strike 2 once
  its first ban ends;
- a 5-minute drain.

| Budget | Value |
|---|---|
| Log line to kernel, p95 (sampled every 2 s) | 5 s |
| Daemon resident memory | 150 MiB |
| State file and its WAL | 272 MiB |

After the drain `list` and the active sets hold only the repeating offender at
strike 2, `standing` holds only the permanent ban, which never left its standing
set, and status reports healthy storage, fresh kernel knowledge and no overdue
removals.

## Log-only records

This check needs an isolated network namespace on the proof host, Ruby and nftables. The `--ceiling` profile also needs the `f2z-load-fixture` generator
(`FAIL2ZIG_LOAD_FIXTURE`, default `/usr/local/bin/f2z-load-fixture`).

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_PROOF_SHA256="$sha" FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-publication.rb
```

A log-only jail's decision is a closed record with end `log_only` in `history`,
never a `list` row, a strike or a kernel element. The check takes a decision
below and at the threshold, reads `history` and `status.records`, and restarts
on the same state.

The page-boundary check ingests 257 mixed-family subjects and walks every
`history` page before and after a restart. With `--ceiling`, it starts on
16,384 prepared closed records and one genuine decision.

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_PROOF_SHA256="$sha" FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-page-boundary.rb
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_PROOF_SHA256="$sha" FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-page-boundary.rb --ceiling
```
