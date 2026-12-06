# Qualification

The sustained-load run, kept for a release or a specific concern, never hosted
CI. Ruby with the standard library, run as root on a lab host. The release
upgrade check lives with the lab tooling, outside this repository.

## Load

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/load.rb
```

It uses the proof helpers, so it runs in its own network namespace and transient
unit and leaves nothing behind. About 16 minutes:

- 3 new offenders per second for 10 minutes with 2-minute bans, one offender
  repeating every 2 seconds, and one permanent ban;
- a 5-minute drain.

| Budget | Value |
|---|---|
| Log line to kernel, p95 (sampled every 2 s) | 5 s |
| Daemon resident memory | 150 MiB |
| State file and its WAL | 272 MiB |

After the drain only the permanent ban may remain, with healthy storage, fresh
kernel knowledge and no overdue removals.

## Publication

**Needs:** An isolated `f2z-target` proof namespace, a `-Ddiag` candidate with metrics, Ruby, SQLite, curl and nftables.

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-publication.rb
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/kept-owner-publication.rb
```

The first check compares a log-only jail's listings and enumeration counts across a below-threshold detection. The second checks owner reads when a native detection keeps an existing manual ban and verifies the following release and replacement against the kernel. Run each with the same inputs on both diagnostic binaries.

The page-boundary check uses the same private host with a release or diagnostic binary. It ingests 257 mixed-family subjects and checks the complete listing after restart. With `--ceiling`, it takes one genuine decision and prepares the remaining retry rows in the stopped fixture, then checks every position in the 65,536-row listing.

```bash
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-page-boundary.rb
sudo env FAIL2ZIG_PROOF_HOST=1 FAIL2ZIG_BIN=/absolute/path/fail2zig ruby tests/qualification/log-only-page-boundary.rb --ceiling
```
