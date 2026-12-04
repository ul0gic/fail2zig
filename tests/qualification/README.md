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
