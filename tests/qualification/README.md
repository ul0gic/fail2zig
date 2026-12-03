# Qualification

Release and capacity checks run on purpose on a disposable lab host, never in
hosted CI. Both are Ruby with the standard library and run as root.

| Path | What it checks |
|---|---|
| `release_gate.rb` | Cuts an installed baseline over to a candidate, upgrades it in place, holds it running, and restores the baseline |
| `load.rb` | Ten minutes of steady offenders on nftables, then a five-minute drain, judged against the load budgets |

Proofs in `../proofs/` cover each control. These two cover what proofs do not:
an upgrade of a real installation and sustained load.

## Release gate

The gate stops and replaces the host's baseline service for the length of the
run. Use a disposable VM or booted container with a baseline fail2zig installed
and no active bans, never a host whose protection matters.

Build the x86_64 musl ReleaseSafe candidate, copy its `bin/` directory together
with `deploy/`, `scripts/` and `tests/qualification/` to the host, and run:

```bash
sudo ruby tests/qualification/release_gate.rb /absolute/path/to/bin 30
```

The host needs Ruby, systemd, journald, iproute2, util-linux, nftables, iptables
(including ip6tables) and ipset.

`release_gate.rb ABSOLUTE_BIN_DIR [HOLD_SECONDS]`, with `HOLD_SECONDS` from 0 to
120:

1. Saves the baseline binary, unit, configuration, man pages and documents to a
   new `/var/backups/fail2zig-release-gate.*` directory.
2. Refuses the cutover while the baseline daemon has active bans. Stops it,
   refuses while any fail2zig process runs or holds the state open, copies and
   verifies the state tree, moves the original aside and deletes the one owned
   baseline nftables table.
3. Installs the candidate with `scripts/install.sh --local-bin` on fresh state.
   This is a fresh-state cutover, not a conversion of the baseline's bans.
4. Installs the shipped example as the configuration, after checking it keeps
   the state path, the `sshd` jail on journald and `recidive` on internal input.
5. Starts the service, checks that the running executable is the candidate,
   holds for `HOLD_SECONDS`, then requires no restarts and protection `active`.

Whatever happens, it then stops the candidate, deletes only the owned `f2z_`
tables the run added, and restores the binary, unit, configuration, state, man
pages, documents, and any service account or group the installer created. It
restarts the baseline if it was running and compares the restored files and the
nftables ruleset with the baseline. A failed state restoration leaves the
service stopped. The backup is deleted only after an exact restoration.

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
