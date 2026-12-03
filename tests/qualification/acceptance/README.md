# Independent daemon acceptance

Run one capability against one explicit candidate. No command builds a candidate,
installs a service, runs a preceding scenario, or starts a performance campaign by
omission. `run.py --list` lists selections; `--preflight` checks inputs without
starting a process or creating the work directory.

Python 3.11+ is harness tooling only. The product remains Zig with embedded SQLite.
These adapters preserve the load incident scenarios formerly kept in lab scratch
scripts: enforcement=B1, notify=B4, load=B5. The raw nftables oracle,
`kernel_oracle.c`, is in this folder.

## Build once

From the repository root (Zig 0.17.1):

```bash
zig build -Doptimize=ReleaseSafe --prefix .zig-cache/acceptance-bin
zig build build-smoke-tests \
  -Doptimize=ReleaseSafe --prefix .zig-cache/acceptance-bin
cc -O2 -Wall -Wextra tests/qualification/acceptance/kernel_oracle.c \
  -o .zig-cache/acceptance-bin/bin/kernel_oracle
sha256sum .zig-cache/acceptance-bin/bin/*
```

The `build-*-tests` steps compile and install into the given prefix **without
executing**. Use `-Dtarget=x86_64-linux-musl` for the target binaries when needed.
Build the oracle for the target too. Record candidate and suite hashes from the
same source; hashes establish artifact identity, not matching-source provenance.
Do not rebuild or overwrite artifacts during a run.

## Select one module

On the authorized Linux test host, with the repository's `tests/qualification`
directory and artifacts present:

```bash
python3 tests/qualification/acceptance/run.py --module enforcement --backend nftables \
  --binary /absolute/path/fail2zig --sha256 EXPECTED_64_HEX_DIGITS \
  --oracle /absolute/path/kernel_oracle --work /var/tmp/f2z-enforcement-new
```

`--work` must not exist; its parent must exist. Each run owns that directory,
its network namespaces, sockets and child processes. Drivers reject paths that
cannot safely be embedded in their generated configuration. Every run records
command, artifact identity, exit status and elapsed time in `result.json`, with
output in `run.log` and scenario data in `scenario/`. Missing tools, unexpected
skips, empty suites and incomplete evidence are not passes.

| Module | Independent behavior | Approximate fixed workload |
|---|---|---|
| `smoke` | Delivered daemon/client status, jails, version and deadlines | One existing integration case |
| `enforcement` | 210 bans, kernel membership, banned/reachable TCP controls, clean stop | 4/s, 60s settle, 120s hold |
| `notify` | A populated 400-subject restart reaches READY under Type=notify with the startup timeout extended; a stalled start times out without READY | 20s systemd timeout, own 400-ban population |
| `load` | Sustained arrivals, hot/permanent owners, expiry/retirement, drain, resource and latency evidence | 30min load + 15min drain |

Every module uses nftables; `--backend nftables` is required. Per-backend
lifecycle on nftables, iptables and ipset is in the release gate
(`../release_gate.sh`). Ban deadlines across restart, source repair and the
live-counter recount are proven in `../../proofs/`.

`smoke` additionally requires `--suite-binary /absolute/path/smoke-tests` and
`--suite-sha256 EXPECTED_HASH`. `F2Z_TEST_DAEMON` binds the smoke harness to the
verified candidate, including its client subprocesses.

Nftables work runs in disposable user/network namespaces. `notify` alone creates
uniquely named systemd units and named namespaces through `sudo -n`; it stops and
removes only those resources. It never changes the installed service. It
populates its state with `notify/populate.sh` in a rootless namespace first. If
startup is too fast to exercise the timeout extension, it reports unqualified,
not pass. Run modules serially when comparing performance on a small target.

## B5 without the chain

Select `--module load` directly with the same explicit candidate arguments.
There are no dependencies on enforcement or notify. The original
preset is 3 new subjects/s, a hot subject every 2s, 600s bans, 1800s load and 900s
drain. `--plumbing` selects a short mechanics-only exercise, clearly labelled;
it cannot satisfy the full performance requirement.

One failure remains open: the load workload retained all subjects but failed the 5s p95
latency requirement. An expected failure still returns nonzero. The evaluator
bounds latency from the preceding absence to completion of first presence;
ambiguous samples are incomplete. Resource ceilings remain 150MiB RSS and 272MiB
DB+WAL. Idle CPU is measured, without the retired 2% gate. Review load-phase
plateau and hot-subject retention evidence separately where the automatic
summary cannot establish them; it must not claim full acceptance from latency
alone. Continuing a failed run's drain should answer a specific cleanup question.

For changes to test wiring alone, retained R3 evidence can validate the evaluator
and the short exercise can validate orchestration. That is not fresh full-load
qualification. Do not repeatedly run B5 to rediscover its known failure.

After acceptance and a local checkpoint, remove ordinary scratch runs. Preserve
only material needed by an active defect or release qualification. Git retains
scenario code; one module summary is enough, not a receipt per assertion.
