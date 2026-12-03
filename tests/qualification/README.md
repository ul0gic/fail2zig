# Qualification

Release and capacity checks on the lab target: the release gate (upgrade,
start, stop and a held start on the installed service), and the acceptance
modules for sustained enforcement, Type=notify startup and sustained load.
Nothing here runs in hosted CI.

| Path | What it checks |
|---|---|
| `release_gate.sh` | Cuts the installed baseline over to a candidate, checks it, and restores the baseline |
| `run-remote.sh` | Builds the candidate and the lifecycle helper here and runs `release_gate.sh` on a remote host |
| `acceptance/` | One module per run against an explicit, hash-pinned candidate; see [its README](acceptance/README.md) |

The release gate also uses two files that wait in `../e2e/` for their
contract rewrite: the lifecycle helper `ban_lifecycle.zig` and
`deploy_status_honesty.sh`.

## Release gate over SSH

The gate stops and replaces the target's baseline service for the length of the
run. Use a separately authorized disposable VM or booted container with a
baseline fail2zig already installed. Do not run it against the published lab
service.

```bash
tests/qualification/run-remote.sh user@disposable-systemd-host -- --hold-seconds 30
```

`run-remote.sh` builds the x86_64 musl ReleaseSafe candidate and the lifecycle
helper locally, then sends only the binaries, `deploy/`, `scripts/`,
`release_gate.sh` and `deploy_status_honesty.sh` by tar over SSH into a new
`/tmp/fail2zig-e2e.*` directory on the target, and runs the gate there with
`sudo`. Every SSH connection uses one key with `IdentitiesOnly=yes` and
`PreferredAuthentications=publickey`; override the key with `F2Z_SSH_KEY`.

The target needs systemd, journald, iproute2, util-linux, nftables, iptables
(including ip6tables) and ipset. No Python is needed on the target.

## What the gate does

`release_gate.sh ABSOLUTE_BIN_DIR [HOLD_SECONDS] [full|service|journal]` runs as
root, with `HOLD_SECONDS` from 0 to 120 and the profile `full` by default.

1. Saves the baseline binary, unit, configuration, client, man pages and
   documents to a new `/var/backups/fail2zig-release-gate.*` directory.
2. With `full`, runs the lifecycle helper in a private network namespace: the
   deep profile on nftables (IPv4 and IPv6, ownership overlap, restart, expiry
   and cleanup), then representative install, readback, expiry and cleanup on
   iptables and ipset.
3. Refuses the cutover while the baseline daemon has active bans. Stops it,
   refuses while any fail2zig process runs or holds the state open, verifies a
   copy of the state tree, moves the original state aside and deletes the one
   owned baseline nftables table.
4. Installs the candidate with `scripts/install.sh --local-bin` on a fresh state
   at `/var/lib/fail2zig/state.bin`. This is a fresh-state cutover, not a
   conversion of the baseline's counters, bans or source positions.
5. Writes an upgrade configuration from the installed example, with the `sshd`
   jail on journald and `nginx-http-auth` disabled.
6. With `full` or `service`, runs `deploy_status_honesty.sh`: a journald jail
   reports its source as `journal`, and retained ban totals survive a restart.
7. Starts the service, checks that the running executable is the candidate,
   holds for `HOLD_SECONDS`, then requires `NRestarts=0` and protection
   `active`.

The exit trap stops the candidate, deletes only the owned `f2z_` nftables
tables the run added, and restores the baseline: binary, client, unit,
configuration, state, man pages, documents, and any service account or group the
installer created. It restarts the baseline if it was running, and checks the
restored bytes and the nftables ruleset hash. A failed state restoration leaves
the service stopped. The backup is deleted only after an exact restoration and
kept otherwise.

`RELEASE_GATE_PROBE_IP` (journal profile only) names one IPv4 address whose
single `sshd` ban the trap removes from the restored baseline after replay.

## Lifecycle helper

The helper is test-only and never a release payload. Build it beside the
candidate:

```bash
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe --prefix "$PREFIX"
zig build test-release-lifecycle -Dtarget=x86_64-linux-musl \
  -Doptimize=ReleaseSafe --prefix "$PREFIX"
```

`fail2zig-release-lifecycle ABSOLUTE_FAIL2ZIG_PATH (nftables|iptables|ipset)
[representative|overlap]` runs as root in a fresh network namespace.

## Covered elsewhere

The installed unit's identity, socket and run-directory modes, client access,
confinement, rotated file sources and configuration refusals are proven by
`../proofs/` on the lab target, not by the gate.
