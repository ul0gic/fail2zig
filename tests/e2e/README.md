# Release gate helpers awaiting contract rewrite

Two real-system checks the release gate in `../qualification/` still calls. Both
are candidates for `../contract/` and stay here until they are rewritten.

| File | What it checks | Run by |
|---|---|---|
| `ban_lifecycle.zig` | `fail2zig-release-lifecycle`: ban, expiry, restart, unban and overlapping ownership per backend, checked by real TCP connects | `zig build test-release-lifecycle`; `../qualification/release_gate.sh` |
| `deploy_status_honesty.sh` | The installed daemon reports a journald jail's SOURCE as `journal` and keeps `total_bans` and `active_bans` across a restart | `../qualification/release_gate.sh` |

Build and use of the lifecycle helper: [qualification README](../qualification/README.md#lifecycle-helper).

`deploy_status_honesty.sh` needs root, systemd and journald on an x86_64 host.
It refuses to run when the installed unit differs from `deploy/fail2zig.service`,
and refuses an already active service without `--force`:

```bash
sudo tests/e2e/deploy_status_honesty.sh --build
```

Flags: `--build`, `--local-bin DIR`, `--skip-install` (check an already
installed candidate, as the release gate does), `--jail NAME`, `--purge`
(remove the installed executable, unit and state on exit), `--force`.

## Firewall cause distinction

The **missing-CAP_NET_ADMIN** message fires only when a real privileged netlink
op is denied, and the cause is a `std.log` line. Verify manually:

- **No CAP_NET_ADMIN:** run the daemon unprivileged (no cap) → it must **fail
  closed** (refuse to run, non-zero exit) and log the missing-`CAP_NET_ADMIN`
  cause at the scaffold site, not a generic error.
- **No nf_tables in kernel** (`CONFIG_NF_TABLES` off / module blacklisted):
  `detect()` logs "nf_tables not in kernel" and falls through to ipset/iptables;
  if none is usable, the daemon fails closed.

## Lint

`deploy_status_honesty.sh` is checked by `shellcheck -S warning` in `make lint`
and CI.
