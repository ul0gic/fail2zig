# Contributing to fail2zig

Bug reports, filters, documentation fixes and code contributions are welcome.
Start with an existing [issue](https://github.com/ul0gic/fail2zig/issues), or
open a [discussion](https://github.com/ul0gic/fail2zig/discussions) if you want
to work through an idea first. You do not need to submit a PR to request a feature.

Security vulnerabilities belong in a [private report](SECURITY.md).

## Where to start

The [`good first issue`](https://github.com/ul0gic/fail2zig/labels/good%20first%20issue)
label is a useful starting point. Filters for services we do not cover are another
way to contribute. Include representative log lines that should match and ones
that should not, with sensitive details removed.

| Area | Current implementation | Before proposing an extension |
|------|------------------------|-------------------------------|
| Filters and rules | Built-in filters in `engine/filters/` and bounded native custom rules | Explain the log format and how a match identifies the responsible address. |
| Sources | Native file and journal ingestion in `engine/` | Discuss origin validation, restart continuity and resource limits. Remote/cloud sources are proposals, not supported source types. |
| Firewall backends | nftables, iptables and ipset in `engine/firewall/` | Discuss exact scope, ownership, readback and recovery. Cloud APIs and other backends need a design discussion. |

Contributions are compiled into the executable. There is no runtime plugin or
arbitrary action-loading interface. See the [runtime architecture](docs/architecture.md)
for the current boundaries. Fleet management and other broader ideas need their
own scope and discussion; they are not part of the current host runtime.

## Build and check a change

Build from a full checkout on Linux. Install the exact Zig version pinned in
[`.github/zig.json`](.github/zig.json) from [ziglang.org/download](https://ziglang.org/download/).
Check the [contract test prerequisites](tests/README.md#contract-test-prerequisites)
before running `make test`.

```bash
git clone https://github.com/ul0gic/fail2zig
cd fail2zig
zig build -Doptimize=ReleaseSafe
make fmt-check
make test
```

The build produces one executable, `zig-out/bin/fail2zig`, containing the daemon
and administrative commands. SQLite C is vendored and linked statically. The
runtime needs neither Python nor a SQLite service, CLI or shared library.
Journal ingestion uses the host's `journalctl`; iptables and ipset backends use
those host tools. nftables enforcement uses kernel netlink directly.

`make test` (or `zig build test -Doptimize=ReleaseSafe`) builds the executable
and runs the contract tests against it. Local test builds use two compile jobs by
default; override this with `make test ZIG_JOBS=4` when resources allow.

Behaviour that needs a firewall, the installed service or root is proven on an
isolated test machine, not on a development host. Include the environment in
your PR's verification notes; a hosted test pass does not prove live firewall
enforcement on every supported architecture.

Local checks are optional conveniences, not substitutes for required CI.
PR CI is the gate: it checks the source and workflows, builds the x86_64 and
aarch64 executables and runs the contract tests against the x86_64 one. A merge
that sets a new version publishes the release. See
[CI and releases](docs/operations/releases.md) for what each job checks and how a
release is made.

## Filing an issue

Choose the form that fits:

- [Bug report](https://github.com/ul0gic/fail2zig/issues/new?template=bug_report.yml): what happened, how to reproduce it, and the output of `fail2zig support-bundle`.
- [Feature request](https://github.com/ul0gic/fail2zig/issues/new?template=feature_request.yml): the problem you want to solve and what would help. Examples are optional.
- [Filter request](https://github.com/ul0gic/fail2zig/issues/new?template=filter_contribution.yml): the service and sample attack log lines.

Use [Discussions](https://github.com/ul0gic/fail2zig/discussions) for setup questions
or ideas that are not yet actionable.

## Sending a PR

Keep each PR focused on one problem. Explain the resulting behavior, why it helps,
and how you checked it. Link the relevant issue or discussion. For code changes,
include tests for the behavior and meaningful failure cases; a bug fix should
include a regression test where practical. Documentation changes do not need
unrelated runtime tests.

Follow the existing commit style, such as `fix(client): ...` or `docs: ...`.
Run `make fmt` for Zig changes, including build files. New Zig files need SPDX
headers. Use checked arithmetic, explicit errors and clear allocation ownership;
do not disable runtime safety or introduce attacker-reachable panics. Use leak
checking where the test owns allocations. Some engineering rules need code review
and are not mechanically enforced by CI.

Preserve these runtime contracts:

- Zig application code with pinned, statically embedded SQLite C. New dependencies need discussion; do not add runtime downloads or interpreters.
- Persist receipts, source progress and consumer state consistently. Publish state after commit, and retain enforcement intent until its outcome is known.
- Bound inputs, queues and storage. Do not evict critical receipts, active owners or unresolved effects to meet a budget. Exhaustion must remain visible without silently losing protection.
- Treat logs, protocol frames and subprocess output as untrusted data. Never turn input into shell commands or dynamically loaded code.
- Preserve authorization, exact firewall scope and ownership. A policy decision is not proof that the kernel installed protection.

The shipped systemd service runs as the dedicated `fail2zig` account with specific
capabilities, rather than requiring a root daemon. Installation still needs root.
See [SECURITY.md](SECURITY.md) for the privilege boundary.

## Conduct

Treat other contributors with respect. Harassment and bad-faith engagement can
result in removal from the project. Reports go to **devteam@corelift.io** and
are handled privately.

## License

By submitting a PR, you agree that your contribution is licensed
**AGPL-3.0-or-later**, the same license as the project. There is no CLA or
sign-off requirement. The trademark on the fail2zig name and logo is separate;
see [Trademark](README.md#trademark).
