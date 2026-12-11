# Security Policy

fail2zig parses attacker-controlled input and manages kernel firewall state.
If you have found a vulnerability, please report it privately.

## Reporting a vulnerability

Use GitHub's private security advisory form:

<https://github.com/ul0gic/fail2zig/security/advisories/new>

The report is visible only to the fail2zig maintainers. Do not open a public
issue for a vulnerability: public issues are indexed at once, before a fix
exists.

If GitHub is unavailable, write to the address on the maintainer's GitHub
profile, <https://github.com/ul0gic>.

## What to include

- The vulnerability and the component affected (parser, firewall backend, IPC,
  state persistence, metrics endpoint, config importer).
- A minimal reproduction: config, input, commands, observed behavior,
  expected behavior.
- The fail2zig version (`fail2zig --version`) and the kernel version
  (`uname -r`).
- A working exploit or proof-of-concept, if you have one. We will not ask you
  for one you do not already have.

## What we commit to

- **Acknowledgement within 48 hours** of a valid report.
- **An initial assessment within 14 days**: severity, affected versions and
  whether the fix is clear.
- **A fix released before the details are published**, on a disclosure date
  agreed with you, at most 90 days after the report.
- **Credit** in the advisory and the release notes, unless you ask otherwise.
- **No legal action** against anyone reporting in good faith and staying
  within the scope below.

We do not run a bug bounty program.

## Scope

In scope:

- The `fail2zig` executable, including the daemon and the administrative CLI.
- The filter definitions shipped in the repository.
- Embedded dependencies as used by fail2zig, including the vendored SQLite code.
- The installer, service unit, release packaging and published release artifacts.
- The fail2zig.com website.

Out of scope:

- Vulnerabilities in the Linux kernel itself (report to the kernel
  security team).
- Vulnerabilities in the services being protected (`sshd`, `nginx`,
  `postfix`, etc.).
- Social engineering of maintainers or project contributors.
- Exhaustion of host resources that fail2zig did not cause. Exhaustion
  triggered through fail2zig's own input handling, state growth or
  administrative interfaces is in scope. fail2zig limits its own use; it does
  not limit what the rest of the host uses.

## Privileges

The shipped [systemd unit](deploy/fail2zig.service) runs the daemon as the
`fail2zig` user, not root, with three capabilities: `CAP_NET_ADMIN` to manage
the firewall, `CAP_NET_RAW` for the iptables ipset extension and
`CAP_DAC_READ_SEARCH` to read protected logs and the journal. These are
significant privileges, and the HTTP monitoring listener runs in the same
process with them. A daemon started by hand runs with the caller's privileges
and without the unit's restrictions.

On the local socket, root and the daemon's own user can change state. Other
users with access to the socket can only read. Log text is handled as data: it
is never run and never changes the configuration.

The [threat model](docs/security/threat-model.md) lists every trust boundary,
the threats at each and the control that answers them.

## Bugs that are not vulnerabilities

Operational bugs and feature requests with no security impact belong in the
public issue tracker:

<https://github.com/ul0gic/fail2zig/issues>

Report privately any crash, regression or resource exhaustion that could
bypass detection, allow an unauthorized operation or remove installed
protection. If you are unsure whether a report is security sensitive, send it
privately first.

## Published advisories

<https://github.com/ul0gic/fail2zig/security/advisories>
