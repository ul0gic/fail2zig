---

description: 'Privacy policy for fail2zig.com and the fail2zig software. The site sets no cookies and sells nothing; the daemon sends nothing to the project.'
meta: 'Effective 2026-04-22 · Updated 2026-12-04 · Maintainer ul0gic · Missouri, USA'
---

# Privacy

This policy covers fail2zig.com and says what the fail2zig software on your own hosts sends anywhere: nothing.

## What this site collects

The site has no accounts, no forms and no cookies. Two services see your visit:

| Source                   | What it records                                                                                                                                                                                                  |
| ------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cloudflare Web Analytics | Page views, referring domain, country and a coarse device class, aggregated by Cloudflare. It sets no cookie and is not linked to any identifier on our side.                                                    |
| Cloudflare request logs  | The standard request record: IP address, time, URL and user agent, kept by Cloudflare under its logging policy. We read them only to investigate an incident affecting this site and do not copy them elsewhere. |

## What this site does not do

- It sets no cookies.
- It runs no advertising, social or session-recording scripts and no tag manager. Fonts are served from this site.
- The only script from another origin is Cloudflare Web Analytics' beacon.
- It does not fingerprint visitors or track them across sites.
- It does not sell, rent, share or license personal data to anyone, including data brokers, advertising networks and data aggregators.

## Who processes the data

| Party            | Role                                                                                                                                                   |
| ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Cloudflare, Inc. | Hosting, DNS, Web Analytics and request logs, as a processor of request data. Its [privacy policy](https://www.cloudflare.com/privacypolicy/) applies. |
| GitHub, Inc.     | Hosts the source code, the issue tracker and private security advisories. A GitHub link leaves this site, and GitHub's privacy policy applies there.   |

## The software on your hosts

This policy governs fail2zig.com. The fail2zig daemon and its commands send nothing to the project: no telemetry, no analytics, no crash reports and no update check. They never contact fail2zig.com, and they behave the same on an air-gapped host as on a connected one.

What the daemon does on your host:

- It reads the log files and journal streams you configure.
- It keeps its state in a local SQLite file.
- It changes the firewall through nftables, ipset or iptables.
- It answers administrative commands on a local Unix socket.
- It serves read-only metrics and status over HTTP on 127.0.0.1 by default; `metrics_enabled = false` removes the listener.
- It sends DNS queries only when you set `dns_server`, and only to that resolver.

## Your rights

You can ask what we hold about you, and ask us to erase or correct it. We keep nothing on our side: the only records are Cloudflare's request logs and aggregated analytics, which Cloudflare expires on its own schedule and we cannot shorten for single records. Because we sell and share nothing, Global Privacy Control and Do Not Track signals are honoured as a matter of course. To opt out of analytics, block Cloudflare's analytics endpoint in your browser; the site works the same without it.

Email [hello@fail2zig.com](mailto:hello@fail2zig.com) for any of these. We answer within 14 days, on a best-effort basis.

## Changes

A material change updates the date at the top of this page.

## Contact

| Topic                    | Where                                                                               |
| ------------------------ | ----------------------------------------------------------------------------------- |
| Privacy and data rights  | [hello@fail2zig.com](mailto:hello@fail2zig.com)                                     |
| Bugs and features        | [Issue tracker](https://github.com/ul0gic/fail2zig/issues)                          |
| Security vulnerabilities | [Private advisory form](https://github.com/ul0gic/fail2zig/security/advisories/new) |
