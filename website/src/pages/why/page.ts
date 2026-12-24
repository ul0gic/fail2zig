// Does:  Explains why fail2zig exists: the jail model it shares, how it runs, the five decisions behind it and where it fits.
// Holds: Every claim matches fail2zig's docs, shipped unit or code; no statement describes another product's internals.

import { html } from '@lightstart/light/html/core';
import { getStarted } from '../../components/get-started.ts';
import { pageShell } from '../../components/page-shell.ts';

const kept = ['jails', 'maxretry', 'findtime', 'ignoreip'] as const;

const rebuilt = [
  'written in Zig as one static binary',
  'parsers with fixed input and memory limits',
  'state in SQLite that survives restarts',
  'separate reporting of pending and confirmed bans',
] as const;

const claims = [
  {
    title: 'One file',
    text: 'A static executable with no interpreter and no shared libraries, checked against SHA256SUMS by the installer. It does call journalctl to read the journal, and the ipset and iptables tools if you use those backends.',
  },
  {
    title: 'No root',
    text: 'It runs as the non-login fail2zig user with three capabilities, NET_ADMIN, NET_RAW and DAC_READ_SEARCH, and nothing more.',
  },
  {
    title: 'Sandboxed',
    text: 'systemd keeps it in a read-only system with a private /tmp and a system call filter, and it can never gain privileges. systemd-analyze rates its exposure 2.2, OK.',
  },
  {
    title: 'No telemetry',
    text: 'No usage data, crash reports or update checks. The metrics listener stays on 127.0.0.1, and DNS goes out only when you set dns_server.',
  },
] as const;

// Why: Recorded on Debian 13 from the installed, running v0.4.12 release; the site build cannot query a live host.
const session = [
  {
    note: 'one file',
    command: 'file -b /usr/local/bin/fail2zig',
    output: [html`ELF 64-bit LSB executable, x86-64, version 1 (SYSV), <mark>statically linked</mark>, stripped`],
  },
  {
    note: 'no root',
    command: 'ps -o user,pid,cmd -C fail2zig',
    output: [
      html`USER         PID CMD`,
      html`<mark>fail2zig</mark>     738 /usr/local/bin/fail2zig --config /etc/fail2zig/config.toml`,
    ],
  },
  {
    note: 'sandbox',
    command: 'systemd-analyze security fail2zig | tail -1',
    output: [html`→ Overall exposure level for fail2zig.service: <mark>2.2 OK</mark> :-)`],
  },
  {
    note: 'no telemetry',
    command: "sudo ss -tunap | grep fail2zig | tr -s ' '",
    output: [html`tcp LISTEN 0 16 <mark>127.0.0.1:9100</mark> 0.0.0.0:* users:(("fail2zig",pid=738,fd=18))`],
  },
] as const;

const decisions = [
  {
    title: 'A ban is a claim about the kernel.',
    text: 'fail2zig saves each ban, applies it, and calls it installed only when the kernel confirms it. One it cannot confirm is listed as pending, never as installed.',
  },
  {
    title: 'A restart picks up from the last commit.',
    text: 'fail2zig commits the log position, failure count and any resulting ban together. On restart it checks the firewall and restores missing bans that still apply. Our recovery test killed the daemon while the host stayed powered on. Recovery after a power cut depends on storage honoring fsync.',
  },
  {
    title: 'Attackers write the input.',
    text: 'There is no interpreter in fail2zig, so log text is never run as code. A rule can only yield an address, never a command. A journal entry counts only when it comes from this machine, from root and from an exact list of root-owned executables.',
  },
  {
    title: 'A full pool never displaces a ban.',
    text: 'fail2zig checks its memory plan at startup. The budget covers native allocations. SQLite and the kernel account for memory separately. Temporary bans have 16,384 slots, and you set the ceiling for permanent entries.',
  },
  {
    title: 'A ban leaves a record.',
    text: 'Look up one address, read the totals or export them. The default history target is 90 days after a ban ends. If the state file runs short of space, fail2zig can remove older records sooner.',
  },
] as const;

const fit = {
  built: [
    'Linux servers and virtual machines banning from their own logs',
    'SSH, web, mail, DNS, FTP and database services',
    'Enforcement through nftables, ipset or iptables',
    'Optional coverage for Docker, Swarm and Podman published ports with nftables',
    'Trying it in log-only mode beside fail2ban first',
    'Restoring bans that still apply after a reboot',
  ],
  notBuilt: [
    'Direct connections to container addresses or ordinary routed traffic',
    'Floods that fill the link',
    'Inspecting request bodies',
    'Running scripts on a ban',
    'Setting ban lengths per jail',
  ],
} as const;

export function whyPage() {
  return pageShell(
    '/why/',
    html`
      <section class="hero" aria-labelledby="why-title">
        <div class="wrap hero-grid">
          <div class="hero-copy">
            <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Why fail2zig</p>
            <h1 id="why-title">The jails you know.<br /><span class="hero-accent">Checked in the kernel.</span></h1>
            <p class="hero-summary">
              fail2zig is written from scratch in Zig, with its own parsers, storage and firewall code. Only the jail
              model carries over from fail2ban.
            </p>
            <div class="hero-actions">
              <a class="btn btn-primary" href="/docs/operations/installation/">Install fail2zig <span aria-hidden="true">→</span></a>
              <a class="btn" href="/docs/guides/migration-from-fail2ban/">Migrate from fail2ban <span aria-hidden="true">→</span></a>
            </div>
            <p class="hero-meta">Its own TOML configuration · Migration tools convert supported jails</p>
          </div>
          <figure class="trace">
            <div class="command-block">
              <div class="command-head">
                <span>fail2ban → fail2zig</span>
                <span>At a glance</span>
              </div>
              <dl class="model">
                <div class="model-row">
                  <dt>Model</dt>
                  <dd>
                    <ul class="model-terms" role="list">
                      ${kept.map((term) => html`<li>${term}</li>`)}
                    </ul>
                  </dd>
                </div>
                <div class="model-row">
                  <dt>Code</dt>
                  <dd>
                    <ul class="model-changes" role="list">
                      ${rebuilt.map((change) => html`<li>${change}</li>`)}
                    </ul>
                  </dd>
                </div>
              </dl>
            </div>
            <figcaption>
              fail2zig migrate inspect reads your fail2ban jails and reports which ones convert, without changing the
              running service, its database or the firewall.
            </figcaption>
          </figure>
        </div>
      </section>
      <section class="section" aria-labelledby="runs-title">
        <div class="wrap">
          <div class="section-head">
            <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>How it runs</p>
            <div>
              <h2 id="runs-title">One file, no root, no telemetry.</h2>
              <p class="lede">
                We wanted a ban daemon you install by copying one file, run without root and can audit in one place.
              </p>
            </div>
          </div>
          <div class="runs-grid">
            <dl class="claims">
              ${claims.map(({ title, text }) => html`<div class="fact"><dt>${title}</dt><dd>${text}</dd></div>`)}
            </dl>
            <figure class="trace">
              <div class="command-block">
                <div class="command-head">
                  <span>fail2zig</span>
                  <span>Installed</span>
                </div>
                <pre class="session"><code>${session.map(
                  ({ note, command, output }) =>
                    html`<span class="session-note"># ${note}</span><span class="session-command"><span class="command-prompt" aria-hidden="true">$ </span>${command}</span>${output.map((line) => html`<span class="session-output">${line}</span>`)}`,
                )}</code></pre>
              </div>
              <figcaption>Output from an installed daemon. The socket list is what it held when recorded.</figcaption>
            </figure>
          </div>
          <p class="section-links">
            <a class="text-link" href="/docs/operations/installation/">Installation <span aria-hidden="true">→</span></a>
            <a class="text-link" href="/docs/guides/verifying-zero-dependencies/">Verify a release <span aria-hidden="true">→</span></a>
          </p>
        </div>
      </section>
      <section class="section" aria-labelledby="decisions-title">
        <div class="wrap">
          <div class="section-head">
            <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Design</p>
            <div>
              <h2 id="decisions-title">Five decisions behind it.</h2>
              <p class="lede">
                Banning from logs is a twenty-year-old idea that still works. These are the five things we decided a
                ban daemon written today has to get right.
              </p>
            </div>
          </div>
          <ol class="decisions" role="list">
            ${decisions.map(
              ({ title, text }, index) => html`
                <li class="decision">
                  <span class="decision-number" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span>
                  <h3>${title}</h3>
                  <p>${text}</p>
                </li>
              `,
            )}
          </ol>
          <p class="section-links">
            <a class="text-link" href="/docs/architecture/">Architecture <span aria-hidden="true">→</span></a>
            <a class="text-link" href="/security/">Security <span aria-hidden="true">→</span></a>
          </p>
        </div>
      </section>
      <section class="section" aria-labelledby="fit-title">
        <div class="wrap">
          <div class="section-head">
            <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Where it fits</p>
            <h2 id="fit-title">Built for one host’s own logs.</h2>
          </div>
          <div class="fit">
            <div>
              <h3>Built for</h3>
              <ul class="fit-list" role="list">
                ${fit.built.map((item) => html`<li>${item}</li>`)}
              </ul>
            </div>
            <div>
              <h3>Not built for</h3>
              <ul class="fit-list" role="list">
                ${fit.notBuilt.map((item) => html`<li>${item}</li>`)}
              </ul>
            </div>
          </div>
        </div>
      </section>
      ${getStarted()}
    `,
  );
}
