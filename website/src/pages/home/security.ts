// Does:  States the privilege, self-protection and failure behavior an operator weighs before trusting fail2zig, linking the threat model.
// Holds: Every statement matches the documented service unit, defaults and failure behavior; none promises more than the threat model.

import { html } from '@lightstart/light/html/core';

const facts = [
  {
    title: 'Runs as its own user',
    text: 'The service runs as the non-login fail2zig user rather than root. Its unit grants three capabilities: NET_ADMIN, NET_RAW and DAC_READ_SEARCH.',
  },
  {
    title: 'Leaves its own host alone',
    text: "Every jail skips the host's own addresses, loopback included. A manual ban also refuses your SSH client's address unless you pass --force.",
  },
  {
    title: 'Fails closed',
    text: 'If the firewall backend it needs cannot be set up, the daemon refuses to start. Set on_no_backend to log-only to run and report the cause instead.',
  },
  {
    title: 'Keeps bans when storage fails',
    text: 'If SQLite cannot write, fail2zig pauses the affected logs and fail2zig status reports degraded health. Bans already in the kernel stay in place.',
  },
] as const;

export function security() {
  return html`
    <section class="section" aria-labelledby="security-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Security</p>
          <div>
            <h2 id="security-title">Attackers write the logs it reads.</h2>
            <p class="lede">
              fail2zig changes your firewall based on text an attacker can shape. The threat model lists what it protects,
              the boundaries it trusts and what it leaves to you.
            </p>
          </div>
        </div>
        <dl class="facts">
          ${facts.map(({ title, text }) => html`<div class="fact"><dt>${title}</dt><dd>${text}</dd></div>`)}
        </dl>
        <p class="section-links">
          <a class="text-link" href="/security/threat-model/">Threat model <span aria-hidden="true">→</span></a>
          <a class="text-link" href="/security/">Security overview <span aria-hidden="true">→</span></a>
          <a class="text-link" href="/docs/guides/verifying-zero-dependencies/">Verify a release build <span aria-hidden="true">→</span></a>
        </p>
      </div>
    </section>
  `;
}
