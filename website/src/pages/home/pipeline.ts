// Does:  Walks through the four stages between a log line and an installed ban, each linked to its architecture page.
// Holds: Each stage states documented behavior only; a stage that can fail says how the failure is reported.

import { html } from '@lightstart/light/html/core';

const stages = [
  {
    name: 'Read',
    text: 'It follows log files and the systemd journal, keeps its position across restarts and rotation, and reports a lost position instead of guessing.',
    link: { href: '/docs/architecture/log-watching/', label: 'Log watching' },
  },
  {
    name: 'Match',
    text: 'Built-in parsers take the address from the field the service logs for the connection. One typed into a user name or request path does not count.',
    link: { href: '/docs/architecture/parser-engine/', label: 'Parsers and native rules' },
  },
  {
    name: 'Count',
    text: 'Failures are counted per address within findtime. At maxretry the address is banned, for longer each time it earns a ban.',
    link: { href: '/docs/reference/config/', label: 'Configuration reference' },
  },
  {
    name: 'Ban',
    text: 'Each ban is saved to disk, applied by the firewall, then checked in the kernel. Until the kernel confirms it, fail2zig lists it as pending.',
    link: { href: '/docs/architecture/netlink-interop/', label: 'Firewall enforcement' },
  },
] as const;

export function pipeline() {
  return html`
    <section class="section section-band" aria-labelledby="pipeline-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>How it works</p>
          <h2 id="pipeline-title">From a log line to a ban the kernel holds.</h2>
        </div>
        <ol class="stages" role="list">
          ${stages.map(
            ({ name, text, link }, index) => html`
              <li class="stage">
                <span class="stage-number" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span>
                <h3>${name}</h3>
                <p>${text}</p>
                <a class="text-link" href=${link.href}>${link.label} <span aria-hidden="true">→</span></a>
              </li>
            `,
          )}
        </ol>
      </div>
    </section>
  `;
}
