// Does:  States the four reasons fail2zig exists, each linked to the section or page that shows it.
// Holds: Every claim matches documented behavior and defaults, and each link leads to where a reader can check it.

import { html } from '@lightstart/light/html/core';

const reasons = [
  {
    title: 'Confirmed in the kernel',
    text: 'A ban stays pending until the kernel confirms it. Status shows how recently fail2zig checked the firewall.',
    href: '#pipeline-title',
    link: 'How a ban is confirmed',
  },
  {
    title: 'Resumes after a crash',
    text: 'fail2zig saves log positions, failure counts and bans together. On restart it checks the firewall and restores missing bans that still apply.',
    href: '/why/#decisions-title',
    link: 'Why it is built this way',
  },
  {
    title: 'On record',
    text: 'By default, fail2zig aims to keep each record for 90 days after the ban ends. It can remove older records sooner to make room in the state file.',
    href: '/docs/reference/config/#state-and-resource-limits',
    link: 'History and storage limits',
  },
  {
    title: 'No interpreter',
    text: 'One static executable with no Python runtime. Log text is never run as code, and the service runs as its own user, not root.',
    href: '/security/',
    link: 'The threat model',
  },
] as const;

export function reasonsBand() {
  return html`
    <section class="section" aria-labelledby="reasons-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Why it exists</p>
          <div>
            <h2 id="reasons-title">It changes your firewall. It should show its work.</h2>
            <p class="lede">
              fail2zig acts on text an attacker can write, so it is built around four things you can check for
              yourself.
            </p>
          </div>
        </div>
        <ol class="reasons" role="list">
          ${reasons.map(
            ({ title, text, href, link }, index) => html`
              <li class="reason">
                <span class="reason-index" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span>
                <h3>${title}</h3>
                <p>${text}</p>
                <a class="text-link" href=${href}>${link} <span aria-hidden="true">→</span></a>
              </li>
            `,
          )}
        </ol>
      </div>
    </section>
  `;
}
