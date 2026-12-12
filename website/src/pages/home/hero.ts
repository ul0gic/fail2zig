// Does:  Introduces fail2zig as a fail2ban replacement whose bans can be checked, with the install action and one ban shown end to end.
// Holds: Every word of the hero is in the markup; motion only fades the ban example in.

import { html } from '@lightstart/light/html/core';
import { banTrace } from './ban-trace.ts';

export function hero() {
  return html`
    <section class="hero" aria-labelledby="hero-title">
      <div class="wrap hero-grid">
        <div class="hero-copy">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>A fail2ban replacement for Linux</p>
          <h1 id="hero-title">Bans you can verify.<br /><span class="hero-accent">One static binary.</span></h1>
          <p class="hero-summary">
            fail2zig reads your service logs and bans addresses that keep failing. Each ban is confirmed in the kernel,
            survives a power cut and stays on record.
          </p>
          <div class="hero-actions">
            <a class="btn btn-primary" href="/docs/operations/installation/">Install fail2zig <span aria-hidden="true">→</span></a>
            <a class="btn" href="/docs/guides/migration-from-fail2ban/">Migrate from fail2ban <span aria-hidden="true">→</span></a>
          </div>
          <p class="hero-meta">Releases for x86_64 and AArch64 Linux · AGPL-3.0-or-later</p>
        </div>
        ${banTrace()}
      </div>
    </section>
  `;
}
