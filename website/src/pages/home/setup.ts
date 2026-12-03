// Does:  Closes the home page with the two ways to start, a new installation or a migration from fail2ban, each leading into its guide.
// Holds: The installer and inspect behavior stated here matches the installation and migration guides.

import { html } from '@lightstart/light/html/core';
import { releaseUrl, version } from '../../site.ts';

export function setup() {
  return html`
    <section class="section section-band" id="install" aria-labelledby="install-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Get started</p>
          <div>
            <h2 id="install-title">Install it, or start from your fail2ban setup.</h2>
            <p class="lede">
              The installer checks every download against SHA256SUMS and leaves the service stopped until you have
              reviewed the configuration. Coming from fail2ban, a read-only inspect shows what converts before anything
              changes.
            </p>
            <div class="cta-actions">
              <a class="btn btn-primary" href="/docs/operations/installation/">Install fail2zig <span aria-hidden="true">→</span></a>
              <a class="btn" href="/docs/guides/migration-from-fail2ban/">Migrate from fail2ban <span aria-hidden="true">→</span></a>
            </div>
            <p class="cta-meta">
              <span>${version.released ? `v${version.number}` : 'Unreleased build'} · x86_64 and AArch64 Linux ·</span>
              <a class="text-link" href=${releaseUrl}>${version.released ? 'Release notes' : 'All releases'} <span aria-hidden="true">↗</span></a>
            </p>
          </div>
        </div>
      </div>
    </section>
  `;
}
