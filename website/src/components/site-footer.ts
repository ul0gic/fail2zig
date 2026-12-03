// Does:  Renders the site footer: identity, release link, the link groups and the legal line.
// Holds: External links are marked as leaving the site; every internal link ends in a slash like the pages it names.

import { html } from '@lightstart/light/html/core';
import { releaseUrl, site, version } from '../site.ts';

const groups = [
  {
    title: 'Product',
    links: [
      { label: 'Overview', href: '/' },
      { label: 'Features', href: '/features/' },
      { label: 'Integrations', href: '/integrations/' },
      { label: 'Why fail2zig', href: '/why/' },
      { label: 'Changelog', href: '/changelog/' },
    ],
  },
  {
    title: 'Documentation',
    links: [
      { label: 'Docs overview', href: '/docs/' },
      { label: 'Upgrade and rollback', href: '/docs/guides/upgrading/' },
      { label: 'Migration guide', href: '/docs/guides/migration-from-fail2ban/' },
      { label: 'PortSentry setup', href: '/docs/guides/portsentry/' },
      { label: 'Configuration', href: '/docs/reference/config/' },
      { label: 'Daemon CLI', href: '/docs/reference/cli-fail2zig/' },
      { label: 'Administration', href: '/docs/reference/cli-fail2zig-client/' },
    ],
  },
  {
    title: 'Security',
    links: [
      { label: 'Overview', href: '/security/' },
      { label: 'Threat model', href: '/security/threat-model/' },
      { label: 'Verify a release', href: '/docs/guides/verifying-zero-dependencies/' },
      { label: 'Report a vulnerability', href: `${site.repository}/security/advisories/new` },
    ],
  },
  {
    title: 'Project',
    links: [
      { label: 'Source code', href: site.repository },
      { label: 'Releases', href: `${site.repository}/releases` },
      { label: 'Issue tracker', href: `${site.repository}/issues` },
    ],
  },
] as const;

export function siteFooter() {
  const releaseLabel = version.released ? 'Latest release' : 'Upcoming release';
  return html`
    <footer class="site-footer">
      <div class="footer-inner">
        <div class="footer-main">
          <div class="footer-identity">
            <a class="footer-brand" href="/" aria-label="fail2zig home">fail<span class="brand-two-footer">2</span>zig</a>
            <p class="footer-tagline">A fail2ban replacement for Linux.<br />One static binary. Kernel-enforced bans.</p>
            <a class="footer-release" href=${releaseUrl}>${releaseLabel} · v${version.number} <span class="footer-release-mark" aria-hidden="true">↗</span></a>
          </div>
          <nav class="footer-navigation" aria-label="Footer">
            ${groups.map(
              (group) => html`
                <div class="footer-group">
                  <h2>${group.title}</h2>
                  <ul role="list">
                    ${group.links.map(
                      ({ label, href }) =>
                        html`<li><a href=${href}>${label}${href.startsWith('https://') ? html` <span class="external-mark" aria-hidden="true">↗</span>` : ''}</a></li>`,
                    )}
                  </ul>
                </div>
              `,
            )}
          </nav>
        </div>
        <div class="footer-bottom">
          <p>© ${new Date().getFullYear()} ul0gic <span aria-hidden="true">·</span> Code licensed <a href=${`${site.repository}/blob/main/LICENSE`}>AGPL-3.0-or-later</a></p>
          <div class="footer-legal">
            <p>Cookieless analytics via Cloudflare.</p>
            <nav aria-label="Legal"><a href="/privacy/">Privacy</a><a href="/terms/">Terms</a></nav>
          </div>
        </div>
      </div>
    </footer>
  `;
}
