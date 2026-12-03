// Does:  Renders the sticky site header: brand with the release tag, destinations, source link and narrow-screen menu.
// Holds: Every destination is a plain link in both layouts, so every page is reachable with no script.

import { html, nothing } from '@lightstart/light/html/core';
import { releaseUrl, site, version } from '../site.ts';

const destinations = [
  { href: '/features/', label: 'Features' },
  { href: '/integrations/', label: 'Integrations' },
  { href: '/security/', label: 'Security' },
  { href: '/why/', label: 'Why fail2zig' },
  { href: '/docs/', label: 'Docs' },
] as const;

const changelog = { href: '/changelog/', label: 'Changelog' } as const;

function current(path: string, href: string) {
  return path === href || (href !== '/' && path.startsWith(href)) ? 'page' : nothing;
}

export function siteHeader(path: string) {
  const status = version.released ? 'latest release' : 'unreleased';
  return html`
    <header class="site-header">
      <div class="header-inner">
        <a class="brand" href="/" aria-current=${current(path, '/')}>
          <span class="brand-name">fail<span class="brand-two">2</span>zig</span>
        </a>
        <a class="release-tag" href=${releaseUrl} title=${`fail2zig v${version.number}, ${status}`}>v${version.number}</a>
        <nav class="header-links" aria-label="Primary">
          ${destinations.map(({ href, label }) => html`<a class="header-link" href=${href} aria-current=${current(path, href)}>${label}</a>`)}
        </nav>
        <div class="header-actions">
          <a class="header-link" href=${changelog.href} aria-current=${current(path, changelog.href)}>${changelog.label}</a>
          <a class="header-link header-source" href=${site.repository}>GitHub <span aria-hidden="true">↗</span></a>
        </div>
        <details class="site-menu">
          <summary>Menu <span class="site-menu-mark" aria-hidden="true">+</span></summary>
          <nav class="site-menu-links" aria-label="Site">
            ${[...destinations, changelog].map(
              ({ href, label }) =>
                html`<a class="site-menu-link" href=${href} aria-current=${current(path, href)}>${label}</a>`,
            )}
            <a class="site-menu-link" href=${site.repository}>GitHub <span aria-hidden="true">↗</span></a>
          </nav>
        </details>
      </div>
    </header>
  `;
}
