// Does:  Explains a missing URL and offers the main routes back into the site.
// Holds: Every route offered is a page the site builds.

import { html } from '@lightstart/light/html/core';
import { pageShell } from '../../components/page-shell.ts';

const routes = [
  { href: '/', label: 'Home', hint: 'overview' },
  { href: '/docs/', label: 'Docs', hint: 'reference and guides' },
  { href: '/security/', label: 'Security', hint: 'threat model and known limits' },
  { href: '/why/', label: 'Why fail2zig', hint: 'the argument' },
  { href: '/changelog/', label: 'Changelog', hint: 'release history' },
] as const;

export function notFoundPage() {
  return pageShell(
    '/404.html',
    html`
      <div class="not-found">
        <p class="not-found-code">404</p>
        <h1>No match in the filter set</h1>
        <p class="lede">Nothing lives at this address. It may have moved, or the link may be stale. Try one of these routes.</p>
        <ul class="not-found-routes" role="list">
          ${routes.map(({ href, label, hint }) => html`<li><a href=${href}>${label}</a><span class="not-found-hint">${hint}</span></li>`)}
        </ul>
      </div>
    `,
  );
}
