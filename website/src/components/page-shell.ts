// Does:  Wraps a page's main content in the skip link, the site header and the site footer.
// Holds: Every page has one main landmark the skip link reaches.

import { html, type TemplateResult } from '@lightstart/light/html/core';
import { siteFooter } from './site-footer.ts';
import { siteHeader } from './site-header.ts';

export function pageShell(path: string, main: TemplateResult) {
  return html`
    <a class="skip" href="#main">Skip to content</a>
    ${siteHeader(path)}
    <main id="main" tabindex="-1">${main}</main>
    ${siteFooter()}
  `;
}
