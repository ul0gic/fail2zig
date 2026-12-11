// Does:  Lays out a docs page: the site header, the topic list, the compiled article, its contents and the next page.
// Holds: Every link and heading works without script; only the header carries Light markers, because only it is adopted.

import { html, unsafeHTML } from '@lightstart/light/html/core';
import { renderToString } from '@lightstart/light/markup/core';
import { siteFooter } from '../../components/site-footer.ts';
import { siteHeader } from '../../components/site-header.ts';
import type { DocDefinition, DocPage, DocTopic } from './model.ts';

function topics(page: DocPage, entries: DocTopic[]) {
  const groups = [...new Set(entries.map((entry) => entry.group))];
  return groups.map(
    (group) => html`
      <div class="docs-topic-group">
        <p class="docs-topic-label">${group}</p>
        <ul role="list">
          ${entries
            .filter((entry) => entry.group === group)
            .map(
              (entry) =>
                html`<li><a href=${entry.url} aria-current=${entry.url === page.url ? 'page' : 'false'}>${entry.label}</a></li>`,
            )}
        </ul>
      </div>
    `,
  );
}

// Does:  Lists a page's sections, with their subsections indented when the page has no more than subsectionLimit of them.
export function contents(page: { headings: DocPage['headings'] }, subsectionLimit = 0) {
  const subsections = page.headings.filter((heading) => heading.depth === 3).length;
  const deepest = subsections > 0 && subsections <= subsectionLimit ? 3 : 2;
  return page.headings
    .filter((heading) => heading.depth >= 2 && heading.depth <= deepest)
    .map(
      (heading) =>
        html`<li><a class=${heading.depth === 3 ? 'docs-contents-sub' : ''} href=${`#${heading.id}`}>${heading.label}</a></li>`,
    );
}

export function docsPage(page: DocPage, definitions: DocDefinition[], sidebar: DocTopic[]) {
  const index = definitions.findIndex((definition) => definition.url === page.url);
  const previous = definitions[index - 1];
  const next = definitions[index + 1];
  const sections = contents(page);
  // Why: The browser adopts only the header, so its markup carries its own adoption markers.
  const header = renderToString(siteHeader('/docs/'));
  return html`
    <a class="skip" href="#main">Skip to content</a>
    <div id="docs-header" data-path="/docs/">${unsafeHTML(header)}</div>
    <div class="docs-layout wrap">
      <nav class="docs-sidebar" aria-label="Documentation">${topics(page, sidebar)}</nav>
      <main class="docs-main" id="main" tabindex="-1">
        <details class="docs-browse">
          <summary>Browse the docs <span class="docs-browse-mark" aria-hidden="true">+</span></summary>
          <nav aria-label="Documentation">${topics(page, sidebar)}</nav>
        </details>
        <header class="docs-heading">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>${page.group}</p>
          <h1 id=${page.titleId}>${page.title}</h1>
          <div class="docs-formats" role="group" aria-label="This page as Markdown">
            <button type="button" class="btn docs-format" data-copy-markdown=${page.markdownUrl} hidden>Copy Markdown</button>
            <a class="btn docs-format" href=${page.markdownUrl}>View Markdown</a>
            <a class="btn docs-format" href="/llms.txt">llms.txt</a>
          </div>
        </header>
        <article class="docs-prose" aria-labelledby=${page.titleId}>${unsafeHTML(page.html)}</article>
        <nav class="docs-pagination" aria-label="Previous and next page">
          ${previous === undefined ? html`<span></span>` : html`<a href=${previous.url}><span>Previous</span>${previous.label}</a>`}
          ${next === undefined ? '' : html`<a class="docs-next" href=${next.url}><span>Next</span>${next.label}</a>`}
        </nav>
        <p class="docs-status" data-copy-status role="status"></p>
      </main>
      <aside class="docs-contents">
        ${
          sections.length === 0
            ? ''
            : html`<nav aria-label="On this page"><p class="docs-topic-label">On this page</p><ul role="list">${sections}</ul></nav>`
        }
      </aside>
    </div>
    ${siteFooter()}
  `;
}
