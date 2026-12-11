// Does:  Lays out a Security, changelog or legal page: the site header, the section's tabs if any, the article and its contents.
// Holds: Every tab is a plain link to its own URL, so each page and heading can be linked and read without script.

import { html, type TemplateResult, type Unsafe, unsafeHTML } from '@lightstart/light/html/core';
import { renderToString } from '@lightstart/light/markup/core';
import { siteFooter } from '../../components/site-footer.ts';
import { siteHeader } from '../../components/site-header.ts';
import { contents } from '../docs/page.ts';
import type { DocHeading, DocTopic } from '../docs/model.ts';

export interface ArticleView {
  url: string;
  title: string;
  titleId: string;
  article: TemplateResult | Unsafe;
  headings: DocHeading[];
  markdownUrl?: string;
  meta?: string;
}

export interface ArticleSection {
  label: string;
  tabs: DocTopic[];
}

function tabRow(view: ArticleView, section: ArticleSection) {
  return html`
    <div class="security-bar">
      <nav class="security-tabs wrap" aria-label=${section.label}>
        <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>${section.label}</p>
        <ul role="list">
          ${section.tabs.map(
            (tab) =>
              html`<li><a href=${tab.url} aria-current=${tab.url === view.url ? 'page' : 'false'}>${tab.label}</a></li>`,
          )}
        </ul>
      </nav>
    </div>
  `;
}

export function articlePage(view: ArticleView, path: string, section?: ArticleSection) {
  // Why: A page with a dozen subsections or fewer lists them, and one with a heading per entry would bury its sections.
  const sections = contents(view, 12);
  // Why: The browser adopts only the header, so its markup carries its own adoption markers.
  const header = renderToString(siteHeader(path));
  return html`
    <a class="skip" href="#main">Skip to content</a>
    <div id="docs-header" data-path=${path}>${unsafeHTML(header)}</div>
    ${section === undefined ? '' : tabRow(view, section)}
    <div class=${sections.length === 0 ? 'security-layout security-layout-wide wrap' : 'security-layout wrap'}>
      <main class="docs-main" id="main" tabindex="-1">
        <header class="docs-heading">
          <h1 id=${view.titleId}>${view.title}</h1>
          ${view.meta === undefined ? '' : html`<p class="article-meta">${view.meta}</p>`}
          ${
            view.markdownUrl === undefined
              ? ''
              : html`<div class="docs-formats" role="group" aria-label="This page as Markdown">
                  <button type="button" class="btn docs-format" data-copy-markdown=${view.markdownUrl} hidden>Copy Markdown</button>
                  <a class="btn docs-format" href=${view.markdownUrl}>View Markdown</a>
                  <a class="btn docs-format" href="/llms.txt">llms.txt</a>
                </div>`
          }
        </header>
        <article class="docs-prose" aria-labelledby=${view.titleId}>${view.article}</article>
        <p class="docs-status" data-copy-status role="status"></p>
      </main>
      ${
        sections.length === 0
          ? ''
          : html`<aside class="docs-contents">
              <nav aria-label="On this page"><p class="docs-topic-label">On this page</p><ul role="list">${sections}</ul></nav>
            </aside>`
      }
    </div>
    ${siteFooter()}
  `;
}
