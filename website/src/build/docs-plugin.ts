// Does:  Serves the docs and Security pages and their Markdown in development, and writes them as static files in the build.
// Holds: Every docs and Security page shares the one template's hashed assets; an error in development keeps the last good pages.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { unsafeHTML } from '@lightstart/light/html/core';
import { renderToString } from '@lightstart/light/markup/core';
import type { Plugin } from 'vite';
import type { DocPage } from '../pages/docs/model.ts';
import { docsPage } from '../pages/docs/page.ts';
import { overviewArticle, overviewHeadings } from '../pages/security/overview.ts';
import { type ArticleSection, articlePage } from '../pages/article/page.ts';
import { buildDocumentation, docsRoot } from './docs-content.ts';
import { escapeHtml } from './docs-links.ts';
import { llmsFull, llmsIndex } from './docs-markdown.ts';
import { docDefinitions, docsTopics, securityOverviewUrl, securityTabs } from './docs-manifest.ts';
import { withMetadata } from './metadata.ts';
import { modelCounts } from './security-model.ts';

export const docsTemplate = fileURLToPath(new URL('../pages/docs/index.html', import.meta.url));
const policy = fileURLToPath(new URL('../../../SECURITY.md', import.meta.url));
const templateSource = 'src/pages/docs/index.html';

const docsOnly = docDefinitions.filter((definition) => definition.section === 'docs');

interface Rendered {
  url: string;
  title: string;
  description: string;
  markdownUrl?: string;
  markup: () => string;
}

const security: ArticleSection = { label: 'Security', tabs: securityTabs };

function layout(page: DocPage) {
  if (page.section === 'docs') {
    return docsPage(page, docsOnly, docsTopics);
  }
  const view = { ...page, article: unsafeHTML(page.html) };
  return page.section === 'security' ? articlePage(view, securityOverviewUrl, security) : articlePage(view, page.url);
}

const suffix = { docs: ' · fail2zig docs', security: ' · fail2zig security', page: ' · fail2zig' } as const;

function rendered(page: DocPage): Rendered {
  return {
    url: page.url,
    title: `${page.title}${suffix[page.section]}`,
    description: page.description,
    markdownUrl: page.markdownUrl,
    markup: () => renderToString(layout(page)),
  };
}

const overview: Rendered = {
  url: securityOverviewUrl,
  title: 'Security · fail2zig',
  description:
    "fail2zig's threat model: what it promises, where untrusted input reaches it, the threats, the controls and their proofs, and how to report a vulnerability.",
  markup: () =>
    renderToString(
      articlePage(
        {
          url: securityOverviewUrl,
          title: 'Security',
          titleId: 'security',
          article: overviewArticle(modelCounts()),
          headings: overviewHeadings,
        },
        securityOverviewUrl,
        security,
      ),
    ),
};

function renderPage(document: string, page: Rendered): string {
  const alternate =
    page.markdownUrl === undefined
      ? ''
      : `<link rel="alternate" type="text/markdown" href="${page.markdownUrl}" />\n  `;
  const filled = document
    .replace(/<title>[^<]*<\/title>/, () => `<title>${escapeHtml(page.title)}</title>`)
    .replace(
      /<meta name="description" content="[^"]*"/,
      () => `<meta name="description" content="${escapeHtml(page.description)}"`,
    )
    .replace('</head>', () => `${alternate}</head>`)
    .replace('<!-- docs -->', page.markup);
  return withMetadata(filled, page.url);
}

function textFiles(pages: DocPage[]): Map<string, string> {
  const files = new Map(pages.map((page) => [page.markdownUrl, page.markdown]));
  files.set('/llms.txt', llmsIndex(pages));
  files.set('/llms-full.txt', llmsFull(pages));
  return files;
}

export function docsPlugin(): Plugin {
  let pages: DocPage[] | undefined;
  const current = () => {
    pages ??= buildDocumentation();
    return pages;
  };
  const views = () => [...current().map(rendered), overview];
  return {
    name: 'fail2zig-docs',
    configureServer(server) {
      server.watcher.add([docsRoot, policy]);
      const refresh = (path: string) => {
        if (!path.startsWith(docsRoot) && path !== policy) {
          return;
        }
        try {
          pages = buildDocumentation();
          server.ws.send({ type: 'full-reload' });
        } catch (error) {
          server.config.logger.error(error instanceof Error ? error.message : String(error));
        }
      };
      server.watcher.on('change', refresh);
      server.watcher.on('add', refresh);
      server.watcher.on('unlink', refresh);
      server.middlewares.use((request, response, next) => {
        const path = new URL(request.url ?? '/', 'http://localhost').pathname;
        const text = textFiles(current()).get(path);
        if (text !== undefined) {
          response.setHeader('Content-Type', 'text/plain; charset=utf-8');
          response.setHeader('X-Content-Type-Options', 'nosniff');
          response.end(text);
          return;
        }
        if (!views().some((page) => page.url === path.replace(/index\.html$/, '') || page.url === `${path}/`)) {
          next();
          return;
        }
        if (!path.endsWith('/') && views().some((page) => page.url === `${path}/`)) {
          response.statusCode = 302;
          response.setHeader('Location', `${path}/`);
          response.end();
          return;
        }
        server
          .transformIndexHtml(path, readFileSync(docsTemplate, 'utf8'))
          .then((document) => {
            response.setHeader('Content-Type', 'text/html; charset=utf-8');
            response.end(document);
          })
          .catch(next);
      });
    },
    transformIndexHtml: {
      order: 'pre',
      handler(document, context) {
        // Why: The build fills each page into the bundled template later, once its asset links are final.
        if (context.server === undefined) {
          return document;
        }
        const page = views().find((item) => item.url === context.path.replace(/index\.html$/, ''));
        return page === undefined ? document : renderPage(document, page);
      },
    },
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        const entry = bundle[templateSource];
        if (entry?.type !== 'asset') {
          throw new Error(`Missing docs entry: ${templateSource}`);
        }
        delete bundle[templateSource];
        const document = typeof entry.source === 'string' ? entry.source : new TextDecoder().decode(entry.source);
        for (const page of views()) {
          this.emitFile({
            type: 'asset',
            fileName: `${page.url.slice(1)}index.html`,
            source: renderPage(document, page),
          });
        }
        for (const [path, source] of textFiles(current())) {
          this.emitFile({ type: 'asset', fileName: path.slice(1), source });
        }
      },
    },
  };
}
