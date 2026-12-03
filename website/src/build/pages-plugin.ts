// Does:  Maps page folders to public URLs and renders each page's markup into its template, in development and in the build.
// Holds: Page sources stay under src/pages; the build fails when a page's template is missing from the bundle.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { renderToString } from '@lightstart/light/markup/core';
import type { Plugin } from 'vite';
import { homePage } from '../pages/home/page.ts';
import { notFoundPage } from '../pages/not-found/page.ts';
import { whyPage } from '../pages/why/page.ts';
import { withMetadata } from './metadata.ts';

const pages = [
  { name: 'home', url: '/', render: homePage },
  { name: 'why', url: '/why/', render: whyPage },
  { name: 'not-found', url: '/404.html', render: notFoundPage },
].map((page) => ({
  ...page,
  source: `src/pages/${page.name}/index.html`,
  template: fileURLToPath(new URL(`../pages/${page.name}/index.html`, import.meta.url)),
  output: page.url === '/404.html' ? '404.html' : `${page.url.slice(1)}index.html`,
}));

export const pageInputs = Object.fromEntries(pages.map((page) => [page.name, page.template]));

const notFound = pages.at(-1);
if (notFound?.name !== 'not-found') {
  throw new Error('The missing-page template must be the last page');
}
const missing = notFound;

export function pagesPlugin(): Plugin {
  return {
    name: 'fail2zig-pages',
    configureServer(server) {
      server.watcher.on('change', (path) => {
        if (path.includes('/src/')) {
          server.ws.send({ type: 'full-reload' });
        }
      });
      return () => {
        server.middlewares.use((request, response, next) => {
          const path = new URL(request.url ?? '/', 'http://localhost').pathname;
          const page = pages.find((item) => item.url === path.replace(/index\.html$/, '')) ?? missing;
          server
            .transformIndexHtml(page.url, readFileSync(page.template, 'utf8'))
            .then((document) => {
              response.statusCode = page === missing ? 404 : 200;
              response.setHeader('Content-Type', 'text/html; charset=utf-8');
              response.end(document);
            })
            .catch(next);
        });
      };
    },
    transformIndexHtml: {
      order: 'pre',
      handler(document, context) {
        const page = pages.find((item) => context.filename === item.template || context.path === item.url);
        if (page === undefined) {
          return document;
        }
        const markup = renderToString(page.render());
        return withMetadata(
          document.replace('<!-- page -->', () => markup),
          page.url,
        );
      },
    },
    generateBundle: {
      order: 'post',
      handler(_options, bundle) {
        for (const page of pages) {
          const entry = bundle[page.source];
          if (entry?.type !== 'asset') {
            throw new Error(`Missing page entry: ${page.source}`);
          }
          delete bundle[page.source];
          this.emitFile({ type: 'asset', fileName: page.output, source: entry.source });
        }
      },
    },
  };
}
