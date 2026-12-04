// Does:  Checks every built page's search metadata, linked data and script and style use before the build is accepted.
// Holds: A page that would fail indexing or break under the site's content security policy fails the build instead of deploying.

import type { Plugin } from 'vite';
import { publicUrl } from '../site.ts';

function source(entry: { type: string; source?: string | Uint8Array }): string {
  if (entry.type !== 'asset' || entry.source === undefined) {
    return '';
  }
  return typeof entry.source === 'string' ? entry.source : new TextDecoder().decode(entry.source);
}

function one(document: string, pattern: RegExp, what: string, name: string): string {
  const found = [...document.matchAll(pattern)];
  if (found.length !== 1) {
    throw new Error(`${name}: expected one ${what}, found ${found.length}`);
  }
  return found[0]?.[1] ?? '';
}

function unique(seen: Map<string, string>, value: string, what: string, name: string) {
  const other = seen.get(value);
  if (value === '' || other !== undefined) {
    throw new Error(`${name}: ${what} is empty or also used by ${other}`);
  }
  seen.set(value, name);
}

function checkGraph(json: string, canonical: string, name: string) {
  const data: unknown = JSON.parse(json);
  if (typeof data !== 'object' || data === null || !('@graph' in data) || !Array.isArray(data['@graph'])) {
    throw new Error(`${name}: linked data has no @graph`);
  }
  const graph: unknown[] = data['@graph'];
  const ids = graph.map((node) =>
    typeof node === 'object' && node !== null && '@id' in node ? node['@id'] : undefined,
  );
  if (new Set(ids).size !== ids.length || ids.some((id) => typeof id !== 'string')) {
    throw new Error(`${name}: linked data has a missing or repeated @id`);
  }
  if (!ids.includes(`${canonical}#webpage`)) {
    throw new Error(`${name}: linked data does not describe ${canonical}`);
  }
}

function checkPage(document: string, name: string, titles: Map<string, string>, descriptions: Map<string, string>) {
  one(document, /<h1[\s>]/g, 'h1', name);
  // Why: The policy allows scripts only from files, and styles only from stylesheets (CSP Level 3, script-src and style-src).
  if (
    /<script(?![^>]*\ssrc=)(?![^>]*type="application\/ld\+json")[^>]*>/.test(document) ||
    /\sstyle="/.test(document)
  ) {
    throw new Error(`${name}: inline script or style attribute would be blocked by the content security policy`);
  }
  unique(titles, one(document, /<title>([^<]*)<\/title>/g, 'title', name), 'title', name);
  unique(
    descriptions,
    one(document, /<meta name="description" content="([^"]*)"/g, 'description', name),
    'description',
    name,
  );
  if (name === '404.html') {
    if (
      !document.includes('content="noindex, follow"') ||
      document.includes('rel="canonical"') ||
      document.includes('ld+json')
    ) {
      throw new Error('404.html: the missing page must be noindex with no canonical link or linked data');
    }
    return;
  }
  const canonical = one(document, /<link rel="canonical" href="([^"]+)"/g, 'canonical link', name);
  if (canonical !== publicUrl(`/${name.replace(/index\.html$/, '')}`)) {
    throw new Error(`${name}: canonical link ${canonical} does not name this page`);
  }
  checkGraph(
    one(document, /<script type="application\/ld\+json">([\s\S]*?)<\/script>/g, 'linked-data graph', name),
    canonical,
    name,
  );
  return canonical;
}

export function deliveryCheck(): Plugin {
  return {
    name: 'fail2zig-delivery-check',
    apply: 'build',
    writeBundle(_options, bundle) {
      const titles = new Map<string, string>();
      const descriptions = new Map<string, string>();
      const canonicals = new Set<string>();
      for (const [name, entry] of Object.entries(bundle)) {
        if (name.endsWith('.html')) {
          const canonical = checkPage(source(entry), name, titles, descriptions);
          if (canonical !== undefined) {
            canonicals.add(canonical);
          }
        }
      }
      const sitemap = bundle['sitemap.xml'];
      if (sitemap === undefined) {
        throw new Error('sitemap.xml is missing');
      }
      const listed = [...source(sitemap).matchAll(/<loc>([^<]+)<\/loc>/g)].map((match) => match[1]);
      const missing = [...canonicals].filter((url) => !listed.includes(url));
      const extra = listed.filter((url) => url === undefined || !canonicals.has(url));
      if (missing.length > 0 || extra.length > 0 || listed.length !== canonicals.size) {
        throw new Error(
          `sitemap.xml differs from the built pages: missing ${missing.join(' ')}; extra ${extra.join(' ')}`,
        );
      }
    },
  };
}
