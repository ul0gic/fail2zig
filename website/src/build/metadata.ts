// Does:  Adds the canonical link, social cards and linked data to a rendered page's head.
// Holds: Each page keeps its own title and description; the missing-page document is never indexed or canonicalized.

import { publicUrl, site } from '../site.ts';

const image = publicUrl('/fail2zig-og-card.png');
const imageAlt = 'fail2zig: intrusion prevention, rebuilt. One executable, durable state and verified enforcement.';

const linkedData = JSON.stringify([
  {
    '@context': 'https://schema.org',
    '@type': 'Organization',
    '@id': `${site.origin}/#org`,
    name: site.name,
    url: `${site.origin}/`,
    logo: publicUrl('/f2z-fav.png'),
    sameAs: [site.repository],
  },
  {
    '@context': 'https://schema.org',
    '@type': 'WebSite',
    '@id': `${site.origin}/#website`,
    name: site.name,
    url: `${site.origin}/`,
    description: site.description,
    inLanguage: site.language,
    publisher: { '@id': `${site.origin}/#org` },
  },
]).replaceAll('<', '\\u003c');

export function withMetadata(document: string, path: string): string {
  // Why: Titles and descriptions are written HTML-escaped in each page template, so they are copied as they stand.
  const title = /<title>([^<]*)<\/title>/.exec(document)?.[1];
  const description = /<meta name="description" content="([^"]*)"/.exec(document)?.[1];
  if (title === undefined || description === undefined) {
    throw new Error(`${path} has no title or description`);
  }
  if (path === '/404.html') {
    return document.replace('</head>', '<meta name="robots" content="noindex, follow" />\n  </head>');
  }
  const url = publicUrl(path);
  const head = `<link rel="canonical" href="${url}" />
    <meta property="og:type" content="website" />
    <meta property="og:site_name" content="${site.name}" />
    <meta property="og:locale" content="en_US" />
    <meta property="og:title" content="${title}" />
    <meta property="og:description" content="${description}" />
    <meta property="og:url" content="${url}" />
    <meta property="og:image" content="${image}" />
    <meta property="og:image:type" content="image/png" />
    <meta property="og:image:width" content="1752" />
    <meta property="og:image:height" content="897" />
    <meta property="og:image:alt" content="${imageAlt}" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="${title}" />
    <meta name="twitter:description" content="${description}" />
    <meta name="twitter:image" content="${image}" />
    <meta name="twitter:image:alt" content="${imageAlt}" />
    <script type="application/ld+json">${linkedData}</script>
  </head>`;
  return document.replace('</head>', head);
}
