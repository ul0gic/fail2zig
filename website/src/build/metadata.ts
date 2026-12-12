// Does:  Adds the canonical link, search directives, social cards and one linked-data graph to a rendered page's head.
// Holds: Every fact in the graph comes from the rendered page, the product manifest or the site identity; the 404 page is never indexed.

import { questionEntries } from '../pages/home/questions.ts';
import { publicUrl, releaseUrl, site, version } from '../site.ts';

const image = publicUrl('/fail2zig-og-card.png');
const imageAlt = 'fail2zig. One executable. No runtime. Every ban on record.';
const organizationId = publicUrl('/#org');
const websiteId = publicUrl('/#website');
const softwareId = publicUrl('/#software');

// Why: Google reads these directives to allow full-length snippets and large image previews (Search Central, robots meta tag).
const robots = 'index, follow, max-image-preview:large, max-snippet:-1, max-video-preview:-1';

const sections = [
  { prefix: '/docs/', name: 'Docs' },
  { prefix: '/security/', name: 'Security' },
] as const;

// Does:  The pages whose readable summary sits in the hero; every other page opens with an h1 and a first paragraph.
const heroPages = new Set(['/', '/why/']);

// Does:  The docs page whose third-level headings are questions, each answered by the text up to the next heading.
const faqPage = '/docs/guides/faq/';

const shared = [
  {
    '@type': 'Organization',
    '@id': organizationId,
    name: site.name,
    url: publicUrl('/'),
    logo: publicUrl('/f2z-fav.png'),
    sameAs: [site.repository],
  },
  {
    '@type': 'WebSite',
    '@id': websiteId,
    name: site.name,
    url: publicUrl('/'),
    description: site.description,
    inLanguage: site.language,
    publisher: { '@id': organizationId },
    about: { '@id': softwareId },
  },
  {
    '@type': 'SoftwareApplication',
    '@id': softwareId,
    name: site.name,
    url: publicUrl('/'),
    description: site.description,
    image,
    applicationCategory: 'SecurityApplication',
    keywords:
      'SSH brute-force protection, IP banning, Linux server security, log monitoring, nftables, iptables, ipset, fail2ban alternative',
    operatingSystem: 'Linux',
    processorRequirements: 'x86_64 or AArch64',
    ...(version.released ? { softwareVersion: version.number } : {}),
    downloadUrl: releaseUrl,
    installUrl: publicUrl('/docs/operations/installation/'),
    releaseNotes: publicUrl('/changelog/'),
    license: 'https://spdx.org/licenses/AGPL-3.0-or-later.html',
    isAccessibleForFree: true,
    offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    publisher: { '@id': organizationId },
    sameAs: [site.repository],
  },
];

function text(markup: string): string {
  return markup
    .replace(/<[^>]+>/g, '')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&#x27;', "'")
    .replaceAll('&amp;', '&')
    .replace(/\s+/g, ' ')
    .trim();
}

function question(name: string, answer: string) {
  return { '@type': 'Question', name, acceptedAnswer: { '@type': 'Answer', text: answer } };
}

function questions(document: string, path: string) {
  if (path === '/') {
    return questionEntries.map((entry) => question(entry.question, entry.answer));
  }
  if (path !== faqPage) {
    return [];
  }
  const found = [...document.matchAll(/<h3 [^>]*>([\s\S]*?)<\/h3>([\s\S]*?)(?=<h[23][\s>]|<\/article>)/g)].flatMap(
    ([, heading = '', answer = '']) => (text(heading).endsWith('?') ? [question(text(heading), text(answer))] : []),
  );
  if (found.length === 0) {
    throw new Error(`${path} has no question headings`);
  }
  return found;
}

function graph(document: string, path: string, title: string, description: string) {
  const url = publicUrl(path);
  const pageId = `${url}#webpage`;
  const section = sections.find((item) => path.startsWith(item.prefix));
  const name = text(title).split(/ [·—] /)[0] ?? text(title);
  const crumbs =
    path === '/'
      ? []
      : [
          { name: site.name, path: '/' },
          ...(section === undefined || path === section.prefix ? [] : [{ name: section.name, path: section.prefix }]),
          { name: path === section?.prefix ? section.name : name, path },
        ];
  const faq = questions(document, path);
  const nodes: Record<string, unknown>[] = [
    ...shared,
    {
      '@type': 'WebPage',
      '@id': pageId,
      url,
      name: text(title),
      description: text(description),
      inLanguage: site.language,
      isPartOf: { '@id': websiteId },
      about: { '@id': softwareId },
      primaryImageOfPage: { '@type': 'ImageObject', url: image, width: 1200, height: 630 },
      // Why: Assistants read the speakable parts aloud for a voice answer (schema.org SpeakableSpecification).
      speakable: {
        '@type': 'SpeakableSpecification',
        cssSelector: heroPages.has(path)
          ? ['.hero h1', '.hero-summary']
          : ['.docs-main h1', '.docs-prose > p:first-of-type'],
      },
      ...(path === '/' ? { mainEntity: { '@id': softwareId } } : {}),
      ...(section === undefined ? {} : { mainEntity: { '@id': `${url}#article` } }),
      ...(crumbs.length === 0 ? {} : { breadcrumb: { '@id': `${url}#breadcrumbs` } }),
    },
  ];
  if (section !== undefined) {
    nodes.push({
      '@type': 'TechArticle',
      '@id': `${url}#article`,
      headline: name,
      description: text(description),
      url,
      inLanguage: site.language,
      articleSection: section.name,
      mainEntityOfPage: { '@id': pageId },
      about: { '@id': softwareId },
      publisher: { '@id': organizationId },
      image,
      isAccessibleForFree: true,
    });
  }
  if (crumbs.length > 0) {
    nodes.push({
      '@type': 'BreadcrumbList',
      '@id': `${url}#breadcrumbs`,
      itemListElement: crumbs.map((crumb, index) => ({
        '@type': 'ListItem',
        position: index + 1,
        name: crumb.name,
        item: publicUrl(crumb.path),
      })),
    });
  }
  if (faq.length > 0) {
    nodes.push({ '@type': 'FAQPage', '@id': `${url}#faq`, url, isPartOf: { '@id': pageId }, mainEntity: faq });
  }
  // Why: A literal '<' in a JSON string could close the script element early (HTML Living Standard, script content restrictions).
  return JSON.stringify({ '@context': 'https://schema.org', '@graph': nodes }).replaceAll('<', '\\u003c');
}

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
  const article = sections.some((item) => path.startsWith(item.prefix));
  const head = `<link rel="canonical" href="${url}" />
    <meta name="robots" content="${robots}" />
    <meta property="og:type" content="${article ? 'article' : 'website'}" />
    <meta property="og:site_name" content="${site.name}" />
    <meta property="og:locale" content="en_US" />
    <meta property="og:title" content="${title}" />
    <meta property="og:description" content="${description}" />
    <meta property="og:url" content="${url}" />
    <meta property="og:image" content="${image}" />
    <meta property="og:image:type" content="image/png" />
    <meta property="og:image:width" content="1200" />
    <meta property="og:image:height" content="630" />
    <meta property="og:image:alt" content="${imageAlt}" />
    <meta name="twitter:card" content="summary_large_image" />
    <meta name="twitter:title" content="${title}" />
    <meta name="twitter:description" content="${description}" />
    <meta name="twitter:image" content="${image}" />
    <meta name="twitter:image:alt" content="${imageAlt}" />
    <script type="application/ld+json">${graph(document, path, title, description)}</script>
  </head>`;
  return document.replace('</head>', () => head);
}
