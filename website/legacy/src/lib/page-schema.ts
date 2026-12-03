/** Page identities share the canonical URL and the homepage's software identity. */
export function pageSchema(
  url: URL,
  name: string,
  description: string,
  type: 'WebPage' | 'CollectionPage' = 'WebPage',
) {
  const home = new URL('/', url).href;
  const breadcrumbs = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    '@id': `${url.href}#breadcrumbs`,
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Home', item: home },
      { '@type': 'ListItem', position: 2, name, item: url.href },
    ],
  };
  const page = {
    '@context': 'https://schema.org',
    '@type': type,
    '@id': `${url.href}#webpage`,
    url: url.href,
    name,
    description,
    inLanguage: 'en',
    isPartOf: { '@id': `${home}#website` },
    publisher: { '@id': `${home}#org` },
    about: { '@id': `${home}#application` },
    breadcrumb: { '@id': breadcrumbs['@id'] },
  };
  return { page, breadcrumbs };
}
