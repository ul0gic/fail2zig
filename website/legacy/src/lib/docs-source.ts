import path from 'node:path';

export const DOCS_REPOSITORY = 'ul0gic/fail2zig';
export const DOCS_BRANCH = 'main';
export const DOCS_GITHUB = `https://github.com/${DOCS_REPOSITORY}`;

export function sourceId(sourcePath: string): string {
  if (sourcePath === 'CHANGELOG.md') return 'changelog';
  if (sourcePath === 'RELEASE_NOTES.md') return 'release-notes';
  if (sourcePath === 'docs/README.md') return 'overview';
  return sourcePath.replace(/^docs\//, '').replace(/\.md$/i, '');
}

export function docUrl(id: string): string {
  return id === 'changelog' ? '/changelog/' : `/docs/${id}/`;
}

/** Resolve repository-relative destinations, preserving query strings and fragment IDs. */
export function resolveDocLink(href: string, sourcePath: string, revision: string): string {
  if (!href || href.startsWith('#') || href.startsWith('/') || /^[a-z][a-z\d+.-]*:/i.test(href)) return href;
  const match = /^([^?#]*)(.*)$/.exec(href);
  const pathname = match?.[1];
  if (!pathname) return href;
  const suffix = match[2] ?? '';
  const resolved = path.posix.normalize(path.posix.join(path.posix.dirname(sourcePath), pathname));
  if (resolved.startsWith('../')) return `${DOCS_GITHUB}/blob/${revision}/${resolved}${suffix}`;
  if (
    (resolved.startsWith('docs/') && resolved.endsWith('.md')) ||
    ['CHANGELOG.md', 'RELEASE_NOTES.md'].includes(resolved)
  ) {
    return `${docUrl(sourceId(resolved))}${suffix}`;
  }
  return `${DOCS_GITHUB}/blob/${revision}/${resolved}${suffix}`;
}
