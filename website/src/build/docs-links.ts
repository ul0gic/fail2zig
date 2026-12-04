// Does:  Rewrites a Markdown link to its published docs page or to the file's place on GitHub, and records links to check.
// Holds: A link to a missing file, outside the repository or in an unknown scheme fails the build instead of shipping broken.

import { execFileSync } from 'node:child_process';
import { posix } from 'node:path';
import { site, version } from '../site.ts';
import type { DocDefinition } from '../pages/docs/model.ts';

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);
}

interface DocLink {
  source: string;
  target: string;
  fragment: string;
}

// Why: Pages describe the release the tree is tagged at, so repository files are linked at that tag.
const reference = version.released ? `v${version.number}` : 'main';

export function createLinkResolver(repository: string, definitions: DocDefinition[]) {
  const pages = new Map(definitions.map((page) => [page.source, page]));
  // Why: Only files git tracks exist on GitHub; a local or ignored file would become a dead link.
  const tracked = new Set(execFileSync('git', ['ls-files', '-z'], { cwd: repository, encoding: 'utf8' }).split('\0'));
  const links: DocLink[] = [];
  function resolveLink(source: string, href: string): string {
    if (/^(?:https?:|mailto:)/i.test(href)) {
      return href;
    }
    if (/^(?:[a-z][a-z\d+.-]*:|\/)/i.test(href)) {
      throw new Error(`Unsupported link in ${source}: ${href}`);
    }
    const [pathname = '', hash = ''] = href.split('#');
    const fragment = decodeURIComponent(hash);
    const target =
      pathname === '' ? source : posix.normalize(posix.join(posix.dirname(source), decodeURIComponent(pathname)));
    if (target.startsWith('../')) {
      throw new Error(`Link leaves the repository in ${source}: ${href}`);
    }
    const page = pages.get(target);
    if (page !== undefined) {
      links.push({ source, target, fragment });
      return `${page.url}${fragment === '' ? '' : `#${encodeURIComponent(fragment)}`}`;
    }
    const folder = target.replace(/\/$/, '');
    const kind = tracked.has(target)
      ? 'blob'
      : [...tracked].some((file) => file.startsWith(`${folder}/`))
        ? 'tree'
        : '';
    if (kind === '') {
      throw new Error(`Broken link in ${source}: ${href}`);
    }
    return `${site.repository}/${kind}/${reference}/${kind === 'blob' ? target : folder}${hash === '' ? '' : `#${hash}`}`;
  }
  return { resolveLink, links };
}
