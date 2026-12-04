// Does:  Writes each docs page as standalone Markdown, plus the llms.txt index and the one-file llms-full.txt.
// Holds: Code blocks are copied byte for byte; only links outside them change, and every changed link is absolute.

import type { DocPage } from '../pages/docs/model.ts';
import { publicUrl, site, version } from '../site.ts';

export function markdownUrl(url: string): string {
  return `${url}index.md`;
}

// Why: A fenced block can hold text that looks like a link, so rewriting skips everything between fences.
export function publicMarkdown(title: string, hasHeading: boolean, body: string, resolve: (href: string) => string) {
  let fenced = false;
  const lines: string[] = [];
  for (const line of body.split('\n')) {
    if (/^\s*```/.test(line)) {
      fenced = !fenced;
    }
    // Why: An anchor line exists only for the HTML page; dropping it with its blank line keeps one blank between blocks.
    if (!fenced && /^(?:<span id="[\w-]+"><\/span>)+\s*$/.test(line)) {
      if (lines.at(-1) === '') {
        lines.pop();
      }
      continue;
    }
    lines.push(
      fenced
        ? line
        : line
            .replace(/<span id="[\w-]+"><\/span>/g, '')
            .replace(/\]\(([^()\s]+)\)/g, (_, href: string) => `](${resolve(href)})`),
    );
  }
  const text = lines.join('\n').replace(/^\n+/, '');
  return `${hasHeading ? '' : `# ${title}\n\n`}${text}`;
}

export function llmsIndex(pages: DocPage[]): string {
  const lines = [
    '# fail2zig documentation',
    '',
    `> ${site.description}`,
    '',
    `Each page below is Markdown and describes fail2zig v${version.number}.`,
    `All pages in one file: ${publicUrl('/llms-full.txt')}`,
    '',
  ];
  for (const group of new Set(pages.map((page) => page.group))) {
    lines.push(`## ${group}`, '');
    for (const page of pages.filter((item) => item.group === group)) {
      lines.push(`- [${page.label}](${publicUrl(page.markdownUrl)}): ${page.description}`);
    }
    lines.push('');
  }
  return lines.join('\n');
}

export function llmsFull(pages: DocPage[]): string {
  const sections = [
    '# fail2zig documentation',
    '',
    `> Every docs page for fail2zig v${version.number}, in reading order.`,
    '',
  ];
  for (const page of pages) {
    sections.push('---', '', `Source: ${publicUrl(page.url)}`, '', page.markdown.trim(), '');
  }
  return sections.join('\n');
}
