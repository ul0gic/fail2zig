// Does:  Compiles the listed Markdown files into article HTML with heading anchors, coloured code and drawn diagrams.
// Holds: Raw HTML in Markdown is escaped except empty anchor spans, and every link to a page heading is checked.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Marked, Renderer, type Tokens } from 'marked';
import type { DocHeading, DocPage } from '../pages/docs/model.ts';
import { colourCode } from './docs-code.ts';
import { renderDiagram } from './docs-diagrams.ts';
import { groupCards, isCardHeading, renderCard, renderEntries } from './docs-entries.ts';
import { createLinkResolver, escapeHtml } from './docs-links.ts';
import { docDefinitions } from './docs-manifest.ts';
import { markdownUrl, publicMarkdown } from './docs-markdown.ts';
import { publicUrl } from '../site.ts';

const repository = fileURLToPath(new URL('../../../', import.meta.url));

export const docsRoot = fileURLToPath(new URL('../../../docs/', import.meta.url));

function textOf(markup: string): string {
  return markup
    .replace(/<[^>]*>/g, '')
    .replace(/&#(\d+);/g, (_, code: string) => String.fromCharCode(Number(code)))
    .replace(/&(amp|lt|gt|quot);/g, (_, name: string) => ({ amp: '&', lt: '<', gt: '>', quot: '"' })[name] ?? '')
    .trim();
}

// Why: Heading ids follow GitHub's anchors, so links written for the repository work unchanged on the site.
function slug(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/ /g, '-');
}

function frontmatter(markdown: string): { body: string; fields: Map<string, string> } {
  const match = /^---\n([\s\S]*?)\n---\n/.exec(markdown);
  const fields = new Map<string, string>();
  for (const line of match?.[1]?.split('\n') ?? []) {
    const field = /^(\w+):\s*(.*)$/.exec(line);
    if (field?.[1] !== undefined && field[2] !== undefined) {
      fields.set(
        field[1],
        field[2].replace(/^'(.*)'$/, (_, inner: string) => inner.replaceAll("''", "'")).replace(/^"(.*)"$/, '$1'),
      );
    }
  }
  return { body: match === null ? markdown : markdown.slice(match[0].length), fields };
}

const anchorSpan = /^<span id="([\w-]+)">$/;

export function buildDocumentation(): DocPage[] {
  const resolver = createLinkResolver(repository, docDefinitions);
  const anchors = new Map<string, Set<string>>();
  const pages = docDefinitions.map((definition): DocPage => {
    const source = readFileSync(`${repository}${definition.source}`, 'utf8');
    const { body, fields } = frontmatter(definition.select === undefined ? source : definition.select(source));
    const headings: DocHeading[] = [];
    const ids = new Set<string>();
    const counts = new Map<string, number>();
    let title = fields.get('title') ?? '';
    const written = fields.get('description');
    // Why: A description cut from the first paragraph ends mid-sentence in search results and in llms.txt, so one is required.
    if ((written === undefined) === (definition.description === undefined)) {
      throw new Error(`${definition.source}: give one description, in its front matter or in the docs manifest`);
    }
    const description = written ?? definition.description ?? '';
    let openSpans = 0;
    let control: { id: string; label: string } | undefined;
    const unique = (text: string) => {
      const base = slug(text);
      const count = counts.get(base) ?? 0;
      counts.set(base, count + 1);
      const id = count === 0 ? base : `${base}-${count}`;
      ids.add(id);
      return id;
    };
    let titleId = title === '' ? '' : unique(title);
    const renderer = new Renderer();
    renderer.html = ({ text }) => {
      const open = anchorSpan.exec(text.trim());
      if (open?.[1] !== undefined) {
        ids.add(open[1]);
        openSpans += 1;
        return `<span id="${open[1]}">`;
      }
      if (text.trim() === '</span>' && openSpans > 0) {
        openSpans -= 1;
        return '</span>';
      }
      const block = /^(?:<span id="[\w-]+"><\/span>\s*)+$/.test(text.trim());
      if (block) {
        for (const [, id] of text.matchAll(/<span id="([\w-]+)">/g)) {
          ids.add(id ?? '');
        }
        return text;
      }
      return escapeHtml(text);
    };
    renderer.heading = function ({ depth, tokens }) {
      // Why: A changelog group heading ends with its change type in braces, which colours the group instead of being shown.
      const typed = /\s\{(feat|fix|perf|sec)\}$/;
      const parsed = this.parser.parseInline(tokens);
      const kind = typed.exec(parsed)?.[1];
      const inline = parsed.replace(typed, '');
      const label = textOf(inline);
      if (depth === 1) {
        if (titleId === '') {
          title = label;
          titleId = unique(label);
        }
        return '';
      }
      const id = unique(label);
      headings.push({ id, label, depth });
      // Why: A register entry's heading becomes the id line of the card its field table is drawn as, so it is not also a heading.
      if (depth === 3 && isCardHeading(label)) {
        control = { id, label };
        return '';
      }
      control = undefined;
      const content = inline.includes('<a ') ? inline : `<a class="docs-heading-link" href="#${id}">${inline}</a>`;
      const marker = kind === undefined ? '' : ` data-kind="${kind}"`;
      return `<h${depth} id="${id}"${marker}>${content}</h${depth}>\n`;
    };
    renderer.paragraph = function ({ tokens, text }) {
      const inline = this.parser.parseInline(tokens);
      if (/^(?:\s*<span id="[\w-]+"><\/span>)+\s*$/.test(text)) {
        return inline;
      }
      return `<p>${inline}</p>\n`;
    };
    renderer.link = function ({ href, title: hint, tokens }) {
      const destination = resolver.resolveLink(definition.source, href);
      const attributes = typeof hint === 'string' ? ` title="${escapeHtml(hint)}"` : '';
      return `<a href="${escapeHtml(destination)}"${attributes}>${this.parser.parseInline(tokens)}</a>`;
    };
    renderer.image = ({ href }) => {
      throw new Error(`Images are not published from ${definition.source}: ${href}`);
    };
    renderer.code = ({ text, lang }) => {
      const language = lang?.split(/\s/)[0] || 'text';
      if (language === 'mermaid') {
        return renderDiagram(text, title || definition.label);
      }
      return `<div class="command-block docs-code"><div class="command-head"><span>${escapeHtml(language)}</span><button type="button" class="docs-copy" data-copy-code hidden>Copy</button></div><pre tabindex="0" aria-label="${escapeHtml(language)} example"><code>${colourCode(text, language)}</code></pre></div>\n`;
    };
    renderer.table = function (table: Tokens.Table) {
      const rows = table.rows.map((row) => ({
        html: row.map((cell) => this.parser.parseInline(cell.tokens)),
        text: row.map((cell) => cell.text),
      }));
      const card = control === undefined ? undefined : renderCard(control.id, control.label, rows);
      if (control !== undefined && card === undefined) {
        throw new Error(`${definition.source}: ${control.label} has no field table to draw as a card`);
      }
      control = undefined;
      const entries =
        card ??
        renderEntries(
          table.header.map((cell) => cell.text),
          rows,
        );
      if (entries !== undefined) {
        return entries;
      }
      return `<div class="docs-table" tabindex="0" role="region" aria-label="Table">${Renderer.prototype.table.call(this, table)}</div>\n`;
    };
    const html = groupCards(new Marked({ renderer, gfm: true }).parse(body, { async: false }));
    if (title === '') {
      throw new Error(`${definition.source} has no title`);
    }
    anchors.set(definition.source, ids);
    const markdown = publicMarkdown(title, !fields.has('title'), body, (href) => {
      const destination = resolver.resolveLink(definition.source, href);
      if (!destination.startsWith('/')) {
        return destination;
      }
      const [path = '', fragment] = destination.split('#');
      return `${publicUrl(markdownUrl(path))}${fragment === undefined ? '' : `#${fragment}`}`;
    });
    const meta = fields.get('meta');
    return {
      ...definition,
      markdownUrl: markdownUrl(definition.url),
      markdown,
      title,
      titleId,
      description,
      ...(meta === undefined ? {} : { meta }),
      html,
      headings,
    };
  });
  for (const link of resolver.links) {
    if (link.fragment !== '' && anchors.get(link.target)?.has(link.fragment) !== true) {
      throw new Error(`Missing anchor in ${link.source}: ${link.target}#${link.fragment}`);
    }
  }
  return pages;
}
