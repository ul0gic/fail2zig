// Does:  Draws the docs' Mermaid flowcharts as static SVG at build time, with the source kept below each drawing.
// Holds: The SVG carries no style block or font import; its colours and type come from the site's own stylesheet.

import { readFileSync } from 'node:fs';
import { renderMermaidSVG } from 'beautiful-mermaid';
import { escapeHtml } from './docs-links.ts';

const tokens = readFileSync(new URL('../design-system/tokens.css', import.meta.url), 'utf8');
const family = /--sans:\s*"([^"]+)"/.exec(tokens)?.[1];
if (family === undefined) {
  throw new Error('Docs diagrams need the --sans font token');
}
const font = family;

export function renderDiagram(source: string, title: string): string {
  const label = escapeHtml(`${title} diagram`);
  const drawing = renderMermaidSVG(source, { font, padding: 16, layerSpacing: 28 })
    .replace(/<style>[\s\S]*?<\/style>/g, '')
    .replace(/ style="[^"]*"/, '')
    // Why: Light's markup parser needs an explicit end tag on every SVG element.
    .replace(/<([a-zA-Z][\w:-]*)([^<>]*?)\s*\/>/g, '<$1$2></$1>')
    .replace('<svg ', () => `<svg role="img" aria-label="${label}" `);
  return `<figure class="docs-diagram"><div class="docs-diagram-canvas" tabindex="0" role="region" aria-label="${label}">${drawing}</div><details><summary>Diagram source</summary><pre><code>${escapeHtml(source)}</code></pre></details></figure>`;
}
