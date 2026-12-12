// Does:  Counts the threat model's published entries from its Markdown pages, so the Security overview never states a stale number.
// Holds: Each count is taken from the page that defines the entries, and a count of zero fails the build instead of shipping.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const security = fileURLToPath(new URL('../../../docs/security/', import.meta.url));

export interface ModelCounts {
  boundaries: number;
  guarantees: number;
  threats: number;
  controls: number;
  risks: number;
}

function read(file: string): string {
  return readFileSync(`${security}${file}`, 'utf8');
}

function count(text: string, pattern: RegExp): number {
  return new Set(text.match(pattern) ?? []).size;
}

function section(text: string, start: string, end: string): string {
  const from = text.indexOf(start);
  const to = text.indexOf(end, from);
  if (from < 0 || to < 0) {
    throw new Error(`docs/security: missing section between "${start}" and "${end}"`);
  }
  return text.slice(from, to);
}

export function modelCounts(): ModelCounts {
  const counts = {
    boundaries: count(read('threat-model.md'), /^\| <span id="bnd-\d+">/gm),
    guarantees: count(
      section(read('guarantees.md'), '\n## Guarantees', '\n## Non-guarantees'),
      /<span id="guar-\d+"><\/span>GUAR-\d+ \| (?!Retired\.)/g,
    ),
    threats: count(read('threats.md'), /<span id="thr-\d+">/g),
    controls: count(read('control-register.md'), /^### CTL-\d+/gm),
    risks: count(read('risks.md'), /^### RSK-\d+/gm),
  };
  for (const [name, value] of Object.entries(counts)) {
    if (value === 0) {
      throw new Error(`docs/security: found no ${name}`);
    }
  }
  return counts;
}
