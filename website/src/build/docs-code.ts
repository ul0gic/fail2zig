// Does:  Colours the shell, TOML, INI and JSON blocks in the docs at build time with four token classes.
// Holds: Every character of the source appears once in the output, HTML-escaped, so colouring never changes what is copied.

import { escapeHtml } from './docs-links.ts';

type Kind = 'comment' | 'name' | 'string' | 'literal';
type Segment = readonly [Kind | null, string];

function render(segments: Segment[]): string {
  return segments
    .map(([kind, text]) => (kind === null ? escapeHtml(text) : `<span class="tok-${kind}">${escapeHtml(text)}</span>`))
    .join('');
}

function quoted(line: string, start: number): number {
  const quote = line[start];
  let index = start + 1;
  while (index < line.length && line[index] !== quote) {
    index += quote === '"' && line[index] === '\\' ? 2 : 1;
  }
  return Math.min(index + 1, line.length);
}

function shellLine(line: string, continued: boolean): Segment[] {
  const segments: Segment[] = [];
  let plain = '';
  let command = !continued;
  let index = 0;
  const flush = () => {
    if (plain !== '') {
      segments.push([null, plain]);
      plain = '';
    }
  };
  while (index < line.length) {
    const character = line[index] ?? '';
    const wordStart = index === 0 || /[\s|;&(]/.test(line[index - 1] ?? '');
    if (character === '#' && wordStart) {
      flush();
      segments.push(['comment', line.slice(index)]);
      return segments;
    }
    if (character === '"' || character === "'") {
      const end = quoted(line, index);
      flush();
      segments.push(['string', line.slice(index, end)]);
      index = end;
      command = false;
      continue;
    }
    const variable = /^\$(?:\{[^}]*\}|[A-Za-z_]\w*)/.exec(line.slice(index))?.[0];
    if (variable !== undefined) {
      flush();
      segments.push(['literal', variable]);
      index += variable.length;
      continue;
    }
    if (command && wordStart && /[\w./-]/.test(character)) {
      const word = /^[^\s|;&()]+/.exec(line.slice(index))?.[0] ?? character;
      if (!word.includes('=')) {
        flush();
        segments.push(['name', word]);
        // Why: sudo, env and xargs run the next word, which is the command a reader looks for.
        command = ['sudo', 'env', 'xargs', 'then', 'do', 'else', 'if', 'while'].includes(word);
        index += word.length;
        continue;
      }
    }
    if (/[|;&]/.test(character)) {
      command = true;
    }
    plain += character;
    index += 1;
  }
  flush();
  return segments;
}

function shell(source: string): string {
  let continued = false;
  return source
    .split('\n')
    .map((line) => {
      const segments = shellLine(line, continued);
      continued = line.trimEnd().endsWith('\\');
      return render(segments);
    })
    .join('\n');
}

function value(text: string, comment: RegExp): Segment[] {
  const segments: Segment[] = [];
  const pattern = new RegExp(
    `("(?:[^"\\\\]|\\\\.)*"|'[^']*')|(${comment.source}.*$)|\\b(true|false)\\b|(-?\\b\\d[\\d_]*(?:\\.\\d+)?\\b)`,
    'g',
  );
  let cursor = 0;
  for (const match of text.matchAll(pattern)) {
    segments.push([null, text.slice(cursor, match.index)]);
    const kind = match[1] !== undefined ? 'string' : match[2] !== undefined ? 'comment' : 'literal';
    segments.push([kind, match[0]]);
    cursor = match.index + match[0].length;
  }
  segments.push([null, text.slice(cursor)]);
  return segments;
}

function settings(source: string, comment: RegExp): string {
  return source
    .split('\n')
    .map((line) => {
      const trimmed = line.trimStart();
      const indent = line.slice(0, line.length - trimmed.length);
      if (comment.test(trimmed.slice(0, 1))) {
        return render([
          [null, indent],
          ['comment', trimmed],
        ]);
      }
      const section = /^(\[\[?[^\]]*\]\]?)(.*)$/.exec(trimmed);
      if (section !== null) {
        return render([[null, indent], ['name', section[1] ?? ''], ...value(section[2] ?? '', comment)]);
      }
      const pair = /^([^=\s"'][^=]*?)(\s*=\s*)(.*)$/.exec(trimmed);
      if (pair !== null) {
        return render([
          [null, indent],
          ['name', pair[1] ?? ''],
          [null, pair[2] ?? ''],
          ...value(pair[3] ?? '', comment),
        ]);
      }
      return render(value(line, comment));
    })
    .join('\n');
}

function json(source: string): string {
  const segments: Segment[] = [];
  let cursor = 0;
  for (const match of source.matchAll(
    /("(?:[^"\\]|\\.)*")(\s*:)?|\b(?:true|false|null)\b|-?\b\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b/g,
  )) {
    segments.push([null, source.slice(cursor, match.index)]);
    if (match[1] === undefined) {
      segments.push(['literal', match[0]]);
    } else {
      segments.push([match[2] === undefined ? 'string' : 'name', match[1]]);
      segments.push([null, match[2] ?? '']);
    }
    cursor = match.index + match[0].length;
  }
  segments.push([null, source.slice(cursor)]);
  return render(segments);
}

export function colourCode(source: string, language: string): string {
  switch (language) {
    case 'bash':
    case 'sh':
    case 'shell':
      return shell(source);
    case 'toml':
      return settings(source, /#/);
    case 'ini':
      return settings(source, /[#;]/);
    case 'json':
      return json(source);
    default:
      return escapeHtml(source);
  }
}
