// Does:  Draws a register table of the security pages as a list of stacked entries: id and status, the statement, its notes and its links.
// Holds: Only a table whose header row matches a known register is redrawn, and every cell with content is kept.

interface Shape {
  noun: string;
  lead: number;
  status?: { column: number; labels?: Readonly<Record<string, string>> };
  notes: readonly (readonly [label: string, column: number])[];
  links?: { column: number; noun: string };
}

const shapes: Readonly<Record<string, Shape>> = {
  'Id|fail2zig promises|Kind of claim|Conditions and limits|Threats that bear on it': {
    noun: 'guarantees',
    lead: 1,
    status: { column: 2 },
    notes: [['Limits', 3]],
    links: { column: 4, noun: 'threat' },
  },
  'Id|Not promised|Applies|Threats that bear on it': {
    noun: 'non-guarantees',
    lead: 1,
    notes: [['Applies', 2]],
    links: { column: 3, noun: 'threat' },
  },
  'Id|The deployment must provide|Why it matters|Checked by fail2zig|What the check is, or what happens without one': {
    noun: 'assumptions',
    lead: 1,
    status: { column: 3, labels: { Yes: 'Checked', Partly: 'Partly checked', No: 'Not checked' } },
    notes: [
      ['Why', 2],
      ['Check', 4],
    ],
  },
};

const tones: Readonly<Record<string, string>> = {
  Enforced: 'safe',
  Yes: 'safe',
  'Detected and reported': 'accent',
  Partly: 'accent',
};

export interface EntryRow {
  html: readonly string[];
  text: readonly string[];
}

export function renderEntries(header: readonly string[], rows: readonly EntryRow[]): string | undefined {
  const shape = shapes[header.join('|')];
  if (shape === undefined) {
    return undefined;
  }
  const entries = rows.map(({ html, text }) => {
    const value = shape.status === undefined ? undefined : (text[shape.status.column] ?? '').trim();
    const tone = value === undefined ? 'none' : (tones[value] ?? 'neutral');
    const status =
      value === undefined || value === ''
        ? ''
        : `<span class="entry-status">${shape.status?.labels?.[value] ?? value}</span>`;
    const notes = shape.notes
      .filter(([, column]) => (text[column] ?? '').trim() !== '')
      .map(([label, column]) => `<div class="entry-note"><dt>${label}</dt><dd>${html[column] ?? ''}</dd></div>`)
      .join('');
    const linked = shape.links === undefined ? '' : (html[shape.links.column] ?? '');
    const count = linked.split('<a ').length - 1;
    const links =
      shape.links === undefined || count === 0
        ? ''
        : `<details class="entry-links"><summary>${count} ${shape.links.noun}${count === 1 ? '' : 's'}</summary><p>${linked}</p></details>`;
    return `<li class="entry" data-tone="${tone}"><div class="entry-head"><span class="entry-id">${html[0] ?? ''}</span>${status}</div><p class="entry-lead">${html[shape.lead] ?? ''}</p>${notes === '' ? '' : `<dl class="entry-notes">${notes}</dl>`}${links}</li>`;
  });
  return `<p class="entries-count">${rows.length} ${shape.noun}</p><ul class="entries" role="list">${entries.join('')}</ul>\n`;
}
