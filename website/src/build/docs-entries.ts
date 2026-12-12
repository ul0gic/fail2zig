// Does:  Draws a register table of the security pages as a list of stacked entries: id and status, the statement, its notes and its links.
// Holds: Only a table whose header row matches a known register is redrawn, and every cell with content is kept.

interface Shape {
  noun: string;
  lead: number;
  kicker?: number;
  status?: { column: number; labels?: Readonly<Record<string, string>>; hidden?: boolean };
  notes: readonly (readonly [label: string, column: number])[];
  links?: { column: number; noun: string };
  foot?: readonly number[];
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
  'Id|Category|What can go wrong|Treatment': {
    noun: 'threats',
    lead: 2,
    kicker: 1,
    status: { column: 3, hidden: true },
    notes: [],
    foot: [3],
  },
  'Id|Category|What can go wrong|Adversary|Treatment': {
    noun: 'threats',
    lead: 2,
    kicker: 1,
    status: { column: 4, hidden: true },
    notes: [],
    foot: [4, 3],
  },
  'Id|Control considered|Why it was declined|What covers the threat': {
    noun: 'declined controls',
    lead: 1,
    notes: [
      ['Declined because', 2],
      ['Covered by', 3],
    ],
  },
};

const tones: Readonly<Record<string, string>> = {
  Enforced: 'safe',
  Yes: 'safe',
  'Detected and reported': 'accent',
  Partly: 'accent',
  'Controlled by': 'safe',
  'Accepted as': 'accent',
};

// Why: A treatment cell reads "Controlled by" and then its links, so its tone is found by how the cell starts.
function toneOf(value: string): string {
  return Object.entries(tones).find(([start]) => value.startsWith(start))?.[1] ?? 'neutral';
}

export interface EntryRow {
  html: readonly string[];
  text: readonly string[];
}

function head(shape: Shape, { html, text }: EntryRow): { tone: string; markup: string } {
  const kicker = shape.kicker === undefined ? '' : `<span class="entry-kicker">${html[shape.kicker] ?? ''}</span>`;
  const id = `<span class="entry-id">${html[0] ?? ''}</span>`;
  if (shape.status === undefined) {
    return { tone: 'none', markup: `${id}${kicker}` };
  }
  const value = (text[shape.status.column] ?? '').trim();
  const label = shape.status.labels?.[value] ?? value;
  const status = shape.status.hidden === true || label === '' ? '' : `<span class="entry-status">${label}</span>`;
  return { tone: toneOf(value), markup: `${id}${kicker}${status}` };
}

function notes(shape: Shape, { html, text }: EntryRow): string {
  const rows = shape.notes
    .filter(([, column]) => (text[column] ?? '').trim() !== '')
    .map(([label, column]) => `<div class="entry-note"><dt>${label}</dt><dd>${html[column] ?? ''}</dd></div>`);
  return rows.length === 0 ? '' : `<dl class="entry-notes">${rows.join('')}</dl>`;
}

function links(shape: Shape, { html }: EntryRow): string {
  if (shape.links === undefined) {
    return '';
  }
  const linked = html[shape.links.column] ?? '';
  const count = linked.split('<a ').length - 1;
  const noun = `${shape.links.noun}${count === 1 ? '' : 's'}`;
  return count === 0
    ? ''
    : `<details class="entry-links"><summary>${count} ${noun}</summary><p>${linked}</p></details>`;
}

function foot(shape: Shape, { html }: EntryRow): string {
  const cells = (shape.foot ?? []).map((column) => html[column] ?? '').filter((cell) => cell !== '');
  return cells.length === 0 ? '' : `<p class="entry-foot">${cells.join(' · ')}</p>`;
}

export function renderEntries(header: readonly string[], rows: readonly EntryRow[]): string | undefined {
  const shape = shapes[header.join('|')];
  if (shape === undefined) {
    return undefined;
  }
  const entries = rows.map((row) => {
    const { tone, markup } = head(shape, row);
    const lead = `<p class="entry-lead">${row.html[shape.lead] ?? ''}</p>`;
    return `<li class="entry" data-tone="${tone}"><div class="entry-head">${markup}</div>${lead}${notes(shape, row)}${links(shape, row)}${foot(shape, row)}</li>`;
  });
  return `<p class="entries-count">${rows.length} ${shape.noun}</p><ul class="entries" role="list">${entries.join('')}</ul>\n`;
}

interface Card {
  lead: string;
  folded: readonly string[];
  status: (fields: ReadonlyMap<string, { html: string; text: string }>) => { tone: string; label: string } | undefined;
}

// Does:  Reads a control's proof line into the card's status: the case count of a recorded run, or how else it was shown.
function proofStatus(proof: string): { tone: string; label: string } {
  const count = /(\d+ of \d+ cases?) passed/.exec(proof)?.[1];
  if (count !== undefined) {
    return { tone: 'safe', label: `Proven · ${count}` };
  }
  if (proof.startsWith('No repeatable script')) {
    return { tone: 'accent', label: 'Shown once' };
  }
  return { tone: 'safe', label: 'Proven' };
}

const cards: Readonly<Record<string, Card>> = {
  CTL: {
    lead: 'What fail2zig does',
    folded: ['What you see', 'Limits', 'Not shown', 'Proven by', 'Stops', 'Trade', 'Where'],
    status: (fields) => {
      const proof = fields.get('Proven by');
      return proof === undefined ? undefined : proofStatus(proof.text);
    },
  },
  RSK: {
    lead: 'In short',
    folded: ['What can happen', 'Why it is accepted', 'What you can do', 'Reopens when', 'Threats'],
    status: () => ({ tone: 'accent', label: '' }),
  },
};

// Does:  Says whether a heading names a register entry whose field table is drawn as a card.
export function isCardHeading(label: string): boolean {
  return /^[A-Z]{3}-\d+$/.test(label) && cards[label.slice(0, 3)] !== undefined;
}

// Does:  Draws one entry's field table as a card: id, status and its lead line, with the other fields folded under Details.
export function renderCard(anchor: string, label: string, rows: readonly EntryRow[]): string | undefined {
  const card = cards[label.slice(0, 3)];
  const fields = new Map(
    rows.map(({ html, text }) => [(text[0] ?? '').trim(), { html: html[1] ?? '', text: text[1] ?? '' }]),
  );
  const lead = card === undefined ? undefined : fields.get(card.lead);
  const status = card?.status(fields);
  if (card === undefined || lead === undefined || status === undefined) {
    return undefined;
  }
  const badge = status.label === '' ? '' : `<span class="entry-status">${status.label}</span>`;
  const details = card.folded
    .filter((name) => fields.has(name))
    .map((name) => `<div class="entry-note"><dt>${name}</dt><dd>${fields.get(name)?.html ?? ''}</dd></div>`)
    .join('');
  return `<article class="entry" data-tone="${status.tone}"><div class="entry-head"><span class="entry-id" id="${anchor}">${label}</span>${badge}</div><p class="entry-lead">${lead.html}</p><details class="entry-links"><summary>Details</summary><dl class="entry-notes">${details}</dl></details></article>\n`;
}

// Does:  Wraps each run of cards in one grid, since Markdown renders every card on its own.
export function groupCards(html: string): string {
  return html.replace(
    /(?:<article class="entry"(?:(?!<\/article>)[\s\S])*<\/article>\n)+/g,
    (run) => `<div class="entries">${run}</div>\n`,
  );
}
