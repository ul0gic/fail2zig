// Does:  Shows one SSH ban end to end: three failed logins in the journal, then the confirmed ban as fail2zig list prints it.
// Holds: The list output matches the client's table and stacked formats character for character.

import { html } from '@lightstart/light/html/core';

// Why: 203.0.113.0/24 is reserved for documentation (RFC 5737, section 3), so the example names no real host.
const address = '203.0.113.7';

// Why: The sshd jail in the shipped example configuration bans after 3 failures within 10m, for 1h.
const maxretry = 3;

const failures = [
  { time: '12:04:01', port: 51022 },
  { time: '12:04:03', port: 51024 },
  { time: '12:04:05', port: 51030 },
] as const;

// Why: Column widths follow the client: the widest of header and value, plus one space; 59m 58s is two seconds after the ban.
const table = {
  columns: 'IP ADDRESS  JAIL ORIGIN    STRIKE TIME LEFT CONFIRMATION',
  rule: '-'.repeat(57),
  row: `${address} sshd detection 1      59m 58s   `,
} as const;

const stacked = [
  `IP ADDRESS: ${address}`,
  'JAIL:       sshd',
  'ORIGIN:     detection',
  'STRIKE:     1',
  'TIME LEFT:  59m 58s',
] as const;

export function banTrace() {
  const confirmed = html`<span class="trace-confirmed">confirmed</span>`;
  const command = html`<span class="trace-command"><span class="command-prompt" aria-hidden="true">$ </span>sudo fail2zig list</span>`;
  const wide = html`<span class="trace-output trace-table"><span class="trace-columns">${table.columns}</span><span>${table.rule}</span><span class="trace-row">${table.row}${confirmed}</span></span>`;
  const narrow = html`<span class="trace-output trace-stacked trace-row">${stacked.map((line) => html`<span>${line}</span>`)}<span>CONFIRMATION: ${confirmed}</span></span>`;
  return html`
    <figure class="trace">
      <div class="command-block">
        <div class="command-head">
          <span>sshd jail · journald</span>
          <span>Example</span>
        </div>
        <ol class="trace-log" role="list" aria-label="Three failed SSH logins">
          ${failures.map(
            ({ time, port }, index) => html`
              <li>
                <span class="trace-time">${time}</span>
                <span class="trace-line">Failed password for root from ${address} port ${port} ssh2</span>
                <span class="trace-count" aria-hidden="true">${index + 1}/${maxretry}</span>
              </li>
            `,
          )}
        </ol>
        <pre class="trace-terminal"><code>${command}${wide}${narrow}</code></pre>
      </div>
      <figcaption>
        fail2zig saves the ban in SQLite before changing the firewall. If it restarts before this ban expires, it
        checks whether the kernel still holds it.
      </figcaption>
    </figure>
  `;
}
