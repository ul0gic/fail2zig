// Does:  Shows what follows a ban: the fixed strike ladder, one address looked up, and the activity tables.
// Holds: Each terminal block is client output copied from the administration reference, character for character.

import { html } from '@lightstart/light/html/core';

const ladder = [
  { term: '1 hour', note: 'The first ban.' },
  { term: '1 day', note: 'The second, if the address returns within 30 days of the first ending.' },
  { term: '7 days', note: 'The third, and the longest a temporary ban runs.' },
  { term: 'Permanent', note: 'The fourth if a standing slot is available. Otherwise, another 7 days.' },
] as const;

// Why: 203.0.113.0/24 is reserved for documentation (RFC 5737, section 3), so the example names no real host.
const lookup = `203.0.113.7 is ACTIVE: banned for 59m 59s more. Strikes: 1.

Placement 1 of 1: active
  Placed by:  jail sshd
  Entry:      203.0.113.7
  Placed:     2026-12-08 22:50:22 UTC
  Confirmed:  2026-12-08 22:50:22 UTC in the kernel
  Cause:      strike 1
  Ends:       2026-12-08 23:50:22 UTC (1h term)`;

const activity = `Bans placed
WINDOW     BANS  CHANGE    RECORDS COVER
1 hour        4       -    the whole window
24 hours     21     -34    the whole window
7 days      271    -503    the whole window
30 days   4,117  -8,171    the whole window

Time from decision to kernel
WINDOW    CONFIRMED  AVERAGE  SLOWEST
1 hour            1    30 ms    30 ms
24 hours          6    22 ms    40 ms
7 days           22    79 ms   900 ms
30 days          22    79 ms   900 ms`;

function terminal(label: string, command: string, output: string, caption: string) {
  return html`
    <figure class="after-ban-figure">
      <div class="command-block">
        <div class="command-head">
          <span>${label}</span>
          <span>Example</span>
        </div>
        <pre><code><span class="command-prompt" aria-hidden="true">$ </span>${command}
${output}</code></pre>
      </div>
      <figcaption>${caption}</figcaption>
    </figure>
  `;
}

export function afterBan() {
  return html`
    <section class="section" aria-labelledby="after-ban-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>After the ban</p>
          <div>
            <h2 id="after-ban-title">An address that returns is banned for longer.</h2>
            <p class="lede">
              Ban lengths are fixed, so there is nothing to tune. Strikes are counted for an address across every jail,
              and the count lapses 30 days after its last ban ends.
            </p>
          </div>
        </div>
        <div class="after-ban">
          <div class="after-ban-row">
            <div class="after-ban-text">
              <ol class="ladder" role="list">
                ${ladder.map(
                  ({ term, note }, index) => html`
                    <li>
                      <span class="stage-number" aria-hidden="true">${String(index + 1).padStart(2, '0')}</span>
                      <span class="ladder-term">${term}</span>
                      <span>${note}</span>
                    </li>
                  `,
                )}
              </ol>
              <p>
                On Debian 13 with nftables, the idle daemon used 28,896 KiB of resident memory (RSS) with no standing
                entries and 32,036 KiB with 1,048,576. The
                <a href="/docs/architecture/#measured-cost">3.07 MiB difference</a> excludes kernel memory.
              </p>
              <a class="text-link" href="/docs/reference/cli-fail2zig-client/#active-bans-standing-bans-and-strikes">
                The strike ladder <span aria-hidden="true">→</span>
              </a>
            </div>
            ${terminal(
              'one address',
              'sudo fail2zig lookup 203.0.113.7',
              lookup,
              'lookup lists every ban that covers an address, with its strike, its deadline and whether the kernel has confirmed it. A temporary ban shows as ACTIVE and a permanent one as STANDING.',
            )}
          </div>
          <div class="after-ban-row">
            <div class="after-ban-text">
              <h3>Then it tells you what it did.</h3>
              <p>
                activity counts the bans placed in the last hour, day, week and 30 days against the span before, and
                times each one from the decision to the kernel. Every command prints JSON for scripts.
              </p>
              <p>
                A list you already keep loads with blocklist load: a file of addresses and networks becomes a named
                permanent list.
              </p>
              <a class="text-link" href="/docs/reference/cli-fail2zig-client/#ban-activity-and-export">
                Ban activity <span aria-hidden="true">→</span>
              </a>
              <a class="text-link" href="/docs/reference/cli-fail2zig-client/#blocklists">
                Blocklists <span aria-hidden="true">→</span>
              </a>
            </div>
            ${terminal(
              'the last 30 days',
              'sudo fail2zig activity',
              activity,
              'Two of the three tables activity prints. The third gives the same counts for each jail.',
            )}
          </div>
        </div>
      </div>
    </section>
  `;
}
