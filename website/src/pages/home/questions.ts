// Does:  Answers the questions an operator asks before replacing fail2ban, each answer limited to documented behavior.
// Holds: Every answer reads in full without script; the questions are native disclosure elements.

import { html, nothing } from '@lightstart/light/html/core';

export const questionEntries = [
  {
    question: 'Is it a drop-in replacement for fail2ban?',
    answer:
      'No. fail2zig has its own filters and TOML configuration. The migration tools read your fail2ban jails, report what converts, and transfer supported ban state and history. Custom regular expressions need rewriting as native rules; custom shell actions are not supported.',
    link: { href: '/docs/guides/migration-from-fail2ban/', label: 'Migration guide' },
  },
  {
    question: 'Can I try it beside fail2ban first?',
    answer:
      'Yes. With enforce = false a jail logs what it would ban without touching the firewall. Run it with its own state while fail2ban keeps protecting the host, and compare what each one bans. Give it long enough to see your usual traffic.',
    link: { href: '/docs/reference/config/#enforce', label: 'The enforce setting' },
  },
  {
    question: 'Does it make network connections?',
    answer:
      'Not by default: no update checks and no telemetry. The only traffic it starts is DNS, and only when you set dns_server for custom rules that look up host names.',
    link: { href: '/docs/reference/config/#dns-and-timezone-data', label: 'DNS settings' },
  },
  {
    question: 'What happens during a large attack?',
    answer:
      'When the tracking pool fills, a new partial failure count replaces the oldest one. If all 16,384 temporary ban slots are in use, a jail that needs one keeps its place in the log and retries. At startup fail2zig checks its planned memory use. SQLite has a separate heap limit. Neither check caps total process memory or the memory the kernel uses for firewall rules.',
    link: { href: '/docs/architecture/memory-model/', label: 'Memory model' },
  },
  {
    question: 'Which systems does it run on?',
    answer:
      'Releases are static executables for x86_64 and AArch64 Linux. We test on Debian 13 x86_64. The AArch64 build is not run before release.',
    link: { href: '/docs/operations/installation/', label: 'Installation and release targets' },
  },
  {
    question: 'Why Zig?',
    answer:
      'Zig lets us call embedded SQLite through its C ABI and build Netlink messages for nftables in buffers we own. Releases link musl statically. Journal input uses journalctl, and the iptables and ipset backends use the corresponding host tools.',
    link: undefined,
  },
] as const;

export function questions() {
  return html`
    <section class="section" aria-labelledby="questions-title">
      <div class="wrap">
        <div class="section-head">
          <p class="eyebrow"><span class="eyebrow-dot" aria-hidden="true"></span>Questions</p>
          <h2 id="questions-title">Before you switch.</h2>
        </div>
        <div class="questions">
          ${questionEntries.map(
            ({ question, answer, link }) => html`
              <details class="question">
                <summary><span>${question}</span><span class="question-mark" aria-hidden="true">+</span></summary>
                <div class="answer">
                  <p>${answer}</p>
                  ${link === undefined ? nothing : html`<a class="text-link" href=${link.href}>${link.label} <span aria-hidden="true">→</span></a>`}
                </div>
              </details>
            `,
          )}
        </div>
      </div>
    </section>
  `;
}
