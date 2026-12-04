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
      'Yes. With enforce = false a jail logs what it would ban without touching the firewall. Run it with its own state while fail2ban keeps protecting the host, and compare decisions over a representative period.',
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
      'It holds up to 65,536 live bans across all jails and never evicts one to make room. A jail that reaches the limit reports waiting (RetryCapacity) and resumes when room frees. Memory is planned at startup against native_memory_ceiling_mb, 512 MiB by default, and fail2zig refuses to start if the plan does not fit.',
    link: { href: '/docs/architecture/memory-model/', label: 'Memory model' },
  },
  {
    question: 'Which systems does it run on?',
    answer:
      'Releases are static executables for x86_64 and AArch64 Linux. Live qualification runs on Debian 13 x86_64. The AArch64 executable is cross-built and checked to be static, but never run, so it has no live kernel enforcement qualification.',
    link: { href: '/docs/operations/installation/', label: 'Installation and release targets' },
  },
  {
    question: 'Why Zig and not Rust?',
    answer:
      'Most of fail2zig’s work crosses C interfaces: netlink to the kernel and SQLite for storage. Zig speaks the C ABI natively, so the firewall code builds netlink messages from the kernel’s own struct layouts and makes the system calls itself, and the Zig build compiles SQLite’s C source and calls it directly. In Rust the same calls go through bindings marked unsafe, a build script for the C code and usually a wrapper crate. The only third-party code in the executable is SQLite.',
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
