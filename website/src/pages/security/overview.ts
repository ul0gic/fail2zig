// Does:  Writes the Security overview: what the threat model covers with its live counts, how it was assessed and how to report.
// Holds: Every statement repeats the threat model or the security policy, and every number is counted from the published pages.

import { html, nothing } from '@lightstart/light/html/core';
import type { ModelCounts } from '../../build/security-model.ts';
import { site } from '../../site.ts';

const sections = [
  { id: 'what-the-model-covers', label: 'What the model covers' },
  { id: 'how-it-was-assessed', label: 'How it was assessed' },
  { id: 'report-a-vulnerability', label: 'Report a vulnerability' },
] as const;

function heading(index: number) {
  const entry = sections[index];
  if (entry === undefined) {
    throw new Error(`The Security overview has no heading ${index}`);
  }
  return html`<h2 id=${entry.id}><a class="docs-heading-link" href=${`#${entry.id}`}>${entry.label}</a></h2>`;
}

const assessed = [
  {
    label: 'Built from the source',
    text: 'The maintainers built the model from the code and checked every trust boundary against STRIDE. Each threat is controlled, accepted as a risk, or outside what fail2zig promises.',
    link: undefined,
  },
  {
    label: 'Proven by script',
    text: 'Most controls have a Ruby proof that runs against an installed fail2zig: first the accepted case, then the attacks the control must refuse. The control register lists each script with the number of cases that passed, and says which controls are shown another way.',
    link: undefined,
  },
  {
    label: 'Run it yourself',
    text: 'The proof scripts are in the public repository. Run the proof for one control, or all of them, as root on a disposable machine with fail2zig installed.',
    link: { href: `${site.repository}/tree/main/tests/proofs`, label: 'Proof scripts and setup' },
  },
] as const;

export function overviewArticle(counts: ModelCounts) {
  const pages = [
    {
      href: '/security/threat-model/',
      count: counts.boundaries,
      unit: 'trust boundaries',
      label: 'Threat model',
      text: 'Scope, assets, adversaries and where untrusted input reaches fail2zig.',
    },
    {
      href: '/security/guarantees/',
      count: counts.guarantees,
      unit: 'guarantees',
      label: 'Guarantees',
      text: 'What fail2zig promises, what it does not, and what it assumes about your host.',
    },
    {
      href: '/security/threats/',
      count: counts.threats,
      unit: 'threats',
      label: 'Threats',
      text: 'Every threat at each boundary, by STRIDE category, with its treatment.',
    },
    {
      href: '/security/controls/',
      count: counts.controls,
      unit: 'controls',
      label: 'Controls',
      text: 'What each control does, what you see when it acts, its proof and its limits.',
    },
    {
      href: '/security/risks/',
      count: counts.risks,
      unit: 'accepted risks',
      label: 'Accepted risks',
      text: 'What is left open on purpose, and what would reopen each decision.',
    },
  ];

  return html`
    <p class="security-lede">
      fail2zig changes your firewall based on text an attacker can write. These pages list what it promises, where
      untrusted input reaches it and the threats at each of those points. Each control lists the evidence that it
      works.
    </p>
    ${heading(0)}
    <ul class="security-cards" role="list">
      ${pages.map(
        (page) => html`
          <li>
            <a class="security-card" href=${page.href}>
              <span class="security-count">${page.count} <span>${page.unit}</span></span>
              <span class="security-card-label">${page.label}</span>
              <span class="security-card-text">${page.text}</span>
            </a>
          </li>
        `,
      )}
    </ul>
    <section class="security-split">
      ${heading(1)}
      <dl class="security-points">
        ${assessed.map((point) => html`<div><dt>${point.label}</dt><dd>${point.text}${point.link === undefined ? nothing : html` <a class="text-link" href=${point.link.href}>${point.link.label} <span aria-hidden="true">↗</span></a>`}</dd></div>`)}
      </dl>
    </section>
    <section class="security-split">
      ${heading(2)}
      <div>
        <p>
          Report a vulnerability through GitHub's private security advisory form, which only the maintainers can read.
          Do not open a public issue for a vulnerability.
        </p>
        <ul>
          <li>Acknowledgement within 48 hours of a valid report.</li>
          <li>An initial assessment, best-effort within 14 days: severity, affected versions and whether a fix path is clear.</li>
          <li>A fix before public disclosure for high-severity issues, or a coordinated 90-day timeline agreed with you.</li>
          <li>Credit in the advisory and the release notes, unless you ask otherwise.</li>
          <li>No legal action against anyone reporting in good faith within the policy's scope.</li>
        </ul>
        <div class="cta-actions">
          <a class="btn btn-primary" href=${`${site.repository}/security/advisories/new`}>Report privately <span aria-hidden="true">↗</span></a>
          <a class="btn" href="/security/policy/">Read the security policy</a>
        </div>
      </div>
    </section>
  `;
}
