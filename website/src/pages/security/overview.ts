// Does:  Writes the Security overview: what the threat model covers with its live counts, how it was assessed and how to report.
// Holds: Every statement repeats the threat model or the security policy, and every number is counted from the published pages.

import { html } from '@lightstart/light/html/core';
import type { ModelCounts } from '../../build/security-model.ts';
import { site } from '../../site.ts';
import type { DocHeading } from '../docs/model.ts';

export const overviewHeadings: DocHeading[] = [
  { id: 'what-the-model-covers', label: 'What the model covers', depth: 2 },
  { id: 'how-it-was-assessed', label: 'How it was assessed', depth: 2 },
  { id: 'report-a-vulnerability', label: 'Report a vulnerability', depth: 2 },
];

function heading(index: number) {
  const entry = overviewHeadings[index];
  if (entry === undefined) {
    throw new Error(`The Security overview has no heading ${index}`);
  }
  return html`<h2 id=${entry.id}><a class="docs-heading-link" href=${`#${entry.id}`}>${entry.label}</a></h2>`;
}

export function overviewArticle(counts: ModelCounts) {
  const pages = [
    {
      href: '/security/threat-model/',
      count: counts.boundaries,
      unit: 'trust boundaries',
      label: 'Threat model',
      text: 'Scope, assets, adversaries and the boundaries where untrusted input reaches fail2zig.',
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
      fail2zig changes your firewall based on text an attacker can write. These pages set out what it promises, where
      untrusted input reaches it, what can go wrong there, what stands against each threat and how each control was
      shown to work.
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
    ${heading(1)}
    <p>
      The maintainers built the model from the source and walked STRIDE over every trust boundary. Each threat is
      controlled, accepted as a risk, or outside a stated limit of what fail2zig promises.
    </p>
    <p>
      Each control names its proof: a script that runs against an installed fail2zig on a disposable Debian 13 host,
      first the accepted case, then the attacks the control must refuse. A proof shows the cases it runs, on the day it
      ran.
    </p>
    <p>
      This is the maintainers' own assessment, not a third-party audit, and it claims no certification. Where the model
      and the code disagree, the code is right and the model has a bug; please report it.
    </p>
    ${heading(2)}
    <p>
      Report a vulnerability through GitHub's private security advisory form, which only the maintainers can read. Do
      not open a public issue for a vulnerability.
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
  `;
}
