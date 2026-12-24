// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (c) 2026 fail2zig maintainers
// Does:  Lists the published documentation by topic along with the security, changelog and legal pages.
// Holds: Only listed files become pages, and links to other repository files point to GitHub.

import type { DocDefinition, DocTopic } from '../pages/docs/model.ts';
import { supportedReleases } from './changelog.ts';

const groups = [
  [
    'Install it',
    [
      ['README', 'Overview'],
      ['operations/installation', 'Installation and upgrades'],
      ['guides/example-jail-config', 'Example jail configuration'],
      ['guides/container-hosts', 'Docker and Podman ports'],
      ['guides/migration-from-fail2ban', 'Migrating from fail2ban'],
      ['operations/command-migration', 'Command equivalents'],
      ['operations/migration-continuity', 'Migration continuity'],
      ['guides/upgrading', 'Upgrading'],
      ['guides/verifying-zero-dependencies', 'Verifying a release'],
    ],
  ],
  [
    'Operate it',
    [
      ['reference/cli-fail2zig-client', 'Administration commands'],
      ['reference/cli-fail2zig', 'Daemon and offline commands'],
      ['reference/config', 'Configuration reference'],
      ['reference/api', 'Monitoring API'],
      ['reference/filters', 'Filters'],
      ['reference/custom-rules', 'Custom rule files'],
      ['guides/log-lifecycle', 'Log file lifecycle'],
      ['guides/portsentry', 'PortSentry scan detection'],
      ['guides/troubleshooting', 'Troubleshooting'],
      ['guides/faq', 'Questions'],
      ['operations/support-bundle', 'Support bundle'],
    ],
  ],
  [
    'Understand it',
    [
      ['architecture', 'Runtime architecture'],
      ['architecture/trusted-computing-base', 'Trusted computing base'],
      ['architecture/log-watching', 'Log watching'],
      ['architecture/parser-engine', 'Parser engine'],
      ['architecture/netlink-interop', 'Firewall enforcement'],
      ['architecture/memory-model', 'Memory model'],
      ['architecture/zero-dependencies', 'Runtime dependencies'],
    ],
  ],
] as const;

const security = [
  ['docs/security/threat-model.md', 'threat-model', 'Threat model'],
  ['docs/security/guarantees.md', 'guarantees', 'Guarantees'],
  ['docs/security/threats.md', 'threats', 'Threats'],
  ['docs/security/control-register.md', 'controls', 'Controls'],
  ['docs/security/risks.md', 'risks', 'Accepted risks'],
  ['SECURITY.md', 'policy', 'Security policy'],
] as const;

// Why: These files open with a heading on GitHub or are generated, so their one-line description is kept here.
const descriptions: Readonly<Record<string, string>> = {
  'docs/README.md':
    'Where to start: installing, migrating from fail2ban, daily operation, the reference pages and how fail2zig works.',
  'docs/operations/installation.md':
    'Install with the installer or by hand, use a custom state directory, upgrade existing state, rotate the log and uninstall.',
  'docs/operations/command-migration.md':
    'The fail2ban-client commands used in scripts and runbooks, each with its fail2zig command, exit class and JSON output.',
  'docs/operations/migration-continuity.md':
    'What carries over when you upgrade fail2zig or move from fail2ban, what does not, and where each log is read from afterwards.',
  'docs/operations/support-bundle.md':
    'What fail2zig support-bundle collects, what it redacts and what to check before attaching it to a GitHub issue.',
  'docs/architecture.md':
    'How the daemon works: sources and detection, stored state, firewall enforcement, administration, privileges and resource limits.',
  'docs/security/threat-model.md':
    'What fail2zig protects, who might attack it, where untrusted input reaches it and how many threats sit at each point.',
  'docs/security/guarantees.md':
    'What fail2zig promises, what it does not promise and what the deployment must provide.',
  'docs/security/threats.md':
    'Every threat in the threat model, grouped by trust boundary, with the control that answers it or the risk that accepts it.',
  'docs/security/control-register.md':
    'Every control: what fail2zig does, the proof script that shows it and the number of cases that passed.',
  'docs/security/risks.md':
    'The risks left open on purpose: why each is accepted, what you can do and what would reopen it. Also the declined controls.',
  'SECURITY.md':
    'How to report a vulnerability privately, what to include, what the maintainers commit to and what is in scope.',
  'CHANGELOG.md':
    'What changed in each fail2zig release, newest first, and what each change means for someone running the daemon.',
};

const docsPagesBare: DocDefinition[] = groups.flatMap(([group, entries]) =>
  entries.map(([path, label]) => ({
    source: `docs/${path}.md`,
    url: path === 'README' ? '/docs/' : `/docs/${path}/`,
    label,
    group,
    section: 'docs' as const,
  })),
);

const securityPagesBare: DocDefinition[] = security.map(([source, path, label]) => ({
  source,
  url: `/security/${path}/`,
  label,
  group: 'Security',
  section: 'security' as const,
}));

const standalonePagesBare: DocDefinition[] = [
  {
    source: 'CHANGELOG.md',
    url: '/changelog/',
    label: 'Changelog',
    group: 'Project',
    section: 'page',
    select: supportedReleases,
  },
  {
    source: 'website/src/pages/legal/privacy.md',
    url: '/privacy/',
    label: 'Privacy',
    group: 'Project',
    section: 'page',
  },
  { source: 'website/src/pages/legal/terms.md', url: '/terms/', label: 'Terms', group: 'Project', section: 'page' },
];

function described(pages: DocDefinition[]): DocDefinition[] {
  return pages.map((page) => {
    const description = descriptions[page.source];
    return description === undefined ? page : { ...page, description };
  });
}

const docsPages = described(docsPagesBare);
const securityPages = described(securityPagesBare);

export const docDefinitions: DocDefinition[] = [...docsPages, ...securityPages, ...described(standalonePagesBare)];

export const securityOverviewUrl = '/security/';

export const securityTabs: DocTopic[] = [
  { url: securityOverviewUrl, label: 'Overview', group: 'Security' },
  ...securityPages,
];

// Why: The threat model is published once, under Security; the docs list it where readers of the architecture look for it.
export const docsTopics: DocTopic[] = docsPages.flatMap((page) =>
  page.source === 'docs/architecture.md'
    ? [page, { url: '/security/threat-model/', label: 'Threat model', group: page.group }]
    : [page],
);
