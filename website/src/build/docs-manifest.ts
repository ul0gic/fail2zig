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

const docsPages: DocDefinition[] = groups.flatMap(([group, entries]) =>
  entries.map(([path, label]) => ({
    source: `docs/${path}.md`,
    url: path === 'README' ? '/docs/' : `/docs/${path}/`,
    label,
    group,
    section: 'docs' as const,
  })),
);

const securityPages: DocDefinition[] = security.map(([source, path, label]) => ({
  source,
  url: `/security/${path}/`,
  label,
  group: 'Security',
  section: 'security' as const,
}));

const standalonePages: DocDefinition[] = [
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

export const docDefinitions: DocDefinition[] = [...docsPages, ...securityPages, ...standalonePages];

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
