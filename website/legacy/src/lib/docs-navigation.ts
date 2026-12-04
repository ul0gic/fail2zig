import type { CollectionEntry } from 'astro:content';
import { docUrl } from './docs-source';

export type DocEntry = CollectionEntry<'docs'>;
const groups = [
  {
    label: 'Get started',
    ids: [
      'operations/installation',
      'guides/example-jail-config',
      'guides/migration-from-fail2ban',
      'guides/upgrading',
      'guides/verifying-zero-dependencies',
      'guides/troubleshooting',
      'guides/faq',
    ],
  },
  {
    label: 'Operate',
    ids: [
      'reference/cli-fail2zig-client',
      'reference/cli-fail2zig',
      'reference/api',
      'guides/log-lifecycle',
      'guides/portsentry',
      'operations/support-bundle',
      'operations/command-migration',
      'operations/migration-continuity',
    ],
  },
  { label: 'Configure', ids: ['reference/config', 'reference/filters', 'reference/custom-rules'] },
  {
    label: 'Understand',
    ids: [
      'architecture',
      'architecture/log-watching',
      'architecture/parser-engine',
      'architecture/netlink-interop',
      'architecture/memory-model',
      'architecture/zero-dependencies',
      'architecture/trusted-computing-base',
      'security/threat-model',
    ],
  },
  { label: 'Project', ids: ['overview', 'release-notes', 'changelog'] },
];
const labels = new Map([
  ['operations/installation', 'Installation'],
  ['guides/example-jail-config', 'Your first jail'],
  ['guides/migration-from-fail2ban', 'Migrate from fail2ban'],
  ['guides/upgrading', 'Upgrade and rollback'],
  ['guides/verifying-zero-dependencies', 'Verify a release'],
  ['guides/troubleshooting', 'Troubleshooting'],
  ['guides/faq', 'FAQ'],
  ['reference/cli-fail2zig-client', 'Administration'],
  ['reference/cli-fail2zig', 'Daemon and offline commands'],
  ['reference/api', 'Monitoring API'],
  ['operations/command-migration', 'Command equivalents'],
  ['operations/migration-continuity', 'Migration continuity'],
  ['reference/config', 'Configuration'],
  ['reference/filters', 'Built-in filters'],
  ['reference/custom-rules', 'Custom rules'],
  ['architecture/memory-model', 'Memory and storage limits'],
  ['architecture/netlink-interop', 'Firewall enforcement'],
  ['architecture/trusted-computing-base', 'Trusted computing base'],
  ['overview', 'Documentation index'],
  ['release-notes', 'Release notes'],
  ['changelog', 'Changelog'],
]);

export function docsNavigation(docs: DocEntry[]) {
  const byId = new Map(docs.map((doc) => [doc.id, doc]));
  const used = new Set<string>();
  const sections = groups.map((group) => ({
    label: group.label,
    items: group.ids.flatMap((id) => {
      const entry = byId.get(id);
      if (!entry) return [];
      used.add(id);
      return [
        {
          id,
          title: labels.get(id) ?? entry.data.title,
          description: entry.data.description,
          href: docUrl(id),
        },
      ];
    }),
  }));
  const remaining = docs.filter((doc) => !used.has(doc.id)).sort((a, b) => a.data.title.localeCompare(b.data.title));
  if (remaining.length)
    sections.push({
      label: 'More documentation',
      items: remaining.map((doc) => ({
        id: doc.id,
        title: doc.data.title,
        description: doc.data.description,
        href: docUrl(doc.id),
      })),
    });
  return sections;
}
