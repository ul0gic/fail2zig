import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { docsNavigation } from '@/lib/docs-navigation';
import { ENGINE_VERSION, ENGINE_RELEASE_DATE, ENGINE_RELEASE_URL, MINIMUM_SUPPORTED_VERSION } from '@/lib/version';
import { DOCS_GITHUB } from '@/lib/docs-source';

export const GET: APIRoute = async () => {
  const docs = await getCollection('docs');
  const revision = docs.at(0)?.data.revision;
  const directory = docsNavigation(docs)
    .map(
      (section) =>
        `## ${section.label}\n\n${section.items.map((item) => `- [${item.title}](https://fail2zig.com${item.href})`).join('\n')}`,
    )
    .join('\n\n');
  return new Response(
    `# fail2zig

> Log-based intrusion prevention for Linux. One static executable combines the daemon, administration, rule testing and migration.

- Current release: v${ENGINE_VERSION} (${ENGINE_RELEASE_DATE})
- [Release](${ENGINE_RELEASE_URL})
- Minimum supported release: v${MINIMUM_SUPPORTED_VERSION}
- [Repository](${DOCS_GITHUB})
- License: AGPL-3.0-or-later

## Documentation source

The website renders Markdown from the engine repository. This build uses revision ${revision ?? 'unknown'}.
Use the linked references for commands, defaults, security limits and upgrade procedures.
Every documentation page links to its exact source revision and offers the original Markdown.

${directory}

## Product and security

- [Features](https://fail2zig.com/features/)
- [Integrations](https://fail2zig.com/integrations/)
- [Why fail2zig](https://fail2zig.com/why/)
- [STRIDE threat model](https://fail2zig.com/threat-model/)
- [Private vulnerability reporting](${DOCS_GITHUB}/security/advisories/new)
`,
    { headers: { 'Content-Type': 'text/plain; charset=utf-8' } },
  );
};
