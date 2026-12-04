// Does:  Holds the site's public identity and the product version it describes, for build-time pages, metadata and crawler files.
// Holds: The version is read from the product's own manifest at build time, so the site never names a release by hand.

import { readFileSync } from 'node:fs';

export const site = {
  origin: 'https://fail2zig.com',
  name: 'fail2zig',
  description:
    'A fail2ban replacement for Linux. One static executable, durable SQLite state, bounded native processing and verified firewall enforcement.',
  repository: 'https://github.com/ul0gic/fail2zig',
  language: 'en',
} as const;

const manifest = readFileSync(new URL('../../build.zig.zon', import.meta.url), 'utf8');
const declared = /^\s*\.version\s*=\s*"([^"]+)"/m.exec(manifest)?.[1];
if (declared === undefined) {
  throw new Error('build.zig.zon declares no version');
}

// Why: Releases are published when a plain version merges to main, so a suffixed version is not released yet.
export const version = { number: declared, released: !declared.includes('-') } as const;

export const releaseUrl = version.released
  ? `${site.repository}/releases/tag/v${version.number}`
  : `${site.repository}/releases`;

export function publicUrl(path: string): string {
  return new URL(path, site.origin).href;
}
