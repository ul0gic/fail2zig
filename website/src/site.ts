// Does:  Holds the site's public identity and the product version it describes, for build-time pages, metadata and crawler files.
// Holds: The version comes from the product's own manifest through the build, so the site never names a release by hand.

export const site = {
  origin: 'https://fail2zig.com',
  name: 'fail2zig',
  description:
    'fail2zig reads your Linux service logs and bans addresses that keep failing. One static executable, with every ban confirmed in the kernel and kept on record.',
  repository: 'https://github.com/ul0gic/fail2zig',
  language: 'en',
} as const;

// Why: The build sets it from build.zig.zon before pages load, and Vite writes it into the browser bundle as a literal.
const declared = process.env.FAIL2ZIG_VERSION;
if (declared === undefined) {
  throw new Error('FAIL2ZIG_VERSION is unset; the build reads it from build.zig.zon');
}

// Why: Releases are published when a plain version merges to main, so a suffixed version is not released yet.
export const version = { number: declared, released: !declared.includes('-') } as const;

export const releaseUrl = version.released
  ? `${site.repository}/releases/tag/v${version.number}`
  : `${site.repository}/releases`;

export function publicUrl(path: string): string {
  return new URL(path, site.origin).href;
}
