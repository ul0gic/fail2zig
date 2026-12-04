// Does:  Reads the product version from build.zig.zon into the build's environment before any page module loads.
// Holds: The version comes only from the product manifest; a manifest without one stops the build.

import { readFileSync } from 'node:fs';

const manifest = readFileSync(new URL('../../../build.zig.zon', import.meta.url), 'utf8');
const declared = /^\s*\.version\s*=\s*"([^"]+)"/m.exec(manifest)?.[1];
if (declared === undefined) {
  throw new Error('build.zig.zon declares no version');
}

process.env.FAIL2ZIG_VERSION = declared;
