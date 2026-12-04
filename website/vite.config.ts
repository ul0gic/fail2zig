// Does:  Builds the static fail2zig.com site: one HTML page per page folder, rendered at build time.
// Holds: The output is static files only, served as Cloudflare static assets with no server code.

import { defineConfig } from 'vite';
import { deliveryCheck } from './src/build/delivery-check.ts';
import { docsPlugin, docsTemplate } from './src/build/docs-plugin.ts';
import { pageInputs, pagesPlugin } from './src/build/pages-plugin.ts';

export default defineConfig({
  appType: 'mpa',
  plugins: [docsPlugin(), pagesPlugin(), deliveryCheck()],
  build: {
    target: 'esnext',
    // Why: Hashed bundles get their own folder so one header rule can mark them all immutable.
    assetsDir: 'bundle',
    rolldownOptions: { input: { ...pageInputs, docs: docsTemplate } },
  },
  server: { host: true },
});
