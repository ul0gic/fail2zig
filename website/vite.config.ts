// Does:  Builds the static fail2zig.com site: one HTML page per page folder, rendered at build time.
// Holds: The output is static files only, served as Cloudflare static assets with no server code.

// Why: The manifest version must be in the environment before the plugins below load the page modules.
import './src/build/release-version.ts';
import { defineConfig } from 'vite';
import { deliveryCheck } from './src/build/delivery-check.ts';
import { docsPlugin, docsTemplate } from './src/build/docs-plugin.ts';
import { pageInputs, pagesPlugin } from './src/build/pages-plugin.ts';

export default defineConfig({
  appType: 'mpa',
  plugins: [docsPlugin(), pagesPlugin(), deliveryCheck()],
  // Why: The browser has no file system, so the version reaches client code as a literal.
  define: { 'process.env.FAIL2ZIG_VERSION': JSON.stringify(process.env.FAIL2ZIG_VERSION) },
  build: {
    target: 'esnext',
    // Why: Hashed bundles get their own folder so one header rule can mark them all immutable.
    assetsDir: 'bundle',
    rolldownOptions: { input: { ...pageInputs, docs: docsTemplate } },
  },
  server: { host: true },
});
