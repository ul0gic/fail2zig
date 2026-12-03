// Does:  Configures the static Astro build of fail2zig.com, its Markdown pipeline and its integrations.
// Holds: The build is static output with no adapter or server rendering, served as Cloudflare static assets.

import { defineConfig } from 'astro/config';
import { unified } from '@astrojs/markdown-remark';
import tailwindcss from '@tailwindcss/vite';
import sitemap from '@astrojs/sitemap';
import rehypePrettyCode from 'rehype-pretty-code';
import rehypeSlug from 'rehype-slug';
import rehypeAutolinkHeadings from 'rehype-autolink-headings';
import rehypeRepoLinks, { rehypeUniqueAnchors } from './src/lib/rehype-repo-links';
import rehypeScrollableTables from './src/lib/rehype-scrollable-tables';

export default defineConfig({
  site: 'https://fail2zig.com',
  output: 'static',
  // Why: Astro v7 defaults to jsx whitespace rules, which drop the space between adjacent inline elements; true keeps v6 output.
  compressHTML: true,
  server: { host: true },
  redirects: { '/docs/guides/upgrading-to-0-4-8': '/docs/guides/upgrading/' },
  integrations: [
    {
      name: 'isolated-vite-caches',
      hooks: {
        'astro:config:setup': ({ command, updateConfig }) => {
          // Why: Checks and builds must not invalidate a running dev server's optimized imports.
          updateConfig({ vite: { cacheDir: `node_modules/.vite/astro-${command}` } });
        },
      },
    },
    sitemap(),
  ],
  markdown: {
    syntaxHighlight: false,
    // Why: Astro v7's default Sätteri processor cannot run rehype plugins, so it would drop heading anchors and code highlighting.
    processor: unified({
      rehypePlugins: [
        rehypeRepoLinks,
        rehypeScrollableTables,
        rehypeSlug,
        rehypeUniqueAnchors,
        [
          rehypeAutolinkHeadings,
          {
            behavior: 'append',
            properties: { className: ['heading-anchor'], ariaLabel: 'Link to section' },
          },
        ],
        [
          rehypePrettyCode,
          {
            theme: 'github-dark-default',
            keepBackground: false,
          },
        ],
      ],
    }),
  },
  vite: {
    plugins: [tailwindcss()],
  },
});
