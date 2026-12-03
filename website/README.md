# fail2zig.com — web

Astro 7, statically built and deployed to **Cloudflare Workers Static Assets**.
It holds the product site and its documentation pages.

## Stack

- **Astro 7.x** — `output: 'static'`, no adapter; plain files deployed to Cloudflare Workers Static Assets
- **No UI framework** — Astro templates with client scripts for navigation and documentation
- **TypeScript 6.x** — strict, no `any`, `noUncheckedIndexedAccess`; 7.x waits for `astro check` support
- **Biome** — lint and format (`biome.json`); **knip** for unused code and dependencies
- **Tailwind 4.x** — CSS-first config via `@theme inline` in `src/styles/global.css`
- **OKLCH theme tokens** — defined in `src/styles/theme.css`
- **pnpm 10+** — the only supported package manager (no npm/yarn)
- **Node v25 via nvm** — never apt/NodeSource; re-source nvm in every shell
- **Shiki** via `rehype-pretty-code` for syntax highlighting (docs/blog)
- **Self-hosted fonts** — `@fontsource/ibm-plex-sans`, `@fontsource/ibm-plex-serif`, `@fontsource/jetbrains-mono`

## Commands

Always re-source nvm before running these in a non-interactive shell:

```bash
export NVM_DIR="$HOME/.nvm"
. "$NVM_DIR/nvm.sh"
nvm use 25 > /dev/null
```

Then, from `website/`:

```bash
pnpm install          # install deps
pnpm run dev          # astro dev — http://localhost:4321
pnpm run build        # build to dist/
pnpm run preview      # preview built output
pnpm run lint         # biome: lint and format check
pnpm run fix          # biome: apply safe fixes and formatting
pnpm run knip         # unused files, exports and dependencies
pnpm run typecheck    # astro check + tsc --noEmit
pnpm run test         # documentation source checks (Node 25)
```

## Content and release checks

Preserve the existing layouts, navigation and visual system when updating copy.
Release metadata lives in `src/lib/version.ts`. Markdown examples and historical
release entries come from the engine repository. Use the imported source revision
and corresponding executable when checking commands and configuration.

The current version-neutral share card is `public/fail2zig-og-card.png`; the older
artwork and `og-template.html` are historical material, not the active social metadata.

Build output goes to `dist/`. Review internal links/anchors, documentation tables,
mobile rendering and version labels after content changes.

## Deploy target

Cloudflare Workers Static Assets — see `wrangler.toml`. Route is
`fail2zig.com/*` on zone `fail2zig.com`. Lead owns the deploy; WEB does not
push to production.

## Repository-backed documentation

The `docs` content collection imports Markdown from `ul0gic/fail2zig`, including
`docs/**/*.md`, `CHANGELOG.md` and `RELEASE_NOTES.md`. Technical content is edited
in that repository; there are no maintained copies in this website repository.
Astro resolves `main` once per content sync, then downloads every document from
that exact commit. Relative Markdown links become website routes; links to man
sources, source code and other repository files stay pinned to that commit.
The changelog uses the same renderer. Existing upgrade URLs redirect to the new guide.

`pnpm dev`, `pnpm build` and `pnpm typecheck` run the content loader. They need
GitHub access by default. A failed or incomplete fetch fails the command rather
than silently publishing stale or partial documentation. Updates on the engine
repository appear after the next website build and deployment; reading a page
never contacts GitHub. No deployment trigger is configured by this change.

For a reproducible build, set `FAIL2ZIG_DOCS_REF` to a full engine commit SHA.
Complete snapshots are cached under `node_modules/.astro/engine-docs/` (Astro’s configured cache directory); a build pinned to an
already cached SHA also works offline. Branch builds always resolve the branch
again. The rendered source link and raw Markdown endpoint identify the imported
content. `/docs/search.json` is generated from the same collection and loaded only
when a reader opens search.

Navigation labels and grouping live in `src/lib/docs-navigation.ts`. New upstream
pages are imported automatically and appear under “More documentation” until
assigned a group. Source frontmatter supplies titles, descriptions and verification
dates; pages without frontmatter use their first Markdown heading.
