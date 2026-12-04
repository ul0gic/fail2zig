# fail2zig.com

The product site and its documentation, built as static files with Vite and Lightstart and served as Cloudflare Workers Static Assets.

## Stack

- **Vite 8**, multi-page: one folder per page under `src/pages/<name>/` with an `index.html` template, a `page.ts` render and a `main.ts` browser entry.
- **Lightstart** (`@lightstart/light`) renders every page to plain HTML at build time. It comes from the `ul0gic/lightstart` fork, pinned to a commit on its `dist/light` branch; a new version reaches the site only when the pin moves.
- **No client framework.** Browser scripts only add behavior to markup that already reads complete.
- **Plain CSS** in `src/design-system/`: `tokens.css` holds every color, size, space and radius; `styles.css` imports one file per part.
- **Self-hosted fonts**: IBM Plex Sans and JetBrains Mono in `public/fonts/`, under the SIL Open Font License (licence files beside them).
- **TypeScript 7**, strict, checked with `tsc -b`.
- **Biome** for lint and format, **knip** for unused files, exports and dependencies.
- **Node 26 via nvm** (`.nvmrc`), **pnpm 12**.

The product version comes from `build.zig.zon` at build time; the site never names a release by hand.

## Commands

From `website/`, after `nvm use`:

```bash
pnpm install          # install dependencies
pnpm run dev          # development server
pnpm run check        # TypeScript
pnpm run lint         # Biome lint and format check, warnings fail
pnpm run fix          # Biome safe fixes and formatting
pnpm run knip         # unused files, exports and dependencies
pnpm run build        # check, then build to dist/
pnpm run preview      # serve the built dist/
```

## Deploy

Cloudflare Workers Static Assets, configured in `wrangler.toml`. The custom domain is bound in the Cloudflare dashboard. The maintainer owns the deploy.

## In progress

The site is being rebuilt page by page from the earlier Astro version, which sits in `legacy/` until every page is ported and is then deleted.
