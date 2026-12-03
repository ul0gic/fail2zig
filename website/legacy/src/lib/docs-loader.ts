import type { Loader } from 'astro/loaders';
import { parseFrontmatter } from '@astrojs/markdown-remark';
import { z } from 'astro/zod';
import { readFile, mkdir, writeFile } from 'node:fs/promises';
import { DOCS_REPOSITORY, DOCS_BRANCH, sourceId } from './docs-source';

const treeSchema = z.object({
  sha: z.string().regex(/^[a-f\d]{40}$/),
  truncated: z.boolean(),
  tree: z.array(z.object({ path: z.string(), type: z.string() })),
});
const snapshotSchema = z.object({
  revision: z.string().regex(/^[a-f\d]{40}$/),
  documents: z.array(z.object({ path: z.string(), markdown: z.string() })),
});
const frontmatterSchema = z.object({
  title: z.string().optional(),
  description: z.string().optional(),
  sidebar_position: z.number().optional(),
  category: z.string().optional(),
  last_verified: z.union([z.string(), z.date()]).optional(),
});

async function download(url: string): Promise<string> {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(20_000),
    headers: { 'User-Agent': 'fail2zig-web-docs' },
  });
  if (!response.ok) throw new Error(`Docs source request failed (${String(response.status)}): ${url}`);
  return response.text();
}

export function githubDocs(): Loader {
  return {
    name: 'fail2zig-github-docs',
    async load(context) {
      const { store, config, logger } = context;
      const ref = process.env.FAIL2ZIG_DOCS_REF ?? DOCS_BRANCH;
      const cacheDir = new URL('./engine-docs/', config.cacheDir);
      let snapshot: z.infer<typeof snapshotSchema> | undefined;
      // A commit-pinned build can reuse a complete snapshot offline. Branch builds always resolve upstream.
      if (/^[a-f\d]{40}$/.test(ref)) {
        try {
          // The only variable filename is a validated 40-character hexadecimal commit SHA.
          // eslint-disable-next-line security/detect-non-literal-fs-filename
          const cached = await readFile(new URL(`${ref}.json`, cacheDir), 'utf8');
          snapshot = snapshotSchema.parse(JSON.parse(cached));
        } catch {
          /* No valid snapshot: fetch this exact revision. */
        }
      }
      if (!snapshot) {
        const tree = treeSchema.parse(
          JSON.parse(
            await download(
              `https://api.github.com/repos/${DOCS_REPOSITORY}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
            ),
          ),
        );
        if (tree.truncated) throw new Error('GitHub returned a truncated docs tree; refusing an incomplete import.');
        const paths = tree.tree
          .filter(
            (file) =>
              file.type === 'blob' &&
              ((file.path.startsWith('docs/') && file.path.endsWith('.md')) ||
                ['CHANGELOG.md', 'RELEASE_NOTES.md'].includes(file.path)),
          )
          .map((file) => file.path)
          .sort();
        if (!paths.includes('docs/README.md') || !paths.includes('docs/reference/config.md'))
          throw new Error('The repository docs tree is incomplete.');
        const documents: { path: string; markdown: string }[] = [];
        for (let start = 0; start < paths.length; start += 6) {
          documents.push(
            ...(await Promise.all(
              paths.slice(start, start + 6).map(async (sourcePath) => ({
                path: sourcePath,
                markdown: await download(
                  `https://raw.githubusercontent.com/${DOCS_REPOSITORY}/${tree.sha}/${sourcePath}`,
                ),
              })),
            )),
          );
        }
        snapshot = { revision: tree.sha, documents };
        // Astro owns the cache directory; repository paths are never used as local filenames.
        // eslint-disable-next-line security/detect-non-literal-fs-filename
        await mkdir(cacheDir, { recursive: true });
        // The schema validates tree.sha as a hexadecimal commit SHA.
        // eslint-disable-next-line security/detect-non-literal-fs-filename
        await writeFile(new URL(`${tree.sha}.json`, cacheDir), JSON.stringify(snapshot));
      }
      if (/^[a-f\d]{40}$/.test(ref) && snapshot.revision !== ref)
        throw new Error('Docs snapshot does not match the requested revision.');
      // Stage all parsing/rendering before replacing the collection. Failed builds never publish partial docs.
      const entries = [];
      for (const document of snapshot.documents) {
        const parsed = parseFrontmatter(document.markdown);
        const frontmatter = frontmatterSchema.parse(parsed.frontmatter);
        const heading = /^#\s+(.+)$/m.exec(parsed.content)?.[1];
        const title = frontmatter.title ?? heading;
        if (!title) throw new Error(`Missing document title: ${document.path}`);
        const id = sourceId(document.path);
        const date = frontmatter.last_verified;
        const data = await context.parseData({
          id,
          data: {
            title,
            description: frontmatter.description ?? '',
            sidebar_position: frontmatter.sidebar_position ?? 99,
            category: frontmatter.category ?? '',
            last_verified: date instanceof Date ? date.toISOString().slice(0, 10) : (date ?? ''),
            source_path: document.path,
            revision: snapshot.revision,
          },
        });
        const rendered = await context.renderMarkdown(parsed.content, {
          fileURL: new URL(`file:///__fail2zig__/${snapshot.revision}/${document.path}`),
        });
        entries.push({ id, data, body: document.markdown, rendered });
      }
      store.clear();
      for (const entry of entries) store.set(entry);
      logger.info(
        `Imported ${String(entries.length)} documents from ${DOCS_REPOSITORY}@${snapshot.revision.slice(0, 12)}`,
      );
    },
  };
}
