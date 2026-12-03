import { resolveDocLink, DOCS_REPOSITORY } from './docs-source.ts';

interface HtmlNode {
  type: string;
  value?: string;
  tagName?: string;
  properties?: Record<string, unknown>;
  children?: HtmlNode[];
}

/** The virtual file URL identifies the source revision without changing source Markdown. */
export default function rehypeRepoLinks() {
  return (tree: HtmlNode, file: { path?: string }): void => {
    const match = /\/__fail2zig__\/([a-f\d]{40})\/(.+)$/.exec(file.path ?? '');
    const revision = match?.[1];
    const sourcePath = match?.[2];
    if (!revision || !sourcePath) return;
    const walk = (node: HtmlNode): void => {
      if (node.tagName === 'a' && typeof node.properties?.href === 'string') {
        node.properties.href = resolveDocLink(node.properties.href, sourcePath, revision);
      }
      if (node.tagName === 'img' && typeof node.properties?.src === 'string') {
        const target = resolveDocLink(node.properties.src, sourcePath, revision);
        node.properties.src = target.replace(
          `https://github.com/${DOCS_REPOSITORY}/blob/`,
          `https://raw.githubusercontent.com/${DOCS_REPOSITORY}/`,
        );
      }
      if (sourcePath === 'CHANGELOG.md' && node.tagName === 'h3') {
        const last = node.children?.at(-1);
        const marker = /\s+\{(feat|perf|fix|sec)\}$/.exec(last?.value ?? '');
        if (last?.value && marker?.[1]) {
          last.value = last.value.replace(marker[0], '');
          node.properties = {
            ...node.properties,
            className: ['release-heading', `release-${marker[1]}`],
          };
        }
      }
      node.children?.forEach(walk);
      if (sourcePath === 'CHANGELOG.md' && node.children) {
        node.children = node.children.flatMap((child) => {
          const version =
            child.tagName === 'h2' ? /^(\d+\.\d+\.\d+)/.exec(child.children?.at(0)?.value ?? '')?.[1] : undefined;
          return version
            ? [
                {
                  type: 'element',
                  tagName: 'span',
                  properties: {
                    id: `v${version.replaceAll('.', '-')}`,
                    className: ['release-anchor'],
                  },
                  children: [],
                },
                child,
              ]
            : [child];
        });
      }
    };
    walk(tree);
  };
}

/** Upstream may keep a legacy empty span next to a heading with the same anchor. */
export function rehypeUniqueAnchors() {
  return (tree: HtmlNode): void => {
    const headingIds = new Set<string>();
    const collect = (node: HtmlNode): void => {
      if (/^h[1-6]$/.test(node.tagName ?? '') && typeof node.properties?.id === 'string')
        headingIds.add(node.properties.id);
      node.children?.forEach(collect);
    };
    const clean = (node: HtmlNode): void => {
      // Raw Markdown HTML is parsed after user plugins; preserve the span but drop a duplicate ID.
      if (node.type === 'raw' && node.value?.startsWith('<span ')) {
        node.value = node.value.replace(/ id=(["'])([^"']+)\1/g, (attribute: string, _quote: string, id: string) =>
          headingIds.has(id) ? '' : attribute,
        );
      }
      if (!node.children) return;
      node.children = node.children.filter(
        (child) =>
          !(
            child.tagName === 'span' &&
            !child.children?.length &&
            typeof child.properties?.id === 'string' &&
            headingIds.has(child.properties.id)
          ),
      );
      node.children.forEach(clean);
    };
    collect(tree);
    clean(tree);
  };
}
