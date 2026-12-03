interface HtmlNode {
  type: string;
  tagName?: string;
  value?: string;
  properties?: Record<string, unknown>;
  children?: HtmlNode[];
}

function textContent(node: HtmlNode): string {
  return node.value ?? node.children?.map(textContent).join('') ?? '';
}

/** Keep Markdown tables semantic and independently scrollable, including without JS. */
export default function rehypeScrollableTables() {
  return function transform(tree: HtmlNode): void {
    function walk(parent: HtmlNode): void {
      if (!parent.children) return;
      parent.children = parent.children.map((node) => {
        if (node.tagName === 'table') {
          const header = node.children?.find((child) => child.tagName === 'thead');
          const columns = header?.children?.find((child) => child.tagName === 'tr')?.children;
          const label = columns
            ?.filter((child) => child.tagName === 'th')
            .map(textContent)
            .join(', ');
          return {
            type: 'element',
            tagName: 'div',
            properties: {
              className: ['doc-table-scroll'],
              role: 'region',
              tabIndex: 0,
              ariaLabel: label ? `Table: ${label}` : 'Scrollable table',
            },
            children: [node],
          };
        }
        walk(node);
        return node;
      });
    }
    walk(tree);
  };
}
