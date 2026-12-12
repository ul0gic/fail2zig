// Does:  Describes a documentation page as the build compiles it and the docs layout renders it.
// Holds: Article HTML is compiled from the repository's own Markdown at build time; the browser never parses Markdown.

export interface DocTopic {
  url: string;
  label: string;
  group: string;
}

export interface DocDefinition extends DocTopic {
  source: string;
  section: 'docs' | 'security' | 'page';
  // Does:  Describes a page whose file has no front matter, such as one that GitHub also renders.
  description?: string;
  select?: (markdown: string) => string;
}

export interface DocHeading {
  id: string;
  label: string;
  depth: number;
}

export interface DocPage extends DocDefinition {
  markdownUrl: string;
  markdown: string;
  title: string;
  titleId: string;
  description: string;
  meta?: string;
  html: string;
  headings: DocHeading[];
}
