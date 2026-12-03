import assert from 'node:assert/strict';
import test from 'node:test';
import { resolveDocLink, sourceId, docUrl } from '../src/lib/docs-source.ts';
import rehypeRepoLinks, { rehypeUniqueAnchors } from '../src/lib/rehype-repo-links.ts';

const revision = 'a'.repeat(40);
void test('nested repository links become site routes and retain fragments', () => {
  assert.equal(
    resolveDocLink('../reference/config.md#metrics_enabled', 'docs/guides/portsentry.md', revision),
    '/docs/reference/config/#metrics_enabled',
  );
  assert.equal(
    resolveDocLink('config.md?plain=1#reload', 'docs/reference/api.md', revision),
    '/docs/reference/config/?plain=1#reload',
  );
  assert.equal(resolveDocLink('../README.md', 'docs/reference/config.md', revision), '/docs/overview/');
});
void test('release documents resolve locally while man pages and code remain pinned', () => {
  assert.equal(resolveDocLink('../../CHANGELOG.md', 'docs/reference/config.md', revision), '/changelog/');
  assert.equal(resolveDocLink('../../RELEASE_NOTES.md', 'docs/reference/config.md', revision), '/docs/release-notes/');
  assert.equal(
    resolveDocLink('../man/fail2zig.1', 'docs/reference/config.md', revision),
    `https://github.com/ul0gic/fail2zig/blob/${revision}/docs/man/fail2zig.1`,
  );
  assert.equal(
    resolveDocLink('../../deploy/fail2zig.service', 'docs/guides/upgrading.md', revision),
    `https://github.com/ul0gic/fail2zig/blob/${revision}/deploy/fail2zig.service`,
  );
});
void test('external destinations and local anchors are not reinterpreted', () => {
  for (const href of [
    'https://example.com/a.md#part',
    'mailto:help@example.com',
    '//example.com',
    '#local',
    '/features/',
    '?view=plain',
  ])
    assert.equal(resolveDocLink(href, 'docs/architecture.md', revision), href);
  assert.equal(docUrl(sourceId('docs/architecture.md')), '/docs/architecture/');
  assert.equal(docUrl(sourceId('CHANGELOG.md')), '/changelog/');
});
void test('repository transformation leaves code text untouched and rewrites only links', () => {
  const link = { type: 'element', tagName: 'a', properties: { href: 'config.md' } };
  const code = {
    type: 'element',
    tagName: 'code',
    children: [{ type: 'text', value: '[manual](config.md)' }],
  };
  rehypeRepoLinks()(
    { type: 'root', children: [link, code] },
    { path: `/__fail2zig__/${revision}/docs/reference/api.md` },
  );
  assert.equal(link.properties.href, '/docs/reference/config/');
  assert.equal(code.children[0]?.value, '[manual](config.md)');
});
void test('duplicate legacy spans are removed without changing heading IDs or unrelated anchors', () => {
  const tree = {
    type: 'root',
    children: [
      { type: 'element', tagName: 'span', properties: { id: 'timed-entries' }, children: [] },
      {
        type: 'element',
        tagName: 'h3',
        properties: { id: 'timed-entries' },
        children: [{ type: 'text', value: 'Timed entries' }],
      },
      { type: 'element', tagName: 'span', properties: { id: 'old-section' }, children: [] },
    ],
  };
  rehypeUniqueAnchors()(tree);
  assert.equal(tree.children.length, 2);
  assert.equal(tree.children[0]?.properties.id, 'timed-entries');
  assert.equal(tree.children[1]?.properties.id, 'old-section');
});

void test('raw HTML anchor aliases are deduplicated before raw HTML parsing', () => {
  const alias = { type: 'raw', value: '<span id="timed-entries">' };
  const tree = {
    type: 'root',
    children: [alias, { type: 'element', tagName: 'h3', properties: { id: 'timed-entries' } }],
  };
  rehypeUniqueAnchors()(tree);
  assert.equal(alias.value, '<span>');
});

void test('release markers become semantic classes and old release anchors survive', () => {
  const tree = {
    type: 'root',
    children: [
      {
        type: 'element',
        tagName: 'h2',
        properties: { className: [] as string[] },
        children: [{ type: 'text', value: '0.4.9 — 2026-10-26' }],
      },
      {
        type: 'element',
        tagName: 'h3',
        properties: { className: [] as string[] },
        children: [{ type: 'text', value: 'Security {sec}' }],
      },
    ],
  };
  rehypeRepoLinks()(tree, { path: `/__fail2zig__/${revision}/CHANGELOG.md` });
  assert.equal(tree.children.length, 3);
  assert.equal(tree.children[0]?.tagName, 'span');
  assert.deepEqual(tree.children[2]?.properties.className, ['release-heading', 'release-sec']);
  assert.equal(tree.children[2].children[0]?.value, 'Security');
});
