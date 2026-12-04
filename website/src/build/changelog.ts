// Does:  Selects the changelog's supported releases for the site: its title, its opening paragraph and each release from the newest down.
// Holds: The selection stops at the first retired release, so no page offers a release whose downloads were removed.

export function supportedReleases(markdown: string): string {
  const start = markdown.indexOf('\n## ');
  if (start < 0) {
    throw new Error('CHANGELOG.md has no release sections');
  }
  const [title = '', opening = ''] = markdown.slice(0, start).split('\n\n');
  const releases = markdown.slice(start + 1).split(/\n(?=## )/);
  const retired = releases.findIndex((release) => release.includes('(retired:'));
  const kept = retired < 0 ? releases : releases.slice(0, retired);
  if (kept.length === 0) {
    throw new Error('CHANGELOG.md has no supported release');
  }
  return [title, opening, ...kept.map((release) => release.trimEnd())].join('\n\n');
}
