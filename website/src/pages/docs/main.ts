// Does:  Adopts the site header of a docs or Security page with Light and starts the menu, the copy buttons and the contents marker.
// Holds: Hot replacement removes every listener and releases the adopted header before the module runs again.

import { configure, disposeTree, render } from '@lightstart/light/html';
import { effect } from '@lightstart/light/signals';
import { siteHeader } from '../../components/site-header.ts';
import { mountSiteMenu } from '../../components/site-menu.ts';
import { mountContents } from './contents.ts';
import { mountCopy } from './copy.ts';

const header = document.getElementById('docs-header');
const path = header?.dataset.path;
if (header === null || path === undefined) {
  throw new Error('A docs page requires its #docs-header root and its data-path');
}

// Why: Light's renderer needs the signal effect adapter installed before it adopts served markup.
configure({ effect });
render(siteHeader(path), header, { adopt: true });
const cleanups = [mountSiteMenu(header), mountCopy(document), mountContents(document)];

if (import.meta.hot !== undefined) {
  import.meta.hot.dispose(() => {
    for (const cleanup of cleanups) {
      cleanup();
    }
    disposeTree(header);
  });
}
