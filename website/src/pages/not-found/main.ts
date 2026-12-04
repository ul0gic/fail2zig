// Does:  Adopts the missing page's prerendered markup with Light and starts its browser behavior.
// Holds: Hot replacement removes every listener and releases the adopted tree before the module runs again.

import { configure, disposeTree, render } from '@lightstart/light/html';
import { effect } from '@lightstart/light/signals';
import { mountSiteMenu } from '../../components/site-menu.ts';
import { notFoundPage } from './page.ts';

const root = document.getElementById('app');
if (root === null) {
  throw new Error('The page requires its #app root');
}

// Why: Light's renderer needs the signal effect adapter installed before it adopts served markup.
configure({ effect });
render(notFoundPage(), root, { adopt: true });
const cleanup = mountSiteMenu(root);

if (import.meta.hot !== undefined) {
  import.meta.hot.dispose(() => {
    cleanup();
    disposeTree(root);
  });
}
