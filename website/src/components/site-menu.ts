// Does:  Closes the narrow-screen menu on Escape or on a click outside it.
// Holds: The menu works as a plain details element without this script; every listener is removed by the returned cleanup.

export function mountSiteMenu(root: HTMLElement) {
  const lifetime = new AbortController();
  const menu = root.querySelector<HTMLDetailsElement>('.site-menu');
  if (menu === null) {
    return () => lifetime.abort();
  }
  const { signal } = lifetime;
  document.addEventListener(
    'keydown',
    (event) => {
      if (event.key === 'Escape' && menu.open) {
        menu.open = false;
        menu.querySelector('summary')?.focus();
      }
    },
    { signal },
  );
  document.addEventListener(
    'click',
    (event) => {
      if (menu.open && event.target instanceof Node && !menu.contains(event.target)) {
        menu.open = false;
      }
    },
    { signal },
  );
  return () => lifetime.abort();
}
