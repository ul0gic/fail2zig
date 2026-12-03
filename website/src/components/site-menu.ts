// Does:  Closes the narrow-screen menu on Escape or on a click outside it.
// Holds: The menu works as a plain details element without this script; the script only adds closing.

export function mountSiteMenu() {
  const menu = document.querySelector<HTMLDetailsElement>('.site-menu');
  if (menu === null) {
    return;
  }
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && menu.open) {
      menu.open = false;
      menu.querySelector('summary')?.focus();
    }
  });
  document.addEventListener('click', (event) => {
    if (menu.open && event.target instanceof Node && !menu.contains(event.target)) {
      menu.open = false;
    }
  });
}
