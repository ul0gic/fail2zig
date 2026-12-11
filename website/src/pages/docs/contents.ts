// Does:  Marks the "On this page" link of the section being read as the page scrolls, and keeps that link visible in its panel.
// Holds: Exactly one link is marked at a time, and without this script the panel is an unmarked list of working links.

interface Entry {
  link: HTMLAnchorElement;
  target: HTMLElement;
  parent: HTMLAnchorElement | undefined;
}

// Why: A heading counts as reached a little before it meets the line anchors scroll to, so a jump to it marks it.
const tolerance = 8;

function entriesOf(panel: HTMLElement): Entry[] {
  const entries: Entry[] = [];
  let section: HTMLAnchorElement | undefined;
  for (const link of panel.querySelectorAll('a')) {
    const target = link.hash === '' ? null : document.getElementById(decodeURIComponent(link.hash.slice(1)));
    const sub = link.classList.contains('docs-contents-sub');
    if (!sub) {
      section = link;
    }
    if (target !== null) {
      entries.push({ link, target, parent: sub ? section : undefined });
    }
  }
  return entries;
}

function reveal(panel: HTMLElement, link: HTMLElement) {
  const frame = panel.getBoundingClientRect();
  const box = link.getBoundingClientRect();
  if (box.top < frame.top) {
    panel.scrollTop -= frame.top - box.top;
  } else if (box.bottom > frame.bottom) {
    panel.scrollTop += box.bottom - frame.bottom;
  }
}

export function mountContents(root: Document) {
  const panel = root.querySelector<HTMLElement>('.docs-contents');
  const entries = panel === null ? [] : entriesOf(panel);
  if (panel === null || entries.length === 0) {
    return () => undefined;
  }
  const lifetime = new AbortController();
  const page = root.documentElement;
  let marked: Entry | undefined;
  let chosen: Entry | undefined;
  let frame = 0;

  const mark = (entry: Entry | undefined) => {
    if (entry === marked) {
      return;
    }
    marked?.link.removeAttribute('aria-current');
    marked?.parent?.removeAttribute('data-holds-current');
    entry?.link.setAttribute('aria-current', 'location');
    entry?.parent?.setAttribute('data-holds-current', '');
    marked = entry;
    if (entry !== undefined) {
      reveal(panel, entry.link);
    }
  };

  const update = () => {
    frame = 0;
    const line = Number.parseFloat(getComputedStyle(page).scrollPaddingTop) || 0;
    const reached = entries.findLast((entry) => entry.target.getBoundingClientRect().top <= line + tolerance);
    // Why: A short section near the end cannot scroll up to the line, so at the bottom the clicked or the last one is marked.
    if (window.innerHeight + window.scrollY >= page.scrollHeight - 1) {
      const visible = chosen !== undefined && chosen.target.getBoundingClientRect().top < window.innerHeight;
      mark(visible ? chosen : entries.at(-1));
      return;
    }
    mark(reached);
  };

  const schedule = () => {
    if (frame === 0) {
      frame = window.requestAnimationFrame(update);
    }
  };

  panel.addEventListener(
    'click',
    (event) => {
      const link = event.target instanceof Element ? event.target.closest('a') : null;
      chosen = entries.find((entry) => entry.link === link);
      schedule();
    },
    { signal: lifetime.signal },
  );
  window.addEventListener('scroll', schedule, { passive: true, signal: lifetime.signal });
  window.addEventListener('resize', schedule, { passive: true, signal: lifetime.signal });
  update();

  return () => {
    lifetime.abort();
    window.cancelAnimationFrame(frame);
    mark(undefined);
  };
}
