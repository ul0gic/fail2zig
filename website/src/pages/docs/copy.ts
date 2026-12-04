// Does:  Shows the docs' copy buttons and copies a code block's text or the whole page's Markdown to the clipboard.
// Holds: Buttons stay hidden until this runs, so a page without script never shows a control that does nothing.

export function mountCopy(root: Document) {
  const lifetime = new AbortController();
  const status = root.querySelector<HTMLElement>('[data-copy-status]');
  const timers = new Set<number>();
  const announce = (button: HTMLButtonElement, label: string, message: string) => {
    const resting = button.dataset.label ?? button.textContent ?? '';
    button.dataset.label = resting;
    button.textContent = label;
    if (status !== null) {
      status.textContent = message;
    }
    const timer = window.setTimeout(() => {
      button.textContent = resting;
      timers.delete(timer);
    }, 2000);
    timers.add(timer);
  };
  // Why: navigator.clipboard is undefined outside a secure context, so the call runs inside the promise and rejects.
  const copy = (read: () => Promise<string>) =>
    Promise.resolve()
      .then(read)
      .then((text) => navigator.clipboard.writeText(text));
  const listen = (button: HTMLButtonElement, action: () => void) => {
    button.hidden = false;
    button.addEventListener('click', action, { signal: lifetime.signal });
  };
  for (const button of root.querySelectorAll<HTMLButtonElement>('[data-copy-code]')) {
    const code = button.closest('.docs-code')?.querySelector('code');
    if (code === null || code === undefined) {
      continue;
    }
    listen(button, () => {
      copy(async () => code.textContent ?? '').then(
        () => announce(button, 'Copied', 'Code copied.'),
        () => {
          const range = document.createRange();
          range.selectNodeContents(code);
          window.getSelection()?.removeAllRanges();
          window.getSelection()?.addRange(range);
          announce(button, 'Selected', 'Copying was refused, so the code is selected. Press Control+C or Command+C.');
        },
      );
    });
  }
  const page = root.querySelector<HTMLButtonElement>('[data-copy-markdown]');
  const source = page?.dataset.copyMarkdown;
  if (page !== null && source !== undefined) {
    listen(page, () => {
      copy(async () => {
        const response = await fetch(source, { signal: lifetime.signal });
        if (!response.ok) {
          throw new Error(`Markdown request failed with ${response.status}`);
        }
        return response.text();
      }).then(
        () => announce(page, 'Copied', 'Page copied as Markdown.'),
        () =>
          announce(page, 'Not copied', 'The Markdown could not be copied. Open View Markdown and copy it from there.'),
      );
    });
  }
  return () => {
    lifetime.abort();
    for (const timer of timers) {
      window.clearTimeout(timer);
    }
  };
}
