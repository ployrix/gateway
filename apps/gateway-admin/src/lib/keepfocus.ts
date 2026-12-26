/**
 * Gives the keyboard focus back to a pressed button that was switched off while the server was
 * asked. The browser takes the focus away from a control that is switched off, and Enter does
 * nothing any more. Answers how to end it.
 */
export function keepFocus(page: Document): () => void {
  let pressed: Element | null = null;
  const note = (e: Event) => (pressed = e.target instanceof Element ? e.target.closest('button') : null);
  const changes = new MutationObserver((seen) => {
    // Whoever went on to another field meanwhile stays there.
    if (!(pressed instanceof HTMLButtonElement) || pressed.disabled || page.activeElement !== page.body) return;
    if (seen.some((m) => m.target === pressed)) pressed.focus({ preventScroll: true });
  });
  page.addEventListener('click', note, true);
  changes.observe(page, { subtree: true, attributeFilter: ['disabled'] });
  return () => {
    page.removeEventListener('click', note, true);
    changes.disconnect();
  };
}
