/**
 * After closing the create-case Radix Dialog, client-side `router.push` can
 * navigate away before dialog/scroll-lock cleanup finishes, leaving the app
 * unclickable. A full document navigation guarantees a clean DOM and fixes tabs,
 * buttons, etc. on the destination page.
 */
export function navigateAfterDialogClose(
  _router: { push: (href: string) => void },
  href: string
): void {
  if (typeof window === 'undefined') return;
  const url = href.startsWith('http')
    ? href
    : new URL(href, window.location.origin).href;
  window.location.assign(url);
}
