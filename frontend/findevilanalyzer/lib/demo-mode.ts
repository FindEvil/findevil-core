/** True only when GET /api/health says this process is in small demo mode. */
export function isDemoMode(body: unknown): boolean {
  if (body === null || typeof body !== 'object') return false;
  return (body as { demo_mode?: unknown }).demo_mode === true;
}

export const DEMO_BANNER_TEXT =
  'Demo mode, not for real investigations. Search memory is limited, and large evidence may fail.';

export const EXIT_DEMO_COMMAND = './scripts/install.sh';

export const EXIT_DEMO_HELP =
  'This switches to full memory (2 GB heap, 6 GB cap). Your cases and data are kept. Needs a computer with 16 GB or more.';
