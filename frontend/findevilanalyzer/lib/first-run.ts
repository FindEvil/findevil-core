/** True only when GET /api/first-run/ says setup is still open. */
export function isFirstRunAvailable(status: number, body: unknown): boolean {
  if (status !== 200 || body === null || typeof body !== 'object') return false;
  return (body as { available?: unknown }).available === true;
}
