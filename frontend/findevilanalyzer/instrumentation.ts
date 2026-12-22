/**
 * Next.js instrumentation hook. Server/edge Sentry configs no-op unless a DSN
 * is set, so forks/CI with empty env make no SDK network calls.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    await import('./sentry.server.config');
  }

  if (process.env.NEXT_RUNTIME === 'edge') {
    await import('./sentry.edge.config');
  }
}

export const onRequestError = async (
  ...args: Parameters<typeof import('@sentry/nextjs').captureRequestError>
) => {
  const dsn =
    process.env.SENTRY_DSN?.trim() ||
    process.env.NEXT_PUBLIC_SENTRY_DSN?.trim();
  if (!dsn) {
    return;
  }
  const Sentry = await import('@sentry/nextjs');
  return Sentry.captureRequestError(...args);
};
