'use client';

import * as Sentry from '@sentry/nextjs';
import { useEffect } from 'react';

/**
 * Root App Router error UI. Reports to Sentry only when the SDK was initialized
 * (DSN present); captureException is a no-op otherwise.
 */
export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    if (process.env.NEXT_PUBLIC_SENTRY_DSN?.trim()) {
      Sentry.captureException(error);
    }
  }, [error]);

  return (
    <html lang="en">
      <body
        style={{
          fontFamily: 'system-ui, sans-serif',
          margin: 0,
          padding: '2rem',
          background: '#0b0f14',
          color: '#e8eef5',
        }}
      >
        <h1 style={{ fontSize: '1.25rem', marginBottom: '0.5rem' }}>
          Something went wrong
        </h1>
        <p style={{ opacity: 0.8, marginBottom: '1.25rem' }}>
          The app hit an unexpected error. You can try again, or reload the page.
        </p>
        <button
          type="button"
          onClick={() => reset()}
          style={{
            background: '#2a6df4',
            color: '#fff',
            border: 0,
            borderRadius: 6,
            padding: '0.5rem 1rem',
            cursor: 'pointer',
          }}
        >
          Try again
        </button>
      </body>
    </html>
  );
}
