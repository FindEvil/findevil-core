/**
 * Client-side Sentry init. No-op unless NEXT_PUBLIC_SENTRY_DSN is set.
 * Loaded only from instrumentation-client when a DSN is present.
 */
import * as Sentry from '@sentry/nextjs';
import {
  beforeSend,
  sentryEnvironmentFromEnv,
  sentryReleaseFromEnv,
  tracesSampleRateFromEnv,
} from './lib/sentry-privacy';

const dsn = process.env.NEXT_PUBLIC_SENTRY_DSN?.trim();

if (dsn) {
  Sentry.init({
    dsn,
    environment: sentryEnvironmentFromEnv(),
    release: sentryReleaseFromEnv(),
    // Privacy: equivalent to legacy sendDefaultPii: false, plus stronger AI/DB gates.
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
      graphQL: { document: false, variables: false },
      genAI: { inputs: false, outputs: false },
      mcp: { inputs: false, outputs: false },
      databaseQueryData: false,
      queues: false,
      stackFrameVariables: false,
    },
    tracesSampleRate: tracesSampleRateFromEnv(),
    // No session replay — forensics UIs must not record analyst screens.
    replaysSessionSampleRate: 0,
    replaysOnErrorSampleRate: 0,
    beforeSend: (event) =>
      beforeSend(event as Parameters<typeof beforeSend>[0]) as typeof event | null,
  });
}
