/**
 * Node server-side Sentry init. No-op unless a DSN env var is set.
 */
import * as Sentry from '@sentry/nextjs';
import {
  beforeSend,
  sentryEnvironmentFromEnv,
  sentryReleaseFromEnv,
  tracesSampleRateFromEnv,
} from './lib/sentry-privacy';

const dsn =
  process.env.SENTRY_DSN?.trim() ||
  process.env.NEXT_PUBLIC_SENTRY_DSN?.trim();

if (dsn) {
  Sentry.init({
    dsn,
    environment: sentryEnvironmentFromEnv(),
    release: sentryReleaseFromEnv(),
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
    beforeSend: (event) =>
      beforeSend(event as Parameters<typeof beforeSend>[0]) as typeof event | null,
  });
}
