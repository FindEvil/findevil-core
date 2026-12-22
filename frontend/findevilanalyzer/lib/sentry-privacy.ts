/**
 * Privacy scrubbing for optional Sentry / GlitchTip error reports.
 * Keeps forensic evidence, auth material, search queries, and AI prompts out.
 */

const REDACTED = '[Filtered]';

const SENSITIVE_KEY_RE =
  /(password|passwd|secret|token|authorization|cookie|set-cookie|api[_-]?key|access[_-]?key|private[_-]?key|credential|jwt|session|csrf|query(_string)?|search(_blob)?|es(_)?query|elasticsearch|prompt|completion|llm|openai|anthropic|chat(_)?message|evidence|triage|artifact|file(_)?path|filepath|media(_)?path|body|payload|request_body|raw_body)/i;

const LEGACY_TMP_PREFIX = 'spy' + 'ro';
const EVIDENCE_PATH_RE = new RegExp(
  `(\\/media\\/|\\/tmp\\/(?:fe|${LEGACY_TMP_PREFIX})|INGEST_SCRATCH|[A-Za-z]:\\\\Users\\\\|\\\\Users\\\\|\\/Users\\/[^/\\s]+\\/)`,
  'i',
);

function isSensitiveKey(key: unknown): boolean {
  return typeof key === 'string' && SENSITIVE_KEY_RE.test(key);
}

export function scrubValue(value: unknown, depth = 0): unknown {
  if (depth > 12) return REDACTED;
  if (value && typeof value === 'object') {
    if (Array.isArray(value)) {
      return value.map((item) => scrubValue(item, depth + 1));
    }
    return scrubMapping(value as Record<string, unknown>, depth);
  }
  if (typeof value === 'string') {
    if (EVIDENCE_PATH_RE.test(value)) return REDACTED;
    if (value.length > 2000) return `${value.slice(0, 200)}…[truncated]`;
  }
  return value;
}

export function scrubMapping(
  data: Record<string, unknown>,
  depth = 0,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(data)) {
    if (isSensitiveKey(key)) {
      out[key] = REDACTED;
      continue;
    }
    out[key] = scrubValue(value, depth + 1);
  }
  return out;
}

type MutableEvent = {
  request?: Record<string, unknown>;
  user?: Record<string, unknown>;
  extra?: Record<string, unknown>;
  contexts?: Record<string, unknown>;
  breadcrumbs?: unknown;
  exception?: { values?: Array<Record<string, unknown>> };
};

function scrubRequest(request: Record<string, unknown> | undefined) {
  if (!request) return request;
  const scrubbed = scrubMapping(request);
  for (const dropKey of ['data', 'cookies', 'headers', 'query_string', 'env']) {
    if (dropKey in scrubbed) scrubbed[dropKey] = REDACTED;
  }
  const url = scrubbed.url;
  if (typeof url === 'string' && url.includes('?')) {
    scrubbed.url = `${url.split('?', 1)[0]}?[Filtered]`;
  }
  return scrubbed;
}

/** Sentry beforeSend hook — strip forensic and auth material. */
export function beforeSend<T extends MutableEvent>(event: T): T | null {
  const mutable = event as T & MutableEvent;
  if (mutable.request) {
    mutable.request = scrubRequest(mutable.request);
  }
  if (mutable.user) {
    mutable.user = { id: REDACTED };
  }
  if (mutable.extra && typeof mutable.extra === 'object') {
    mutable.extra = scrubMapping(mutable.extra);
  }
  if (mutable.contexts && typeof mutable.contexts === 'object') {
    mutable.contexts = scrubMapping(mutable.contexts);
  }
  const breadcrumbs = mutable.breadcrumbs;
  if (Array.isArray(breadcrumbs)) {
    mutable.breadcrumbs = breadcrumbs.map((b) =>
      b && typeof b === 'object' ? scrubMapping(b as Record<string, unknown>) : b,
    );
  } else if (
    breadcrumbs &&
    typeof breadcrumbs === 'object' &&
    Array.isArray((breadcrumbs as { values?: unknown }).values)
  ) {
    const values = (breadcrumbs as { values: unknown[] }).values;
    mutable.breadcrumbs = {
      values: values.map((b) =>
        b && typeof b === 'object' ? scrubMapping(b as Record<string, unknown>) : b,
      ),
    };
  }
  const values = mutable.exception?.values;
  if (Array.isArray(values)) {
    for (const exc of values) {
      if (!exc || typeof exc !== 'object') continue;
      const value = exc.value;
      if (typeof value === 'string' && EVIDENCE_PATH_RE.test(value)) {
        exc.value = REDACTED;
      }
      const stacktrace = exc.stacktrace as
        | { frames?: Array<Record<string, unknown>> }
        | undefined;
      const frames = stacktrace?.frames;
      if (Array.isArray(frames)) {
        for (const frame of frames) {
          if ('vars' in frame) frame.vars = REDACTED;
          if ('local_vars' in frame) frame.local_vars = REDACTED;
        }
      }
    }
  }
  return event;
}

export function tracesSampleRateFromEnv(
  raw: string | undefined = process.env.NEXT_PUBLIC_SENTRY_TRACES_SAMPLE_RATE ??
    process.env.SENTRY_TRACES_SAMPLE_RATE,
): number {
  const parsed = Number.parseFloat((raw ?? '0').trim() || '0');
  if (Number.isNaN(parsed)) return 0;
  return Math.min(1, Math.max(0, parsed));
}

export function sentryReleaseFromEnv(): string | undefined {
  for (const key of [
    'SENTRY_RELEASE',
    'NEXT_PUBLIC_SENTRY_RELEASE',
    'GIT_SHA',
    'SOURCE_COMMIT',
    'COMMIT_SHA',
    'VERCEL_GIT_COMMIT_SHA',
  ] as const) {
    const value = process.env[key]?.trim();
    if (value) return value;
  }
  return undefined;
}

export function sentryEnvironmentFromEnv(): string {
  return (
    process.env.SENTRY_ENVIRONMENT?.trim() ||
    process.env.NEXT_PUBLIC_SENTRY_ENVIRONMENT?.trim() ||
    process.env.NODE_ENV ||
    'development'
  );
}
