import { describe, expect, it } from 'vitest';
import { beforeSend, scrubMapping } from './sentry-privacy';

describe('sentry privacy scrubber', () => {
  it('removes sensitive fields from nested mappings', () => {
    const scrubbed = scrubMapping({
      authorization: 'Bearer super-secret',
      cookie: 'sessionid=abc',
      query_string: 'q=contoso\\alice',
      es_query: { query: { match_all: {} } },
      prompt: 'Summarize this triage package…',
      llm_response: 'Here is the analysis…',
      evidence_path: '/media/org/6/hosts/WS-01/mft.bin',
      safe: 'Overview page crashed',
      nested: { api_key: 'abc123', ok: true },
    });
    expect(scrubbed.authorization).toBe('[Filtered]');
    expect(scrubbed.cookie).toBe('[Filtered]');
    expect(scrubbed.query_string).toBe('[Filtered]');
    expect(scrubbed.es_query).toBe('[Filtered]');
    expect(scrubbed.prompt).toBe('[Filtered]');
    expect(scrubbed.llm_response).toBe('[Filtered]');
    expect(scrubbed.evidence_path).toBe('[Filtered]');
    expect(scrubbed.safe).toBe('Overview page crashed');
    expect((scrubbed.nested as Record<string, unknown>).api_key).toBe('[Filtered]');
    expect((scrubbed.nested as Record<string, unknown>).ok).toBe(true);
  });

  it('beforeSend strips request bodies, cookies, and users', () => {
    const result = beforeSend({
      request: {
        method: 'POST',
        url: 'https://demo.example.com/api/search/dsl?q=secret',
        data: { query: { match: { search_blob: 'malware' } } },
        cookies: { sessionid: 'x' },
        headers: { Authorization: 'Bearer x' },
        query_string: 'q=secret',
      },
      user: { id: '42', email: 'alice@contoso.example', username: 'alice' },
      extra: { evidence_path: '/tmp/fe-ingest/case.zip', note: 'ok' },
    });
    expect(result).not.toBeNull();
    expect(result!.request!.data).toBe('[Filtered]');
    expect(result!.request!.cookies).toBe('[Filtered]');
    expect(result!.request!.headers).toBe('[Filtered]');
    expect(result!.request!.query_string).toBe('[Filtered]');
    expect(String(result!.request!.url)).toMatch(/\?\[Filtered]$/);
    expect(result!.user).toEqual({ id: '[Filtered]' });
    expect(result!.extra!.evidence_path).toBe('[Filtered]');
    expect(result!.extra!.note).toBe('ok');
  });
});
