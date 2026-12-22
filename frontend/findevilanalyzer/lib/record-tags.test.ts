import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { SearchResult } from '@/components/SearchResults';

const apiFetchMock = vi.fn();

vi.mock('@/lib/api-client', () => ({
  apiFetch: (...args: unknown[]) => apiFetchMock(...args),
}));

import {
  bulkSaveRecordTags,
  fetchIncidentTimelineFromRecordTags,
  fetchRecordTagsLookup,
  overlayPostgresRecordTags,
  recordTagKey,
} from './record-tags';

describe('record-tags client helpers', () => {
  beforeEach(() => {
    apiFetchMock.mockReset();
  });

  it('encodes record keys compatibly with recordCommentPresenceKey', () => {
    expect(recordTagKey('evtx-v2', 'doc/1:2')).toBe('evtx-v2::doc%2F1%3A2');
  });

  it('overlays Postgres tags onto ES hits without mutating unmatched rows', () => {
    const rows = [
      { _index: 'evtx', _id: 'd1', _source: { message: 'one' } },
      { _index: 'mft', _id: 'd2', _source: { message: 'two', tags: ['g'] } },
    ] as unknown as SearchResult[];

    const merged = overlayPostgresRecordTags(rows, {
      'evtx::d1': ['m'],
    });
    expect(merged[0]._source.tags).toEqual(['m']);
    expect(merged[1]._source.tags).toEqual(['g']);
  });

  it('chunks lookup requests at 500 records and bulk saves at 200 updates', async () => {
    apiFetchMock.mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ tags: { 'evtx::id-0': ['m'] } }), { status: 200 })
      )
    );
    const records = Array.from({ length: 501 }, (_, i) => ({
      es_index: 'evtx',
      es_doc_id: `id-${i}`,
    }));
    const lookup = await fetchRecordTagsLookup(7, records);
    expect(apiFetchMock).toHaveBeenCalledTimes(2);
    expect(lookup['evtx::id-0']).toEqual(['m']);

    apiFetchMock.mockReset();
    apiFetchMock.mockImplementation(() =>
      Promise.resolve(
        new Response(JSON.stringify({ updated: 200, deleted: 0 }), { status: 200 })
      )
    );
    const updates = Array.from({ length: 201 }, (_, i) => ({
      es_index: 'evtx',
      es_doc_id: `id-${i}`,
      tag: 's' as const,
      event_timestamp: '2026-01-01T00:00:00Z',
      system_name: 'WS-01',
    }));
    const res = await bulkSaveRecordTags(7, updates);
    expect(apiFetchMock).toHaveBeenCalledTimes(2);
    expect(res.updated).toBe(400);
  });

  it('fetches timeline from Postgres endpoint with optional limit', async () => {
    apiFetchMock.mockResolvedValue(
      new Response(
        JSON.stringify({
          hits: [{ _index: 'evtx', _id: 'd1', _source: { tags: ['m'] } }],
          has_postgres_tags: true,
        }),
        { status: 200 }
      )
    );
    const res = await fetchIncidentTimelineFromRecordTags(9, 20);
    expect(apiFetchMock).toHaveBeenCalledWith('/api/organizations/9/record-tags/timeline/?limit=20');
    expect(res.hasPostgresTags).toBe(true);
    expect(res.hits).toHaveLength(1);
  });
});
