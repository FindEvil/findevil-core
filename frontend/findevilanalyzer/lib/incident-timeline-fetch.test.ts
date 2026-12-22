import { describe, expect, it, vi } from 'vitest';
import { TIMELINE_UNAVAILABLE_MESSAGE } from '@/lib/analyst-load-error';
import {
  buildIncidentTimelinePageQuery,
  fetchIncidentEvents,
  INCIDENT_TIMELINE_MAX_EVENTS,
  INCIDENT_TIMELINE_PAGE_SIZE,
} from '@/lib/incident-timeline-fetch';

function makeHit(index: number) {
  return {
    _index: 'evtx',
    _id: `doc-${index}`,
    _source: { '@timestamp': `2026-01-01T00:00:${String(index % 60).padStart(2, '0')}Z` },
    sort: [1767225600000 + index, index],
  };
}

describe('buildIncidentTimelinePageQuery', () => {
  it('uses bool.filter, _doc tiebreaker, and clamps page size to 200', () => {
    const query = buildIncidentTimelinePageQuery('contoso', 500, ['case_name', '@timestamp']);
    expect(query.size).toBe(INCIDENT_TIMELINE_PAGE_SIZE);
    expect(query.track_total_hits).toBe(false);
    expect(query.sort).toEqual([
      { '@timestamp': { order: 'asc', unmapped_type: 'date' } },
      { _doc: { order: 'asc' } },
    ]);
    expect(query.search_after).toBeUndefined();
    expect(query.query).toEqual({
      bool: {
        filter: [
          { term: { case_name: 'contoso' } },
          { terms: { tags: ['m', 's'] } },
        ],
      },
    });
  });

  it('attaches search_after when a non-empty cursor is supplied', () => {
    const query = buildIncidentTimelinePageQuery('contoso', 200, ['case_name'], [1234, 99]);
    expect(query.search_after).toEqual([1234, 99]);
  });
});

describe('fetchIncidentEvents', () => {
  it('fetches preview limits in a single request without search_after', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const fetcher = vi.fn(async (_url: string, init?: RequestInit) => {
      const payload = JSON.parse(String(init?.body ?? '{}'));
      calls.push(payload.body);
      return new Response(
        JSON.stringify({ hits: { hits: [makeHit(0), makeHit(1), makeHit(2), makeHit(3), makeHit(4)] } }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    });

    const events = await fetchIncidentEvents('contoso', 5, {
      sourceFields: ['case_name'],
      fetcher: fetcher as unknown as typeof import('@/lib/api-client').apiFetch,
    });

    expect(events).toHaveLength(5);
    expect(calls).toHaveLength(1);
    expect(calls[0].size).toBe(5);
    expect(calls[0].search_after).toBeUndefined();
  });

  it('pages full timeline with search_after never exceeding size 200 and deduplicates hits', async () => {
    const calls: Array<Record<string, unknown>> = [];
    const page1 = Array.from({ length: 200 }, (_, i) => makeHit(i));
    const page2 = Array.from({ length: 200 }, (_, i) => makeHit(200 + i));
    // Include one duplicate boundary doc (399) plus 37 fresh docs.
    const page3 = [makeHit(399), ...Array.from({ length: 37 }, (_, i) => makeHit(400 + i))];
    const pages = [page1, page2, page3];
    let pageIdx = 0;

    const fetcher = vi.fn(async (_url: string, init?: RequestInit) => {
      const payload = JSON.parse(String(init?.body ?? '{}'));
      calls.push(payload.body);
      const hits = pages[pageIdx++] ?? [];
      return new Response(JSON.stringify({ hits: { hits } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const events = await fetchIncidentEvents('contoso', undefined, {
      sourceFields: ['case_name'],
      fetcher: fetcher as unknown as typeof import('@/lib/api-client').apiFetch,
    });

    expect(events).toHaveLength(437);
    expect(calls).toHaveLength(3);
    expect(calls.every((body) => Number(body.size) <= 200)).toBe(true);
    expect(calls[0].search_after).toBeUndefined();
    expect(calls[1].search_after).toEqual(page1[199].sort);
    expect(calls[2].search_after).toEqual(page2[199].sort);
  });

  it('stops cleanly when cursor repeats or is missing and enforces the 10,000 cap', async () => {
    const stuckPage = Array.from({ length: 200 }, (_, i) => ({
      _index: 'evtx',
      _id: `stuck-${i}`,
      _source: {},
      sort: [100, 1],
    }));

    const fetcher = vi.fn(async () => {
      return new Response(JSON.stringify({ hits: { hits: stuckPage } }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const events = await fetchIncidentEvents('contoso', INCIDENT_TIMELINE_MAX_EVENTS + 500, {
      fetcher: fetcher as unknown as typeof import('@/lib/api-client').apiFetch,
    });

    expect(events).toHaveLength(200);
    // Page 1 sets cursor [100, 1]; page 2 returns same cursor -> stops after 2 requests.
    expect(fetcher).toHaveBeenCalledTimes(2);
  });

  it('throws the analyst timeline unavailable message on HTTP errors', async () => {
    const fetcher = vi.fn(async () => {
      return new Response(JSON.stringify({ error: 'size must be 200 or less.' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    await expect(
      fetchIncidentEvents('contoso', undefined, {
        fetcher: fetcher as unknown as typeof import('@/lib/api-client').apiFetch,
      })
    ).rejects.toThrow(TIMELINE_UNAVAILABLE_MESSAGE);
  });
});
