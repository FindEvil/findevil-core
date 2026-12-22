import type { SearchResult } from '@/components/SearchResults';
import { analystLoadErrorMessage } from '@/lib/analyst-load-error';
import { apiFetch } from '@/lib/api-client';
import { SEARCH_DSL_PATH, buildDslProxyPayload } from '@/lib/elasticsearch-public';

export const INCIDENT_TIMELINE_PAGE_SIZE = 200;
export const INCIDENT_TIMELINE_MAX_EVENTS = 10_000;

export function buildIncidentTimelinePageQuery(
  caseName: string,
  pageSize: number,
  sourceFields: readonly string[],
  searchAfter?: unknown[]
): Record<string, unknown> {
  const clampedSize = Math.max(
    1,
    Math.min(Math.floor(pageSize), INCIDENT_TIMELINE_PAGE_SIZE)
  );
  const query: Record<string, unknown> = {
    size: clampedSize,
    sort: [
      { '@timestamp': { order: 'asc', unmapped_type: 'date' } },
      { _doc: { order: 'asc' } },
    ],
    track_total_hits: false,
    _source: sourceFields,
    query: {
      bool: {
        filter: [
          { term: { case_name: caseName } },
          { terms: { tags: ['m', 's'] } },
        ],
      },
    },
  };
  if (searchAfter && searchAfter.length > 0) {
    query.search_after = searchAfter;
  }
  return query;
}

export interface FetchIncidentEventsOptions {
  sourceFields?: readonly string[];
  fetcher?: typeof apiFetch;
}

export async function fetchIncidentEvents(
  caseName: string,
  sizeLimit?: number,
  options: FetchIncidentEventsOptions = {}
): Promise<SearchResult[]> {
  const sourceFields = options.sourceFields ?? [];
  const fetcher = options.fetcher ?? apiFetch;
  const targetLimit =
    sizeLimit !== undefined
      ? Math.max(1, Math.min(Math.floor(sizeLimit), INCIDENT_TIMELINE_MAX_EVENTS))
      : INCIDENT_TIMELINE_MAX_EVENTS;

  const collected: SearchResult[] = [];
  const seenKeys = new Set<string>();
  let searchAfter: unknown[] | undefined;

  while (collected.length < targetLimit) {
    const pageSize = Math.min(
      INCIDENT_TIMELINE_PAGE_SIZE,
      targetLimit - collected.length
    );
    const body = buildIncidentTimelinePageQuery(
      caseName,
      pageSize,
      sourceFields,
      searchAfter
    );

    const response = await fetcher(SEARCH_DSL_PATH, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(buildDslProxyPayload(body)),
    });

    if (!response.ok) {
      const detail = await response.text().catch(() => '');
      throw new Error(analystLoadErrorMessage('timeline', detail));
    }

    const data = await response.json();
    const hits: Array<SearchResult & { sort?: unknown[] }> =
      data.hits?.hits ?? [];

    for (const hit of hits) {
      const key = `${hit._index}:${hit._id}`;
      if (seenKeys.has(key)) continue;
      seenKeys.add(key);
      collected.push(hit);
    }

    if (hits.length < pageSize || collected.length >= targetLimit) {
      break;
    }

    const nextCursor = hits[hits.length - 1]?.sort;
    if (
      !Array.isArray(nextCursor) ||
      nextCursor.length === 0 ||
      JSON.stringify(nextCursor) === JSON.stringify(searchAfter)
    ) {
      break;
    }
    searchAfter = nextCursor;
  }

  return collected.slice(0, targetLimit);
}
