import type { SearchResult } from '@/components/SearchResults';
import { apiFetch } from '@/lib/api-client';

export type TriageTagLetter = 'm' | 's' | 'g';

/** Stable key for RecordTag maps; matches Django `record_tag_key` and `recordCommentPresenceKey`. */
export function recordTagKey(esIndex: string, esDocId: string): string {
  return `${encodeURIComponent(esIndex)}::${encodeURIComponent(esDocId)}`;
}

export async function fetchRecordTagsLookup(
  caseId: number,
  records: Array<{ es_index: string; es_doc_id: string }>
): Promise<Record<string, string[]>> {
  if (records.length === 0) return {};
  const chunkSize = 500;
  const out: Record<string, string[]> = {};
  for (let i = 0; i < records.length; i += chunkSize) {
    const slice = records.slice(i, i + chunkSize);
    const res = await apiFetch(`/api/organizations/${caseId}/record-tags/lookup/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ records: slice }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err as { error?: string }).error || res.statusText);
    }
    const data = (await res.json()) as { tags?: Record<string, string[]> };
    Object.assign(out, data.tags ?? {});
  }
  return out;
}

export function overlayPostgresRecordTags(
  rows: SearchResult[],
  tagsByKey: Record<string, string[]>
): SearchResult[] {
  if (rows.length === 0 || Object.keys(tagsByKey).length === 0) {
    return rows;
  }
  return rows.map((row) => {
    const key = recordTagKey(String(row._index || ''), String(row._id || ''));
    const pgTags = tagsByKey[key];
    if (!pgTags || pgTags.length === 0) {
      return row;
    }
    return {
      ...row,
      _source: {
        ...row._source,
        tags: pgTags,
      },
    };
  });
}

export interface RecordTagBulkUpdateItem {
  es_index: string;
  es_doc_id: string;
  tag: TriageTagLetter | null;
  event_timestamp?: string | null;
  system_name?: string | null;
}

export async function bulkSaveRecordTags(
  caseId: number,
  updates: RecordTagBulkUpdateItem[]
): Promise<{ updated: number; deleted: number }> {
  if (updates.length === 0) return { updated: 0, deleted: 0 };
  const chunkSize = 200;
  let updated = 0;
  let deleted = 0;
  for (let i = 0; i < updates.length; i += chunkSize) {
    const slice = updates.slice(i, i + chunkSize);
    const res = await apiFetch(`/api/organizations/${caseId}/record-tags/bulk/`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updates: slice }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error((err as { error?: string }).error || res.statusText);
    }
    const data = (await res.json()) as { updated?: number; deleted?: number };
    updated += data.updated ?? 0;
    deleted += data.deleted ?? 0;
  }
  return { updated, deleted };
}

export async function fetchIncidentTimelineFromRecordTags(
  caseId: number,
  sizeLimit?: number
): Promise<{ hits: SearchResult[]; hasPostgresTags: boolean }> {
  const params = new URLSearchParams();
  if (sizeLimit !== undefined) {
    params.set('limit', String(Math.max(1, Math.floor(sizeLimit))));
  }
  const qs = params.toString();
  const path = `/api/organizations/${caseId}/record-tags/timeline/${qs ? `?${qs}` : ''}`;
  const res = await apiFetch(path);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || res.statusText);
  }
  const data = (await res.json()) as {
    hits?: SearchResult[];
    has_postgres_tags?: boolean;
  };
  return {
    hits: Array.isArray(data.hits) ? data.hits : [],
    hasPostgresTags: Boolean(data.has_postgres_tags),
  };
}
