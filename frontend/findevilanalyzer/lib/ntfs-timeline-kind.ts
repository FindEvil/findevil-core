export type NtfsTimelineIndexKind =
  | 'mft'
  | 'shellbags'
  | 'lnk'
  | 'usnjrnl'
  | 'logfile';

/** Multi-index search string for the NTFS related-events timeline. */
export const NTFS_TIMELINE_INDICES = 'mft,usnjrnl,shellbags,lnk,logfile';

/** Build the search_dsl body for NTFS related-events timeline joins. */
export function buildNtfsTimelineQuery(
  referenceNumber: string,
  caseName?: string | null,
  systemName?: string | null,
): Record<string, unknown> {
  const must: Record<string, unknown>[] = [];
  if (caseName) {
    must.push({ term: { case_name: caseName } });
  }
  if (systemName) {
    must.push({ term: { system_name: systemName } });
  }
  return {
    query: {
      bool: {
        ...(must.length ? { must } : {}),
        should: [
          { term: { reference_number: referenceNumber } },
          { term: { 'unmapped.mft_reference': referenceNumber } },
          { term: { 'unmapped.mft_reference.keyword': referenceNumber } },
          { term: { 'unmapped.reference_number.keyword': referenceNumber } },
          { term: { 'unmapped.source_mft_reference': referenceNumber } },
          { term: { 'unmapped.source_mft_reference.keyword': referenceNumber } },
        ],
        minimum_should_match: 1,
      },
    },
    size: 100,
    sort: [{ '@timestamp': 'asc' }],
  };
}

/** Classify an Elasticsearch `_index` for the NTFS related-events timeline. */
export function timelineIndexKind(index: string): NtfsTimelineIndexKind {
  const lower = (index || '').toLowerCase();
  if (lower === 'mft' || lower.startsWith('mft')) return 'mft';
  if (lower === 'shellbags' || lower.startsWith('shellbags')) return 'shellbags';
  if (lower === 'lnk' || lower.startsWith('lnk')) return 'lnk';
  if (lower === 'logfile' || lower.startsWith('logfile')) return 'logfile';
  return 'usnjrnl';
}
