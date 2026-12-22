import type { DateRange } from 'react-day-picker';
import { buildClassicSearchQueryClause } from '@/lib/classic-search-query';
import {
  CLASSIC_TRACK_TOTAL_HITS,
  classicSearchFrom,
} from '@/lib/classic-search-totals';
import {
  fieldFilterRulesToClauses,
  hostnameRulesToClauses,
  type FieldFilterRule,
  type HostnameFilterRule,
} from '@/lib/field-filters';

export const TAG_FILTER_LETTERS = ['m', 's', 'g'] as const;
export type TagFilterLetter = (typeof TAG_FILTER_LETTERS)[number];

function isTagFilterLetter(value: string): value is TagFilterLetter {
  return (TAG_FILTER_LETTERS as readonly string[]).includes(value);
}

/** Normalize URL `tag=` — `all` | `tagged` | comma-joined `m,s,g` (order m→s→g). */
export function normalizeTagFilterParam(raw: string | null | undefined): string {
  const value = (raw || 'all').trim().toLowerCase();
  if (!value || value === 'all') return 'all';
  if (value === 'tagged') return 'tagged';
  const letters = [
    ...new Set(
      value
        .split(',')
        .map((t) => t.trim())
        .filter(isTagFilterLetter)
    ),
  ].sort(
    (a, b) =>
      TAG_FILTER_LETTERS.indexOf(a) - TAG_FILTER_LETTERS.indexOf(b)
  );
  if (letters.length === 0) return 'all';
  return letters.join(',');
}

export function tagFilterLetters(tagFilter: string): TagFilterLetter[] {
  const normalized = normalizeTagFilterParam(tagFilter);
  if (normalized === 'all' || normalized === 'tagged') return [];
  return normalized.split(',').filter(isTagFilterLetter);
}

export function buildTagFilterClause(tagFilter: string): object | null {
  const normalized = normalizeTagFilterParam(tagFilter);
  if (normalized === 'all') return null;
  if (normalized === 'tagged') {
    // Cover keyword (EVTX) and text+keyword (MFT/USN) mappings.
    return {
      bool: {
        should: [
          { exists: { field: 'tags' } },
          { exists: { field: 'tags.keyword' } },
        ],
        minimum_should_match: 1,
      },
    };
  }
  const letters = tagFilterLetters(normalized);
  if (letters.length === 0) return null;
  // OR across selected tags; query both tags and tags.keyword for mixed mappings.
  return {
    bool: {
      should: [
        { terms: { tags: letters } },
        { terms: { 'tags.keyword': letters } },
      ],
      minimum_should_match: 1,
    },
  };
}

function formatDateTimeForES(date: Date): string {
  return date.toISOString();
}

export function calculateTimeRange(timestamp: string, minutes: number) {
  const raw = (timestamp || '').trim();
  const hasOffset = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(raw);
  const normalized = raw.includes('T') && !hasOffset ? `${raw}Z` : raw;
  const centerMs = Date.parse(normalized);
  if (Number.isFinite(centerMs)) {
    const deltaMs = Math.max(0, minutes) * 60_000;
    return {
      before: new Date(centerMs - deltaMs).toISOString(),
      after: new Date(centerMs + deltaMs).toISOString(),
    };
  }
  return { before: raw, after: raw };
}

export interface BuildClassicElasticsearchBodyArgs {
  pageSize: number;
  pageIndex: number;
  systemName: string | null;
  caseName?: string;
  searchTerm: string;
  stableTimeRangeFilter: {
    timestamp: string;
    minutes: number;
  } | null;
  stableDateRange: DateRange | undefined;
  tagFilter: string;
  hostnameRules: HostnameFilterRule[];
  fieldRules: FieldFilterRule[];
  sourceFields: readonly string[];
  sortOrder?: 'desc' | 'asc';
  includeUndated?: boolean;
}

export function buildClassicElasticsearchBody(
  params: BuildClassicElasticsearchBodyArgs
): Record<string, unknown> {
  const {
    pageSize,
    pageIndex,
    systemName,
    caseName,
    searchTerm,
    stableTimeRangeFilter,
    stableDateRange,
    tagFilter,
    hostnameRules,
    fieldRules,
    sourceFields,
    sortOrder = 'desc',
    includeUndated = true,
  } = params;

  const hostClauses = hostnameRulesToClauses(hostnameRules);
  const fieldClauses = fieldFilterRulesToClauses(fieldRules);

  const trimmedSearch = searchTerm.trim();
  const tagClause = buildTagFilterClause(tagFilter);
  const filter: object[] = [
    ...(systemName ? [{ term: { system_name: systemName } }] : []),
    ...(caseName ? [{ term: { case_name: caseName } }] : []),
    ...(trimmedSearch ? [buildClassicSearchQueryClause(trimmedSearch)] : []),
    ...(stableTimeRangeFilter
      ? [
          {
            range: {
              '@timestamp': {
                gte: calculateTimeRange(
                  stableTimeRangeFilter.timestamp,
                  stableTimeRangeFilter.minutes
                ).before,
                lte: calculateTimeRange(
                  stableTimeRangeFilter.timestamp,
                  stableTimeRangeFilter.minutes
                ).after,
              },
            },
          },
        ]
      : []),
    ...(stableDateRange?.from || stableDateRange?.to
      ? [
          {
            range: {
              '@timestamp': {
                ...(stableDateRange.from && {
                  gte: formatDateTimeForES(stableDateRange.from),
                }),
                ...(stableDateRange.to && {
                  lte: formatDateTimeForES(stableDateRange.to),
                }),
              },
            },
          },
        ]
      : []),
    ...(tagClause ? [tagClause] : []),
    ...(!includeUndated && !stableTimeRangeFilter && !stableDateRange?.from && !stableDateRange?.to
      ? [{ range: { '@timestamp': { gte: '1975-01-01T00:00:00Z' } } }]
      : []),
    ...hostClauses.must,
    ...fieldClauses.must,
  ];

  const must_not: object[] = [...hostClauses.must_not, ...fieldClauses.must_not];

  return {
    size: pageSize,
    from: classicSearchFrom(pageIndex, pageSize),
    sort: [{ '@timestamp': { order: sortOrder } }],
    track_total_hits: CLASSIC_TRACK_TOTAL_HITS,
    _source: sourceFields,
    query: {
      bool: {
        ...(filter.length > 0 ? { filter } : {}),
        ...(must_not.length > 0 ? { must_not } : {}),
      },
    },
  };
}
