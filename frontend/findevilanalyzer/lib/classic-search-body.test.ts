import { describe, expect, it } from 'vitest';
import { buildClassicElasticsearchBody } from '@/lib/classic-search-body';
import { CLASSIC_TRACK_TOTAL_HITS } from '@/lib/classic-search-totals';

describe('buildClassicElasticsearchBody', () => {
  it('places scope, search term, time range, tag, and field filters in bool.filter', () => {
    const body = buildClassicElasticsearchBody({
      pageSize: 50,
      pageIndex: 1,
      systemName: 'WS-01',
      caseName: 'contoso',
      searchTerm: 'powershell.exe',
      stableTimeRangeFilter: {
        timestamp: '2026-01-01T12:30:00Z',
        minutes: 5,
      },
      stableDateRange: {
        from: new Date('2026-01-01T00:00:00.000Z'),
        to: new Date('2026-01-02T00:00:00.000Z'),
      },
      tagFilter: 'm,s',
      hostnameRules: [
        { id: 'h1', op: 'eq', value: 'WS-01' },
        { id: 'h2', op: 'ne', value: 'DC-01' },
      ],
      fieldRules: [
        { id: 'f1', field: 'file.name', op: 'eq', value: 'evil.exe' },
        { id: 'f2', field: 'process.name', op: 'ne', value: 'svchost.exe' },
      ],
      sourceFields: ['@timestamp', 'case_name'],
    });

    expect(body.size).toBe(50);
    expect(body.from).toBe(50);
    expect(body.track_total_hits).toBe(CLASSIC_TRACK_TOTAL_HITS);
    expect(body._source).toEqual(['@timestamp', 'case_name']);

    const boolQuery = (body.query as { bool: Record<string, unknown[]> }).bool;
    expect(boolQuery.must).toBeUndefined();
    expect(boolQuery.filter).toHaveLength(8);
    expect(boolQuery.filter).toContainEqual({ term: { system_name: 'WS-01' } });
    expect(boolQuery.filter).toContainEqual({ term: { case_name: 'contoso' } });
    expect(boolQuery.must_not).toHaveLength(2);
  });

  it('omits must and must_not when search term and exclusions are empty', () => {
    const body = buildClassicElasticsearchBody({
      pageSize: 20,
      pageIndex: 0,
      systemName: null,
      caseName: 'contoso',
      searchTerm: '   ',
      stableTimeRangeFilter: null,
      stableDateRange: undefined,
      tagFilter: 'all',
      hostnameRules: [],
      fieldRules: [],
      sourceFields: ['@timestamp'],
    });

    const boolQuery = (body.query as { bool: Record<string, unknown[]> }).bool;
    expect(boolQuery.must).toBeUndefined();
    expect(boolQuery.must_not).toBeUndefined();
    expect(boolQuery.filter).toEqual([{ term: { case_name: 'contoso' } }]);
  });
});
