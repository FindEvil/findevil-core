import { describe, expect, it } from 'vitest';
import type { SearchResult } from '@/components/SearchResults';
import { calculateTimeRange } from '@/lib/classic-search-body';
import {
  buildAroundEventSearchHref,
  buildGapSearchHref,
  buildIncidentTimelineItems,
  buildTimelineCsv,
  buildTimelineMarkdown,
  formatCompactHostName,
  formatEventDelta,
  formatGapDuration,
  isSentinelTimestamp,
  parseIncidentTimestampMs,
  partitionDatedAndUndatedEvents,
  summarizeTimelineDates,
} from '@/lib/incident-timeline-model';

function makeEvent(
  id: string,
  timestamp: string,
  overrides: Partial<SearchResult['_source']> = {},
  index = 'evtx'
): SearchResult {
  return {
    _id: id,
    _index: index,
    _source: {
      '@timestamp': timestamp,
      case_name: 'beta-ir',
      system_name: '20260909154554-LELCO1D-MAORTI1',
      tags: ['m'],
      message: `Event ${id}`,
      ...overrides,
    },
  };
}

describe('incident-timeline-model', () => {
  it('treats naive timestamps as UTC so mixed Z/naive events never produce phantom 7h gaps', () => {
    const a = parseIncidentTimestampMs('2026-08-27T11:32:24Z');
    const b = parseIncidentTimestampMs('2026-08-27T11:32:25');
    expect(a).not.toBeNull();
    expect(b).not.toBeNull();
    expect(b! - a!).toBe(1000);
  });

  it('partitions 1700-01-01 / 1601 / 1970 sentinel records into undated', () => {
    expect(isSentinelTimestamp('1700-01-01T00:00:00Z')).toBe(true);
    expect(isSentinelTimestamp('1601-01-01T00:00:00')).toBe(true);
    expect(isSentinelTimestamp('1970-01-01T00:00:00Z')).toBe(true);
    expect(isSentinelTimestamp('')).toBe(true);
    expect(isSentinelTimestamp('2026-08-27T11:32:24Z')).toBe(false);

    const { dated, undated } = partitionDatedAndUndatedEvents([
      makeEvent('u1', '1700-01-01T00:00:00'),
      makeEvent('e2', '2026-08-27T12:00:00Z'),
      makeEvent('e1', '2026-05-30T08:00:00Z'),
    ]);
    expect(dated.map((e) => e._id)).toEqual(['e1', 'e2']);
    expect(undated.map((e) => e._id)).toEqual(['u1']);
  });

  it('strips KAPE capture timestamp prefixes for compact host display', () => {
    expect(formatCompactHostName('20260909154554-LELCO1D-MAORTI1')).toBe('LELCO1D-MAORTI1');
    expect(formatCompactHostName('WS-01')).toBe('WS-01');
  });

  it('formats gap durations with correct singular/plural grammar and compound units', () => {
    expect(formatGapDuration(60 * 60 * 1000)).toBe('1 hour');
    expect(formatGapDuration(2 * 60 * 60 * 1000)).toBe('2 hours');
    expect(formatGapDuration(134 * 60 * 1000)).toBe('2h 14m');
    expect(formatGapDuration(24 * 60 * 60 * 1000)).toBe('1 day');
    expect(formatGapDuration(13 * 24 * 60 * 60 * 1000)).toBe('13 days');
    expect(formatEventDelta(1000)).toBe('+1s');
    expect(formatEventDelta(240_000)).toBe('+4m');
  });

  it('builds chronological gaps with valid earlier->later window in both asc and desc modes', () => {
    const events = [
      makeEvent('1', '2026-08-27T10:00:00Z'),
      makeEvent('2', '2026-08-27T10:00:01'),
      makeEvent('3', '2026-08-27T12:15:00Z'),
    ];
    const ascItems = buildIncidentTimelineItems(events, {
      gapThresholdMs: 60 * 60 * 1000,
      order: 'asc',
    });
    const ascGap = ascItems.find((i) => i.type === 'gap');
    expect(ascGap).toMatchObject({
      type: 'gap',
      startTs: '2026-08-27T10:00:01.000Z',
      endTs: '2026-08-27T12:15:00.000Z',
      isMajor: false,
    });
    const secondEvent = ascItems.filter((i) => i.type === 'event')[1];
    expect(secondEvent.deltaFromPrevMs).toBe(1000);

    const descItems = buildIncidentTimelineItems(events, {
      gapThresholdMs: 60 * 60 * 1000,
      order: 'desc',
    });
    const descGap = descItems.find((i) => i.type === 'gap');
    expect(descGap).toMatchObject({
      type: 'gap',
      startTs: '2026-08-27T10:00:01.000Z',
      endTs: '2026-08-27T12:15:00.000Z',
    });
  });

  it('summarizes per-day counts and verdicts', () => {
    const summary = summarizeTimelineDates([
      makeEvent('1', '2026-08-27T10:00:00Z', { tags: ['m'] }),
      makeEvent('2', '2026-08-27T11:00:00Z', { tags: ['s'] }),
    ]);
    expect(summary).toEqual([
      {
        date: '2026-08-27',
        count: 2,
        maliciousCount: 1,
        suspiciousCount: 1,
        hostCount: 1,
      },
    ]);
  });

  it('builds valid Search deep-links for gaps and around-event pivots', () => {
    const gapHref = buildGapSearchHref(
      '6',
      { startTs: '2026-08-27T10:00:00Z', endTs: '2026-08-27T12:00:00Z' },
      ['20260909154554-LELCO1D-MAORTI1']
    );
    const gapQs = new URL(gapHref, 'http://localhost').searchParams;
    expect(gapQs.get('time')).toBe('2026-08-27T11:00:00.000Z');
    expect(gapQs.get('range')).toBe('60');
    expect(gapQs.get('hs')).toContain('LELCO1D-MAORTI1');

    const aroundHref = buildAroundEventSearchHref('6', '2026-08-27T10:00:00', 'WS-01', 15);
    const aroundQs = new URL(aroundHref, 'http://localhost').searchParams;
    expect(aroundQs.get('time')).toBe('2026-08-27T10:00:00.000Z');
    expect(aroundQs.get('range')).toBe('15');
  });

  it('computes calculateTimeRange safely across midnight and multi-day windows', () => {
    const range = calculateTimeRange('2026-08-27T01:00:00Z', 180);
    expect(range.before).toBe('2026-08-26T22:00:00.000Z');
    expect(range.after).toBe('2026-08-27T04:00:00.000Z');
  });

  it('exports CSV and Markdown Statement of Facts with inline analyst notes', () => {
    const dated = [makeEvent('1', '2026-08-27T10:00:00Z', { message: 'ScreenConnect installed' })];
    const undated = [makeEvent('u1', '1700-01-01T00:00:00', { message: 'Orphaned key' })];
    const comments = {
      'evtx::1': {
        body: 'Confirmed attacker RMM',
        count: 2,
        author: { username: 'alice', first_name: 'Alice', last_name: '', avatar_url: null },
        created_at: '2026-08-27T10:05:00Z',
      },
    };
    const csv = buildTimelineCsv(dated, undated, comments);
    expect(csv).toContain('Timestamp (UTC),Verdict,Host,Artifact,Summary,Path,Analyst Notes');
    expect(csv).toContain('2026-08-27 10:00:00,Malicious,LELCO1D-MAORTI1');
    expect(csv).toContain('Confirmed attacker RMM (+1 more)');
    expect(csv).toContain('Undated (1700-01-01T00:00:00)');

    const md = buildTimelineMarkdown('Beta IR', dated, undated, comments);
    expect(md).toContain('# Incident Timeline — Beta IR');
    expect(md).toContain('## 2026-08-27 (1)');
    expect(md).toContain('> Note: Confirmed attacker RMM');
    expect(md).toContain('## Undated / Unverified Timestamps (1)');
  });
});
