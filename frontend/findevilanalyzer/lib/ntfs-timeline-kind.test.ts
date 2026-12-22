import { describe, expect, it } from 'vitest';
import {
  buildNtfsTimelineQuery,
  NTFS_TIMELINE_INDICES,
  timelineIndexKind,
} from './ntfs-timeline-kind';

describe('timelineIndexKind', () => {
  it('includes logfile in the related-events query string', () => {
    expect(NTFS_TIMELINE_INDICES.split(',')).toEqual(
      expect.arrayContaining(['mft', 'usnjrnl', 'shellbags', 'lnk', 'logfile']),
    );
  });

  it('treats logfile as its own kind, not usnjrnl', () => {
    expect(timelineIndexKind('logfile')).toBe('logfile');
    expect(timelineIndexKind('logfile-000001')).toBe('logfile');
    expect(timelineIndexKind('logfile')).not.toBe('usnjrnl');
  });

  it('keeps existing NTFS kinds', () => {
    expect(timelineIndexKind('mft')).toBe('mft');
    expect(timelineIndexKind('usnjrnl')).toBe('usnjrnl');
    expect(timelineIndexKind('shellbags')).toBe('shellbags');
    expect(timelineIndexKind('lnk')).toBe('lnk');
  });
});

describe('buildNtfsTimelineQuery', () => {
  it('scopes related-events joins to case and system', () => {
    const body = buildNtfsTimelineQuery('114608-26', 'contoso', 'WS-01');
    const boolQuery = (body.query as { bool: { must: unknown[] } }).bool;
    expect(boolQuery.must).toEqual([
      { term: { case_name: 'contoso' } },
      { term: { system_name: 'WS-01' } },
    ]);
  });

  it('queries keyword subfields for unmapped reference numbers', () => {
    const body = buildNtfsTimelineQuery('114608-26', 'contoso', 'WS-01');
    const should = (body.query as { bool: { should: unknown[] } }).bool.should;
    expect(should).toContainEqual({
      term: { 'unmapped.reference_number.keyword': '114608-26' },
    });
    expect(should).toContainEqual({
      term: { 'unmapped.mft_reference.keyword': '114608-26' },
    });
    expect(should).toContainEqual({
      term: { 'unmapped.source_mft_reference.keyword': '114608-26' },
    });
  });
});
