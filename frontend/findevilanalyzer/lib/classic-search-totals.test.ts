import { describe, expect, it } from 'vitest';
import {
  SEARCH_RESULT_WINDOW,
  classicSearchFrom,
  classicSearchPaging,
  classicTotalRecordsLabel,
  formatRecordCount,
} from './classic-search-totals';

describe('classicTotalRecordsLabel', () => {
  it('names the exact Classic-search match count', () => {
    expect(classicTotalRecordsLabel(200_000)).toBe('Total records: 200,000');
  });

  it('shows loading when the count is not in yet', () => {
    expect(classicTotalRecordsLabel(null)).toBe('Total records: Loading...');
  });

  it('shows N+ when relation is gte', () => {
    expect(classicTotalRecordsLabel(10_000, 'gte')).toBe('Total records: 10,000+');
  });
});

describe('formatRecordCount', () => {
  it('keeps ES|QL capped counts as N+', () => {
    expect(formatRecordCount(10_000, 'gte')).toBe('10,000+');
  });

  it('shows an exact count when relation is eq', () => {
    expect(formatRecordCount(847, 'eq')).toBe('847');
  });
});

describe('classicSearchPaging', () => {
  it('uses the full match set when it fits in the result window', () => {
    const paging = classicSearchPaging(847, 0, 20);
    expect(paging.pageableTotal).toBe(847);
    expect(paging.pageCount).toBe(43);
    expect(paging.maxPageIndex).toBe(42);
    expect(paging.rangeText).toBe('Showing 1–20 of 847');
  });

  it('caps paging at the first 10,000 when the match set is larger', () => {
    const paging = classicSearchPaging(200_000, 0, 20);
    expect(paging.pageableTotal).toBe(SEARCH_RESULT_WINDOW);
    expect(paging.pageCount).toBe(500);
    expect(paging.maxPageIndex).toBe(499);
    expect(paging.rangeText).toBe('Showing 1–20 of first 10,000');
  });

  it('does not say “first” when the match set is exactly the window', () => {
    expect(classicSearchPaging(10_000, 0, 20).rangeText).toBe(
      'Showing 1–20 of 10,000'
    );
  });

  it('clamps Last page to the result window', () => {
    const last = classicSearchPaging(200_000, 499, 20);
    expect(last.showingFrom).toBe(9_981);
    expect(last.showingTo).toBe(10_000);
    expect(last.rangeText).toBe('Showing 9,981–10,000 of first 10,000');
  });

  it('does not offer a Last page whose from+size would exceed the window', () => {
    const last = classicSearchPaging(200_000, 200, 60);
    expect(last.maxPageIndex).toBe(165);
    expect(last.showingFrom).toBe(9_901);
    expect(last.showingTo).toBe(9_960);
    expect(classicSearchFrom(165, 60)).toBe(9_900);
  });

  it('does not apply the Classic window when resultWindow is unbounded', () => {
    const paging = classicSearchPaging(12_000, 500, 20, Number.POSITIVE_INFINITY);
    expect(paging.pageableTotal).toBe(12_000);
    expect(paging.maxPageIndex).toBe(599);
    expect(paging.rangeText).toBe('Showing 10,001–10,020 of 12,000');
  });
});

describe('classicSearchFrom', () => {
  it('never asks Elasticsearch for an offset past the result window', () => {
    expect(classicSearchFrom(600, 20)).toBe(9_980);
  });
});
