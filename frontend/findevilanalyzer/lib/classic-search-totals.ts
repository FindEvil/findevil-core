/** Elasticsearch default max_result_window. Classic search pages only inside this. */
export const SEARCH_RESULT_WINDOW = 10_000;

/** Capped match count on Classic search (matches the 10,000 result window). */
export const CLASSIC_TRACK_TOTAL_HITS = SEARCH_RESULT_WINDOW;

export type ClassicSearchPaging = {
  pageableTotal: number;
  pageCount: number;
  maxPageIndex: number;
  showingFrom: number;
  showingTo: number;
  rangeText: string;
};

export function formatRecordCount(
  total: number | null,
  relation?: 'eq' | 'gte'
): string {
  if (total == null) return 'Loading...';
  const str = total.toLocaleString();
  return relation === 'gte' ? `${str}+` : str;
}

export function classicTotalRecordsLabel(
  total: number | null,
  relation: 'eq' | 'gte' = 'eq'
): string {
  return `Total records: ${formatRecordCount(total, relation)}`;
}

function pageableRecordCount(total: number, resultWindow: number): number {
  if (!Number.isFinite(total) || total <= 0) return 0;
  if (!Number.isFinite(resultWindow)) return total;
  return Math.min(total, resultWindow);
}

export function classicSearchFrom(
  pageIndex: number,
  pageSize: number,
  resultWindow: number = SEARCH_RESULT_WINDOW
): number {
  if (pageSize <= 0) return 0;
  const from = Math.max(0, pageIndex) * pageSize;
  if (!Number.isFinite(resultWindow)) return from;
  const maxFrom = Math.max(0, resultWindow - pageSize);
  return Math.min(from, maxFrom);
}

export function classicSearchPaging(
  totalRecords: number | null,
  pageIndex: number,
  pageSize: number,
  resultWindow: number = SEARCH_RESULT_WINDOW
): ClassicSearchPaging {
  const total = totalRecords ?? 0;
  const pageableTotal = pageableRecordCount(total, resultWindow);
  const safeSize = pageSize > 0 ? pageSize : 1;
  const lastByCount =
    pageableTotal === 0 ? 0 : Math.ceil(pageableTotal / safeSize) - 1;
  const lastByWindow = Number.isFinite(resultWindow)
    ? Math.max(0, Math.floor(classicSearchFrom(Number.MAX_SAFE_INTEGER, safeSize, resultWindow) / safeSize))
    : lastByCount;
  const maxPageIndex = Math.max(0, Math.min(lastByCount, lastByWindow));
  const pageCount = pageableTotal === 0 ? 0 : maxPageIndex + 1;
  const clampedIndex = Math.min(Math.max(0, pageIndex), maxPageIndex);

  if (pageableTotal === 0) {
    return {
      pageableTotal,
      pageCount,
      maxPageIndex,
      showingFrom: 0,
      showingTo: 0,
      rangeText: 'Showing 0–0 of 0',
    };
  }

  const from = clampedIndex * safeSize;
  const showingFrom = from + 1;
  const showingTo = Math.min(from + safeSize, pageableTotal);
  const ofClause =
    Number.isFinite(resultWindow) && total > resultWindow
      ? `first ${resultWindow.toLocaleString()}`
      : pageableTotal.toLocaleString();

  return {
    pageableTotal,
    pageCount,
    maxPageIndex,
    showingFrom,
    showingTo,
    rangeText: `Showing ${showingFrom.toLocaleString()}–${showingTo.toLocaleString()} of ${ofClause}`,
  };
}
