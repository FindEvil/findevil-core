import type { SearchResult } from '@/components/SearchResults';
import { getArtifactInfo, resolveArtifactIndexForDetails } from '@/lib/artifacts';
import { getEvtxEventId } from '@/lib/evtx-normalize';
import { formatters } from '@/lib/formatters';
import { orgSearchHref } from '@/lib/org-search-href';
import {
  recordCommentPresenceKey,
  type LatestCommentPreview,
} from '@/lib/record-comment-keys';

/** KAPE-style capture folder prefix: YYYYMMDDHHMMSS-HOSTNAME */
const COLLECTION_PREFIX_RE = /^\d{14}-/;
const TZ_SUFFIX_RE = /(?:Z|[+-]\d{2}:?\d{2})$/i;

export const MIN_VALID_TIMELINE_YEAR = 1980;
export const MAJOR_GAP_THRESHOLD_MS = 24 * 60 * 60 * 1000;

/**
 * Parse an ISO timestamp consistently in UTC.
 * Timestamps without a timezone suffix (common across mixed EVTX/Registry/MFT
 * parsers) are treated as UTC instead of local browser time — preventing phantom
 * timezone-offset gaps (e.g. 7 hours in PDT).
 */
export function parseIncidentTimestampMs(
  ts: string | null | undefined
): number | null {
  if (!ts || typeof ts !== 'string') return null;
  let raw = ts.trim();
  if (!raw) return null;
  // Normalize space-separated timestamps like "2026-08-27 11:32:25" to ISO.
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}/.test(raw)) {
    raw = raw.replace(' ', 'T');
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    raw = `${raw}T00:00:00Z`;
  } else if (raw.includes('T') && !TZ_SUFFIX_RE.test(raw)) {
    raw = `${raw}Z`;
  }
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? ms : null;
}

/** True for missing, invalid, or placeholder sentinel timestamps (1601/1700/1970). */
export function isSentinelTimestamp(ts: string | null | undefined): boolean {
  const ms = parseIncidentTimestampMs(ts);
  if (ms === null) return true;
  return new Date(ms).getUTCFullYear() < MIN_VALID_TIMELINE_YEAR;
}

/** Format an ISO timestamp as `YYYY-MM-DD HH:MM:SS` in UTC. */
export function formatIncidentUtcTimestamp(ts: string | null | undefined): string {
  const ms = parseIncidentTimestampMs(ts);
  if (ms === null) return '';
  return new Date(ms).toISOString().slice(0, 19).replace('T', ' ');
}

/** Format just the time part as `HH:MM:SS` in UTC. */
export function formatIncidentUtcTime(ts: string | null | undefined): string {
  const ms = parseIncidentTimestampMs(ts);
  if (ms === null) return '';
  return new Date(ms).toISOString().slice(11, 19);
}

/** Format the UTC calendar date part as `YYYY-MM-DD`. */
export function getIncidentUtcDatePart(ts: string | null | undefined): string {
  const ms = parseIncidentTimestampMs(ts);
  if (ms === null) return '';
  return new Date(ms).toISOString().slice(0, 10);
}

/** Short display label for a host, stripping KAPE `YYYYMMDDHHMMSS-` capture prefix. */
export function formatCompactHostName(host: string | null | undefined): string {
  const raw = String(host || '').trim();
  if (!raw) return '';
  return raw.replace(COLLECTION_PREFIX_RE, '') || raw;
}

function pluralize(value: number, unit: string): string {
  return `${value} ${unit}${value === 1 ? '' : 's'}`;
}

/** Readable duration for quiet gaps between events (fixes `1 hours` grammar). */
export function formatGapDuration(ms: number): string {
  const abs = Math.max(0, Math.round(ms));
  const totalSeconds = Math.round(abs / 1000);
  if (totalSeconds < 60) return pluralize(totalSeconds, 'second');

  const totalMinutes = Math.round(abs / 60_000);
  if (totalMinutes < 60) return pluralize(totalMinutes, 'minute');

  const totalHours = Math.floor(totalMinutes / 60);
  const remMinutes = totalMinutes % 60;
  if (totalHours < 24) {
    if (remMinutes === 0) return pluralize(totalHours, 'hour');
    return `${totalHours}h ${remMinutes}m`;
  }

  const days = Math.floor(totalHours / 24);
  const remHours = totalHours % 24;
  if (remHours === 0) return pluralize(days, 'day');
  return `${days}d ${remHours}h`;
}

/** Compact relative delta between adjacent events on the same day (`+1s`, `+4m`, `+2h`). */
export function formatEventDelta(ms: number): string {
  const abs = Math.max(0, Math.round(ms));
  if (abs === 0) return '+0s';
  const totalSeconds = Math.round(abs / 1000);
  if (totalSeconds < 60) return `+${totalSeconds}s`;
  const totalMinutes = Math.round(abs / 60_000);
  if (totalMinutes < 60) return `+${totalMinutes}m`;
  const totalHours = Math.floor(totalMinutes / 60);
  const remMinutes = totalMinutes % 60;
  if (totalHours < 24) {
    return remMinutes > 0 ? `+${totalHours}h ${remMinutes}m` : `+${totalHours}h`;
  }
  const days = Math.floor(totalHours / 24);
  return `+${days}d`;
}

/** Human-friendly UTC date heading, e.g. `Thursday, Aug 27, 2026`. */
export function formatDateHeading(dateYmd: string): string {
  const ms = Date.parse(`${dateYmd}T00:00:00Z`);
  if (!Number.isFinite(ms)) return dateYmd;
  return new Intl.DateTimeFormat('en-US', {
    weekday: 'long',
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    timeZone: 'UTC',
  }).format(new Date(ms));
}

/** Short date label for chips/KPIs, e.g. `Aug 27`. */
export function formatShortDate(dateYmd: string, includeYear = false): string {
  const ms = Date.parse(`${dateYmd}T00:00:00Z`);
  if (!Number.isFinite(ms)) return dateYmd;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    ...(includeYear ? { year: 'numeric' } : {}),
    timeZone: 'UTC',
  }).format(new Date(ms));
}

export function partitionDatedAndUndatedEvents(events: SearchResult[]): {
  dated: SearchResult[];
  undated: SearchResult[];
} {
  const dated: Array<{ event: SearchResult; ms: number }> = [];
  const undated: SearchResult[] = [];

  for (const event of events) {
    const ts = event._source?.['@timestamp'];
    if (isSentinelTimestamp(ts)) {
      undated.push(event);
      continue;
    }
    const ms = parseIncidentTimestampMs(ts);
    if (ms === null) {
      undated.push(event);
    } else {
      dated.push({ event, ms });
    }
  }

  dated.sort((a, b) => a.ms - b.ms);
  return {
    dated: dated.map((d) => d.event),
    undated,
  };
}

export type TimelineDateSummary = {
  date: string;
  count: number;
  maliciousCount: number;
  suspiciousCount: number;
  hostCount: number;
};

export function summarizeTimelineDates(datedEvents: SearchResult[]): TimelineDateSummary[] {
  const map = new Map<
    string,
    { count: number; maliciousCount: number; suspiciousCount: number; hosts: Set<string> }
  >();
  for (const event of datedEvents) {
    const date = getIncidentUtcDatePart(event._source?.['@timestamp']);
    if (!date) continue;
    let bucket = map.get(date);
    if (!bucket) {
      bucket = { count: 0, maliciousCount: 0, suspiciousCount: 0, hosts: new Set() };
      map.set(date, bucket);
    }
    bucket.count += 1;
    const tags = event._source?.tags ?? [];
    if (tags.includes('m')) bucket.maliciousCount += 1;
    else if (tags.includes('s')) bucket.suspiciousCount += 1;
    const host = String(event._source?.system_name || '').trim();
    if (host) bucket.hosts.add(formatCompactHostName(host));
  }
  return Array.from(map.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([date, info]) => ({
      date,
      count: info.count,
      maliciousCount: info.maliciousCount,
      suspiciousCount: info.suspiciousCount,
      hostCount: info.hosts.size,
    }));
}

export type IncidentTimelineItem =
  | {
      type: 'date';
      date: string;
      eventCount: number;
      hostCount: number;
    }
  | {
      type: 'gap';
      ms: number;
      /** Chronologically earlier ISO timestamp (UTC). */
      startTs: string;
      /** Chronologically later ISO timestamp (UTC). */
      endTs: string;
      isMajor: boolean;
    }
  | {
      type: 'event';
      event: SearchResult;
      /** Milliseconds since the chronologically previous event on the same UTC date. */
      deltaFromPrevMs: number | null;
    };

export function buildIncidentTimelineItems(
  datedEvents: SearchResult[],
  opts: { gapThresholdMs: number | null; order: 'asc' | 'desc' }
): IncidentTimelineItem[] {
  const { gapThresholdMs, order } = opts;

  // Always sort chronologically ascending first so delta & gap math are consistent.
  const chronological = [...datedEvents].sort((a, b) => {
    const aMs = parseIncidentTimestampMs(a._source?.['@timestamp']) ?? 0;
    const bMs = parseIncidentTimestampMs(b._source?.['@timestamp']) ?? 0;
    return aMs - bMs;
  });

  const dateStats = new Map<string, { eventCount: number; hosts: Set<string> }>();
  for (const event of chronological) {
    const date = getIncidentUtcDatePart(event._source?.['@timestamp']);
    if (!date) continue;
    let stat = dateStats.get(date);
    if (!stat) {
      stat = { eventCount: 0, hosts: new Set() };
      dateStats.set(date, stat);
    }
    stat.eventCount += 1;
    const host = String(event._source?.system_name || '').trim();
    if (host) stat.hosts.add(formatCompactHostName(host));
  }

  // Compute same-day deltaFromPrevMs for every event while ascending.
  const deltaByKey = new Map<string, number | null>();
  for (let i = 0; i < chronological.length; i++) {
    const ev = chronological[i];
    const key = `${ev._index}:${ev._id}`;
    if (i === 0) {
      deltaByKey.set(key, null);
      continue;
    }
    const prev = chronological[i - 1];
    const prevDate = getIncidentUtcDatePart(prev._source?.['@timestamp']);
    const curDate = getIncidentUtcDatePart(ev._source?.['@timestamp']);
    if (prevDate !== curDate) {
      deltaByKey.set(key, null);
      continue;
    }
    const prevMs = parseIncidentTimestampMs(prev._source?.['@timestamp']);
    const curMs = parseIncidentTimestampMs(ev._source?.['@timestamp']);
    deltaByKey.set(key, prevMs !== null && curMs !== null ? Math.max(0, curMs - prevMs) : null);
  }

  const ordered = order === 'desc' ? [...chronological].reverse() : chronological;
  const items: IncidentTimelineItem[] = [];
  let lastDate = '';
  let prevEvent: SearchResult | null = null;

  for (let i = 0; i < ordered.length; i++) {
    const event = ordered[i];
    const curDate = getIncidentUtcDatePart(event._source?.['@timestamp']);
    const curMs = parseIncidentTimestampMs(event._source?.['@timestamp']) ?? 0;

    if (prevEvent && gapThresholdMs !== null && gapThresholdMs > 0) {
      const prevMs = parseIncidentTimestampMs(prevEvent._source?.['@timestamp']) ?? 0;
      const diffMs = Math.abs(curMs - prevMs);
      if (diffMs >= gapThresholdMs) {
        const earlierMs = Math.min(prevMs, curMs);
        const laterMs = Math.max(prevMs, curMs);
        items.push({
          type: 'gap',
          ms: diffMs,
          startTs: new Date(earlierMs).toISOString(),
          endTs: new Date(laterMs).toISOString(),
          isMajor: diffMs >= MAJOR_GAP_THRESHOLD_MS,
        });
      }
    }

    if (curDate && curDate !== lastDate) {
      const stat = dateStats.get(curDate);
      items.push({
        type: 'date',
        date: curDate,
        eventCount: stat?.eventCount ?? 1,
        hostCount: stat?.hosts.size ?? 0,
      });
      lastDate = curDate;
    }

    items.push({
      type: 'event',
      event,
      deltaFromPrevMs: deltaByKey.get(`${event._index}:${event._id}`) ?? null,
    });
    prevEvent = event;
  }

  return items;
}

/** Build a deep-link into Search covering the quiet gap window (plus small padding). */
export function buildGapSearchHref(
  orgId: string,
  gap: { startTs: string; endTs: string },
  selectedHosts: string[] = []
): string {
  const startMs = parseIncidentTimestampMs(gap.startTs);
  const endMs = parseIncidentTimestampMs(gap.endTs);
  if (startMs === null || endMs === null) {
    return orgSearchHref(orgId, { hosts: selectedHosts });
  }
  const low = Math.min(startMs, endMs);
  const high = Math.max(startMs, endMs);
  const midMs = Math.round((low + high) / 2);
  const halfMinutes = Math.max(1, Math.ceil((high - low) / 2 / 60_000));
  return orgSearchHref(orgId, {
    hosts: selectedHosts.length > 0 ? selectedHosts : undefined,
    params: {
      time: new Date(midMs).toISOString(),
      range: String(halfMinutes),
    },
  });
}

/** Build a deep-link into Search centered around a single event timestamp (`±minutes`). */
export function buildAroundEventSearchHref(
  orgId: string,
  timestamp: string | null | undefined,
  host?: string | null,
  minutes = 15
): string {
  const ms = parseIncidentTimestampMs(timestamp);
  if (ms === null) {
    return orgSearchHref(orgId, { host: host || undefined });
  }
  return orgSearchHref(orgId, {
    host: host || undefined,
    params: {
      time: new Date(ms).toISOString(),
      range: String(Math.max(1, Math.round(minutes))),
    },
  });
}

/** Plain-text summary string for exports and search filtering. */
export function extractEventPlainSummary(event: SearchResult): string {
  const source = (event._source ?? {}) as Record<string, unknown>;
  const indexName = event._index ?? '';
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  const rawEventId =
    artifactKey === 'evtx'
      ? getEvtxEventId(source)
      : (() => {
          const ev = source.Event as { System?: { EventID?: unknown } } | undefined;
          const id = ev?.System?.EventID;
          if (id != null && typeof id === 'object' && '#text' in id) {
            return (id as { '#text': number | string })['#text'];
          }
          return id as number | string | undefined;
        })();
  const eidNum =
    typeof rawEventId === 'number'
      ? rawEventId
      : typeof rawEventId === 'string'
        ? (() => {
            const n = Number.parseInt(rawEventId, 10);
            return Number.isNaN(n) ? undefined : n;
          })()
        : undefined;
  const formatter = formatters.getFormatter(artifactKey, eidNum);
  const summaryFn = (formatter as { formatSummary?: (s: unknown) => string }).formatSummary;
  if (typeof summaryFn === 'function') {
    const out = summaryFn(source);
    if (out) return out;
  }
  const msg = source.message;
  if (typeof msg === 'string' && msg.trim()) return msg.trim();
  const fullPath = source.FullPath;
  if (typeof fullPath === 'string' && fullPath.trim()) return fullPath.trim();
  const file = source.file as { path?: string } | undefined;
  if (file?.path) return file.path;
  const proc = source.process as { name?: string } | undefined;
  if (proc?.name) return `Execution of ${proc.name}`;
  return getArtifactInfo(indexName).name;
}

function eventVerdictLabel(event: SearchResult): string {
  const tags = event._source?.tags ?? [];
  if (tags.includes('m')) return 'Malicious';
  if (tags.includes('s')) return 'Suspicious';
  return 'Tagged';
}

function eventPathValue(event: SearchResult): string {
  const src = event._source;
  return String(src?.FullPath || src?.file?.path || '').trim();
}

function escapeCsvCell(value: string): string {
  const safe = String(value ?? '');
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function buildTimelineCsv(
  datedEvents: SearchResult[],
  undatedEvents: SearchResult[],
  commentMap: Record<string, LatestCommentPreview>
): string {
  const header = [
    'Timestamp (UTC)',
    'Verdict',
    'Host',
    'Artifact',
    'Summary',
    'Path',
    'Analyst Notes',
  ];
  const all = [...datedEvents, ...undatedEvents];
  const rows = all.map((event) => {
    const tsRaw = event._source?.['@timestamp'];
    const ts = isSentinelTimestamp(tsRaw)
      ? `Undated (${tsRaw || 'missing'})`
      : formatIncidentUtcTimestamp(tsRaw);
    const verdict = eventVerdictLabel(event);
    const host = formatCompactHostName(event._source?.system_name);
    const artifact = getArtifactInfo(event._index ?? '').name;
    const summary = extractEventPlainSummary(event);
    const path = eventPathValue(event);
    const note = commentMap[recordCommentPresenceKey(event._index ?? '', event._id ?? '')];
    const noteText = note
      ? `${note.body}${note.count > 1 ? ` (+${note.count - 1} more)` : ''}`
      : '';
    return [ts, verdict, host, artifact, summary, path, noteText]
      .map(escapeCsvCell)
      .join(',');
  });
  return [header.join(','), ...rows].join('\n');
}

export function buildTimelineMarkdown(
  caseName: string,
  datedEvents: SearchResult[],
  undatedEvents: SearchResult[],
  commentMap: Record<string, LatestCommentPreview>
): string {
  const lines: string[] = [
    `# Incident Timeline — ${caseName}`,
    '',
    `Generated: ${new Date().toISOString().slice(0, 19).replace('T', ' ')} UTC`,
    '',
  ];

  const byDate = new Map<string, SearchResult[]>();
  for (const ev of datedEvents) {
    const d = getIncidentUtcDatePart(ev._source?.['@timestamp']) || 'Unknown';
    const arr = byDate.get(d) ?? [];
    arr.push(ev);
    byDate.set(d, arr);
  }

  for (const [date, list] of Array.from(byDate.entries()).sort((a, b) =>
    a[0].localeCompare(b[0])
  )) {
    lines.push(`## ${date} (${list.length})`);
    lines.push('');
    for (const ev of list) {
      const time = formatIncidentUtcTime(ev._source?.['@timestamp']);
      const verdict = eventVerdictLabel(ev);
      const host = formatCompactHostName(ev._source?.system_name) || 'Unknown host';
      const artifact = getArtifactInfo(ev._index ?? '').name;
      const summary = extractEventPlainSummary(ev).replace(/\s+/g, ' ').trim();
      const note = commentMap[recordCommentPresenceKey(ev._index ?? '', ev._id ?? '')];
      lines.push(`- **${time} UTC** · \`${verdict}\` · **${host}** · ${artifact} — ${summary}`);
      if (note?.body) {
        lines.push(`  > Note: ${note.body.replace(/\s+/g, ' ').trim()}`);
      }
    }
    lines.push('');
  }

  if (undatedEvents.length > 0) {
    lines.push(`## Undated / Unverified Timestamps (${undatedEvents.length})`);
    lines.push('');
    for (const ev of undatedEvents) {
      const raw = ev._source?.['@timestamp'] || 'missing';
      const verdict = eventVerdictLabel(ev);
      const host = formatCompactHostName(ev._source?.system_name) || 'Unknown host';
      const artifact = getArtifactInfo(ev._index ?? '').name;
      const summary = extractEventPlainSummary(ev).replace(/\s+/g, ' ').trim();
      lines.push(`- \`${raw}\` · \`${verdict}\` · **${host}** · ${artifact} — ${summary}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}
