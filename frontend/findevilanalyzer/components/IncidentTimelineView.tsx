'use client';

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import Link from 'next/link';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from '@/components/ui/popover';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { SheetDescription, SheetTitle } from '@/components/ui/sheet';
import { Skeleton } from '@/components/ui/skeleton';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import {
  ArrowDownWideNarrow,
  ArrowUpNarrowWide,
  CalendarClock,
  ChevronDown,
  ChevronRight,
  Clock,
  Download,
  ExternalLink,
  Flag,
  List,
  MessageSquare,
  MoreHorizontal,
  Network,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Table2,
  Trash2,
  Undo2,
  X,
} from 'lucide-react';
import { cn } from '@/lib/utils';
import { SEARCH_SOURCE_FIELDS, type SearchResult } from '@/components/SearchResults';
import {
  ResizableDetailSheet,
  SHEET_SELECTABLE_ROW_ATTR,
} from '@/components/ResizableDetailSheet';
import { IncidentAttackGraph } from '@/components/IncidentAttackGraph';
import {
  SessionTimelinePanel,
  type SessionTimelineTarget,
} from '@/components/SessionTimelinePanel';
import { SystemSidebar } from '@/components/SystemSidebar';
import { analystLoadErrorMessage } from '@/lib/analyst-load-error';
import { getArtifactInfo, resolveArtifactIndexForDetails } from '@/lib/artifacts';
import { getEvtxChannel, getEvtxEventId } from '@/lib/evtx-normalize';
import { formatters } from '@/lib/formatters';
import {
  ATTACK_TACTICS,
  TACTIC_ORDER,
  buildAttackGraph,
  buildExecutiveBriefHtml,
  type AttackTactic,
} from '@/lib/incident-attack-graph';
import {
  createIncidentMilestone,
  deleteIncidentMilestone,
  fetchIncidentGraphState,
  fetchIncidentMilestones,
  type IncidentGraphState,
  type IncidentMilestone,
} from '@/lib/incident-timeline-phase2-api';
import { fetchIncidentEvents } from '@/lib/incident-timeline-fetch';
import {
  filterIncidentEventsByHosts,
  taggedHostNames,
} from '@/lib/incident-timeline-hosts';
import {
  buildAroundEventSearchHref,
  buildGapSearchHref,
  buildIncidentTimelineItems,
  buildTimelineCsv,
  buildTimelineMarkdown,
  extractEventPlainSummary,
  formatCompactHostName,
  formatDateHeading,
  formatEventDelta,
  formatGapDuration,
  formatIncidentUtcTime,
  formatIncidentUtcTimestamp,
  formatShortDate,
  getIncidentUtcDatePart,
  parseIncidentTimestampMs,
  partitionDatedAndUndatedEvents,
  summarizeTimelineDates,
} from '@/lib/incident-timeline-model';
import { orgSearchDocumentHref } from '@/lib/org-search-href';
import {
  fetchRecordCommentPresenceWithAuthors,
  recordCommentPresenceKey,
  type CommentAuthorPreview,
  type LatestCommentPreview,
} from '@/lib/record-comment-keys';
import {
  bulkSaveRecordTags,
  fetchIncidentTimelineFromRecordTags,
  type TriageTagLetter,
} from '@/lib/record-tags';

const DEFAULT_GAP_THRESHOLD_MS = 60 * 60 * 1000; // 1 hour

type VerdictFilter = 'all' | 'm' | 's';
type ViewMode = 'timeline' | 'table' | 'graph';
type GapThresholdOption = '15m' | '1h' | '24h' | 'off';

const GAP_THRESHOLD_MAP: Record<GapThresholdOption, number | null> = {
  '15m': 15 * 60 * 1000,
  '1h': 60 * 60 * 1000,
  '24h': 24 * 60 * 60 * 1000,
  off: null,
};

const HOST_PILL_STYLES = [
  'border-sky-500/30 bg-sky-500/10 text-sky-300',
  'border-violet-500/30 bg-violet-500/10 text-violet-300',
  'border-emerald-500/30 bg-emerald-500/10 text-emerald-300',
  'border-cyan-500/30 bg-cyan-500/10 text-cyan-300',
  'border-indigo-500/30 bg-indigo-500/10 text-indigo-300',
  'border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-300',
];

function hostBadgeClass(compactHost: string, hostIndex: Map<string, number>): string {
  const idx = hostIndex.get(compactHost) ?? 0;
  return HOST_PILL_STYLES[idx % HOST_PILL_STYLES.length];
}

function eventKey(event: SearchResult): string {
  return `${event._index ?? ''}::${event._id ?? ''}`;
}

function triggerDownload(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function SystemHoverCardContent({
  system,
  fullSystemName,
}: {
  system: {
    name: string;
    os?: string;
    status?: string;
    ip_address?: string;
    assigned_analyst?: string;
    hostname?: string;
  };
  fullSystemName?: string;
}) {
  return (
    <div className="space-y-2">
      <p className="font-semibold text-sm text-foreground">
        {formatCompactHostName(system.hostname || system.name)}
      </p>
      <dl className="grid gap-1.5 text-xs text-muted-foreground">
        {fullSystemName && fullSystemName !== formatCompactHostName(fullSystemName) && (
          <div className="flex justify-between gap-2">
            <dt className="shrink-0">Capture ID</dt>
            <dd className="font-mono text-foreground truncate" title={fullSystemName}>
              {fullSystemName}
            </dd>
          </div>
        )}
        {system.os ? (
          <div className="flex justify-between gap-2">
            <dt>OS</dt>
            <dd className="text-foreground">{system.os}</dd>
          </div>
        ) : null}
        {system.status ? (
          <div className="flex justify-between gap-2">
            <dt>Status</dt>
            <dd className="text-foreground">{system.status}</dd>
          </div>
        ) : null}
        {system.ip_address ? (
          <div className="flex justify-between gap-2">
            <dt>IP</dt>
            <dd className="font-mono text-foreground truncate" title={system.ip_address}>
              {system.ip_address}
            </dd>
          </div>
        ) : null}
        {system.assigned_analyst ? (
          <div className="flex justify-between gap-2">
            <dt>Analyst</dt>
            <dd className="text-foreground">{system.assigned_analyst}</dd>
          </div>
        ) : null}
      </dl>
    </div>
  );
}

function timelineAuthorLabel(a: CommentAuthorPreview): string {
  const combined = [a.first_name?.trim(), a.last_name?.trim()]
    .filter(Boolean)
    .join(' ')
    .trim();
  return combined || a.username?.trim() || 'Analyst';
}

function timelineAuthorInitials(a: CommentAuthorPreview): string {
  const f = a.first_name?.trim();
  const l = a.last_name?.trim();
  if (f || l) {
    return (
      `${f?.[0] ?? ''}${l?.[0] ?? ''}`.toUpperCase().slice(0, 2) ||
      (a.username || '??').slice(0, 2).toUpperCase()
    );
  }
  return (a.username || '?').slice(0, 2).toUpperCase();
}

function describeTimelineEvent(event: SearchResult) {
  const source = event._source;
  const indexName = event._index ?? '';
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  const eventId =
    artifactKey === 'evtx'
      ? getEvtxEventId(source as Record<string, unknown>)
      : (() => {
          const rawId = source?.Event?.System?.EventID;
          if (rawId != null && typeof rawId === 'object' && '#text' in rawId) {
            return (rawId as { '#text': number | string })['#text'];
          }
          return rawId as number | string | undefined;
        })();
  const channelLabel =
    artifactKey === 'evtx'
      ? getEvtxChannel(source as Record<string, unknown>)
      : source?.Event?.System?.Channel;
  const eventIdForFormatter: number | undefined =
    typeof eventId === 'number'
      ? eventId
      : typeof eventId === 'string'
        ? (() => {
            const n = Number.parseInt(eventId, 10);
            return Number.isNaN(n) ? undefined : n;
          })()
        : undefined;
  const formatter = formatters.getFormatter(artifactKey, eventIdForFormatter);
  const summaryStr =
    typeof (formatter as { formatSummary?: (s: unknown) => string }).formatSummary === 'function'
      ? (formatter as { formatSummary: (s: unknown) => string }).formatSummary(source)
      : null;
  const description =
    summaryStr != null && summaryStr !== '' ? summaryStr : formatter.format(source);
  const artifactInfo = getArtifactInfo(indexName);
  const tags = source?.tags ?? [];
  const isMalicious = tags.includes('m');
  const isSuspicious = tags.includes('s');

  return {
    source,
    indexName,
    artifactKey,
    eventId,
    channelLabel,
    description,
    artifactInfo,
    isMalicious,
    isSuspicious,
  };
}

/** Minimal system info for hover card on timeline (optional, from case page). */
export interface IncidentTimelineSystemInfo {
  id: number;
  name: string;
  os?: string;
  ip_address?: string;
  status?: string;
  assigned_analyst?: string;
  hostname?: string;
}

export interface IncidentTimelineViewProps {
  caseId: string;
  caseName: string;
  gapThresholdMs?: number;
  /** When set, show only this many events and a "View full timeline" link (for overview preview). */
  previewLimit?: number;
  /** When provided, system name badges show a hover card with this info. */
  systems?: IncidentTimelineSystemInfo[];
  /** Host picker selection (page filter only). Empty means All Hosts. */
  onSelectedHostsChange?: (hostNames: string[]) => void;
}

function IncidentTimelineHostPicker({
  hostEntries,
  selectedHosts,
  onChange,
}: {
  hostEntries: Array<{ raw: string; compact: string; count: number }>;
  selectedHosts: string[];
  onChange: (hosts: string[]) => void;
}) {
  const label =
    selectedHosts.length === 0
      ? 'All Hosts'
      : selectedHosts.length === 1
        ? formatCompactHostName(selectedHosts[0])
        : `${selectedHosts.length} Hosts`;

  const toggle = (host: string, checked: boolean) => {
    if (checked) {
      onChange(Array.from(new Set([...selectedHosts, host])));
      return;
    }
    onChange(selectedHosts.filter((name) => name !== host));
  };

  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button
          type="button"
          variant="outline"
          size="sm"
          className="h-8 gap-1.5 px-2.5 text-xs font-normal shrink-0"
          aria-label="Filter Incident Timeline by Host"
        >
          <Server className="h-3.5 w-3.5 text-muted-foreground" />
          <span className="max-w-[11rem] truncate font-medium">{label}</span>
          <ChevronDown className="h-3.5 w-3.5 text-muted-foreground" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-80 p-2">
        <div className="flex items-center justify-between gap-2 px-2 py-1.5">
          <p className="text-xs font-medium text-muted-foreground">
            Hosts with tagged records
          </p>
          {selectedHosts.length > 0 && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-6 px-2 text-xs"
              onClick={() => onChange([])}
            >
              All Hosts
            </Button>
          )}
        </div>
        <ul className="max-h-64 overflow-y-auto space-y-0.5">
          {hostEntries.map(({ raw, compact, count }) => {
            const checked = selectedHosts.includes(raw);
            return (
              <li key={raw}>
                <label
                  className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-xs hover:bg-muted/60"
                  title={raw}
                >
                  <Checkbox
                    checked={checked}
                    onCheckedChange={(value) => toggle(raw, value === true)}
                  />
                  <span className="min-w-0 flex-1 truncate font-mono text-foreground">
                    {compact}
                  </span>
                  <span className="tabular-nums text-[11px] text-muted-foreground shrink-0">
                    {count}
                  </span>
                </label>
              </li>
            );
          })}
        </ul>
      </PopoverContent>
    </Popover>
  );
}

type UndoAction = {
  event: SearchResult;
  previousTag: TriageTagLetter;
  label: string;
};

export function IncidentTimelineView({
  caseId,
  caseName,
  gapThresholdMs = DEFAULT_GAP_THRESHOLD_MS,
  previewLimit,
  systems,
  onSelectedHostsChange,
}: IncidentTimelineViewProps) {
  const [events, setEvents] = useState<SearchResult[]>([]);
  const [selectedHosts, setSelectedHosts] = useState<string[]>([]);
  const [verdictFilter, setVerdictFilter] = useState<VerdictFilter>('all');
  const [artifactFilter, setArtifactFilter] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortOrder, setSortOrder] = useState<'asc' | 'desc'>('asc');
  const [viewMode, setViewMode] = useState<ViewMode>('timeline');
  const [gapOption, setGapOption] = useState<GapThresholdOption>(() => {
    if (gapThresholdMs <= 15 * 60 * 1000) return '15m';
    if (gapThresholdMs >= 24 * 60 * 60 * 1000) return '24h';
    return '1h';
  });
  const [undatedExpanded, setUndatedExpanded] = useState(false);

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tagActionError, setTagActionError] = useState<string | null>(null);
  const [updatingTagKey, setUpdatingTagKey] = useState<string | null>(null);
  const [undoAction, setUndoAction] = useState<UndoAction | null>(null);

  const [selectedEvent, setSelectedEvent] = useState<SearchResult | null>(null);
  const [sessionTarget, setSessionTarget] = useState<SessionTimelineTarget | null>(
    null
  );
  const [sessionPanelOpen, setSessionPanelOpen] = useState(false);
  const [commentAuthorsByKey, setCommentAuthorsByKey] = useState<
    Record<string, CommentAuthorPreview[]>
  >({});
  const [latestCommentsByKey, setLatestCommentsByKey] = useState<
    Record<string, LatestCommentPreview>
  >({});

  // Phase 2: Manual Milestones & persisted Attack Graph state
  const [milestones, setMilestones] = useState<IncidentMilestone[]>([]);
  const [graphState, setGraphState] = useState<IncidentGraphState | null>(null);
  const [milestoneModalOpen, setMilestoneModalOpen] = useState(false);
  const [msTitle, setMsTitle] = useState('');
  const [msTimestamp, setMsTimestamp] = useState('');
  const [msCategory, setMsCategory] = useState('Phishing');
  const [msTactic, setMsTactic] = useState<AttackTactic>('initial_access');
  const [msHost, setMsHost] = useState('');
  const [msTargetHost, setMsTargetHost] = useState('');
  const [msDescription, setMsDescription] = useState('');
  const [savingMilestone, setSavingMilestone] = useState(false);

  const undatedSectionRef = useRef<HTMLElement | null>(null);
  const isPreview = previewLimit != null;

  const caseIdNum = useMemo(() => {
    const n = Number(caseId);
    return Number.isFinite(n) ? n : null;
  }, [caseId]);

  const systemByName = useMemo(() => {
    if (!systems?.length) return null;
    const map = new Map<string, IncidentTimelineSystemInfo>();
    for (const s of systems) {
      map.set(s.name, s);
      if (s.hostname) map.set(s.hostname, s);
      map.set(formatCompactHostName(s.name), s);
    }
    return map;
  }, [systems]);

  const previewFetchLimit =
    previewLimit != null ? Math.min(Math.max(previewLimit * 20, 50), 200) : undefined;

  const fetchData = useCallback(
    async (isManualRefresh = false) => {
      if (!caseName) return;
      if (isManualRefresh) setRefreshing(true);
      else setLoading(true);
      setError(null);
      try {
        if (caseIdNum != null) {
          const pgResult = await fetchIncidentTimelineFromRecordTags(
            caseIdNum,
            previewFetchLimit
          );
          if (pgResult.hasPostgresTags) {
            setEvents(pgResult.hits);
            return;
          }
        }
        const hits = await fetchIncidentEvents(caseName, previewFetchLimit, {
          sourceFields: SEARCH_SOURCE_FIELDS,
        });
        setEvents(hits);
      } catch (e) {
        const raw = e instanceof Error ? e.message : '';
        setError(analystLoadErrorMessage('timeline', raw));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [caseIdNum, caseName, previewFetchLimit]
  );

  useEffect(() => {
    void fetchData(false);
  }, [fetchData]);

  const refetchCommentPresence = useCallback(async () => {
    if (caseIdNum == null || events.length === 0) {
      setCommentAuthorsByKey({});
      setLatestCommentsByKey({});
      return;
    }
    try {
      const records = events.map((e) => ({
        es_index: e._index,
        es_doc_id: e._id,
      }));
      const { authors, latestComments } = await fetchRecordCommentPresenceWithAuthors(
        caseIdNum,
        records
      );
      setCommentAuthorsByKey(authors);
      setLatestCommentsByKey(latestComments);
    } catch {
      setCommentAuthorsByKey({});
      setLatestCommentsByKey({});
    }
  }, [caseIdNum, events]);

  useEffect(() => {
    void refetchCommentPresence();
  }, [refetchCommentPresence]);

  useEffect(() => {
    if (isPreview || caseIdNum == null) return;
    let cancelled = false;
    Promise.all([
      fetchIncidentMilestones(caseIdNum).catch(() => []),
      fetchIncidentGraphState(caseIdNum).catch(() => null),
    ]).then(([msList, gs]) => {
      if (cancelled) return;
      setMilestones(msList);
      setGraphState(gs);
    });
    return () => {
      cancelled = true;
    };
  }, [isPreview, caseIdNum]);

  const hostNames = useMemo(() => taggedHostNames(events), [events]);

  useEffect(() => {
    const allowed = new Set(hostNames);
    setSelectedHosts((prev) => {
      const next = prev.filter((name) => allowed.has(name));
      return next.length === prev.length ? prev : next;
    });
  }, [hostNames]);

  useEffect(() => {
    onSelectedHostsChange?.(selectedHosts);
  }, [selectedHosts, onSelectedHostsChange]);

  const hostColorIndex = useMemo(() => {
    const map = new Map<string, number>();
    let idx = 0;
    for (const raw of hostNames) {
      const compact = formatCompactHostName(raw);
      if (!map.has(compact)) {
        map.set(compact, idx);
        idx += 1;
      }
    }
    return map;
  }, [hostNames]);

  const hostEntries = useMemo(() => {
    const counts = new Map<string, number>();
    for (const ev of events) {
      const raw = String(ev._source?.system_name || '').trim();
      if (!raw) continue;
      counts.set(raw, (counts.get(raw) ?? 0) + 1);
    }
    return hostNames.map((raw) => ({
      raw,
      compact: formatCompactHostName(raw),
      count: counts.get(raw) ?? 0,
    }));
  }, [events, hostNames]);

  const artifactOptions = useMemo(() => {
    const counts = new Map<string, { label: string; count: number }>();
    for (const ev of events) {
      const info = getArtifactInfo(ev._index ?? '');
      const key = resolveArtifactIndexForDetails(ev._index ?? '') || info.name.toLowerCase();
      const existing = counts.get(key);
      if (existing) existing.count += 1;
      else counts.set(key, { label: info.name, count: 1 });
    }
    return Array.from(counts.entries())
      .sort((a, b) => b[1].count - a[1].count)
      .map(([key, info]) => ({ key, label: info.label, count: info.count }));
  }, [events]);

  const verdictCounts = useMemo(() => {
    let malicious = 0;
    let suspicious = 0;
    for (const ev of events) {
      const tags = ev._source?.tags ?? [];
      if (tags.includes('m')) malicious += 1;
      else if (tags.includes('s')) suspicious += 1;
    }
    return { all: events.length, m: malicious, s: suspicious };
  }, [events]);

  const allPartition = useMemo(() => partitionDatedAndUndatedEvents(events), [events]);

  const incidentSpan = useMemo(() => {
    if (allPartition.dated.length === 0) return null;
    const firstTs = allPartition.dated[0]._source?.['@timestamp'];
    const lastTs = allPartition.dated[allPartition.dated.length - 1]._source?.['@timestamp'];
    const firstMs = parseIncidentTimestampMs(firstTs);
    const lastMs = parseIncidentTimestampMs(lastTs);
    const firstDate = getIncidentUtcDatePart(firstTs);
    const lastDate = getIncidentUtcDatePart(lastTs);
    if (!firstDate || !lastDate || firstMs === null || lastMs === null) return null;
    const sameDay = firstDate === lastDate;
    const sameYear = firstDate.slice(0, 4) === lastDate.slice(0, 4);
    return {
      label: sameDay
        ? formatShortDate(firstDate, true)
        : `${formatShortDate(firstDate, !sameYear)} – ${formatShortDate(lastDate, true)}`,
      duration: sameDay ? 'Single day' : formatGapDuration(lastMs - firstMs),
    };
  }, [allPartition.dated]);

  // Apply host, verdict, artifact, and search filters.
  const filteredEvents = useMemo(() => {
    let list = filterIncidentEventsByHosts(events, selectedHosts);
    if (verdictFilter !== 'all') {
      list = list.filter((ev) => (ev._source?.tags ?? []).includes(verdictFilter));
    }
    if (artifactFilter !== 'all') {
      list = list.filter((ev) => {
        const key =
          resolveArtifactIndexForDetails(ev._index ?? '') ||
          getArtifactInfo(ev._index ?? '').name.toLowerCase();
        return key === artifactFilter;
      });
    }
    const q = searchQuery.trim().toLowerCase();
    if (q) {
      list = list.filter((ev) => {
        const note = latestCommentsByKey[recordCommentPresenceKey(ev._index ?? '', ev._id ?? '')];
        const summary = extractEventPlainSummary(ev);
        const rawHost = String(ev._source?.system_name || '');
        const artifact = getArtifactInfo(ev._index ?? '').name;
        const path = String(ev._source?.FullPath || ev._source?.file?.path || '');
        const haystack = [summary, rawHost, formatCompactHostName(rawHost), artifact, path, note?.body || '']
          .join(' ')
          .toLowerCase();
        return haystack.includes(q);
      });
    }
    return list;
  }, [
    events,
    selectedHosts,
    verdictFilter,
    artifactFilter,
    searchQuery,
    latestCommentsByKey,
  ]);

  const { dated: visibleDated, undated: visibleUndated } = useMemo(
    () => partitionDatedAndUndatedEvents(filteredEvents),
    [filteredEvents]
  );

  const dateSummaries = useMemo(
    () => summarizeTimelineDates(visibleDated),
    [visibleDated]
  );

  const effectiveGapMs = GAP_THRESHOLD_MAP[gapOption];

  const timelineItems = useMemo(
    () =>
      buildIncidentTimelineItems(visibleDated, {
        gapThresholdMs: effectiveGapMs,
        order: sortOrder,
      }),
    [visibleDated, effectiveGapMs, sortOrder]
  );

  const orderedTableEvents = useMemo(() => {
    const dated = sortOrder === 'desc' ? [...visibleDated].reverse() : visibleDated;
    return dated;
  }, [visibleDated, sortOrder]);

  // Flat ordered list for keyboard ArrowUp/ArrowDown stepping.
  const navigableEvents = useMemo(
    () => [...orderedTableEvents, ...(undatedExpanded ? visibleUndated : [])],
    [orderedTableEvents, undatedExpanded, visibleUndated]
  );

  // Keep Overview preview focused on real dated events only (never showing 1700-01-01 when real events exist).
  const previewEvents = useMemo(() => {
    if (!isPreview) return [];
    const sourceList =
      allPartition.dated.length > 0
        ? [...allPartition.dated].reverse()
        : allPartition.undated;
    return sourceList.slice(0, previewLimit);
  }, [allPartition.dated, allPartition.undated, isPreview, previewLimit]);

  const hasActiveFilters =
    selectedHosts.length > 0 ||
    verdictFilter !== 'all' ||
    artifactFilter !== 'all' ||
    searchQuery.trim().length > 0;

  const clearAllFilters = () => {
    setSelectedHosts([]);
    setVerdictFilter('all');
    setArtifactFilter('all');
    setSearchQuery('');
  };

  // Keyboard stepping while detail sheet is open.
  useEffect(() => {
    if (!selectedEvent || isPreview) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.isContentEditable)
      ) {
        return;
      }
      const idx = navigableEvents.findIndex(
        (ev) => eventKey(ev) === eventKey(selectedEvent)
      );
      if (idx === -1) return;
      const nextIdx = e.key === 'ArrowDown' ? idx + 1 : idx - 1;
      if (nextIdx >= 0 && nextIdx < navigableEvents.length) {
        e.preventDefault();
        setSelectedEvent(navigableEvents[nextIdx]);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [selectedEvent, navigableEvents, isPreview]);

  const handleUpdateVerdict = useCallback(
    async (event: SearchResult, nextTag: TriageTagLetter | null) => {
      if (caseIdNum == null) return;
      const key = eventKey(event);
      const currentTags = event._source?.tags ?? [];
      const prevTag: TriageTagLetter = currentTags.includes('m') ? 'm' : 's';
      setUpdatingTagKey(key);
      setTagActionError(null);
      try {
        await bulkSaveRecordTags(caseIdNum, [
          {
            es_index: event._index,
            es_doc_id: event._id,
            tag: nextTag,
            event_timestamp: event._source?.['@timestamp'] ?? null,
            system_name: event._source?.system_name ?? null,
          },
        ]);
        if (nextTag === null || nextTag === 'g') {
          setEvents((prev) => prev.filter((ev) => eventKey(ev) !== key));
          if (selectedEvent && eventKey(selectedEvent) === key) {
            setSelectedEvent(null);
          }
          setUndoAction({
            event,
            previousTag: prevTag,
            label:
              nextTag === 'g'
                ? 'Marked as Benign and removed from timeline.'
                : 'Removed from timeline.',
          });
        } else {
          setEvents((prev) =>
            prev.map((ev) =>
              eventKey(ev) === key
                ? { ...ev, _source: { ...ev._source, tags: [nextTag] } }
                : ev
            )
          );
          if (selectedEvent && eventKey(selectedEvent) === key) {
            setSelectedEvent((prev) =>
              prev ? { ...prev, _source: { ...prev._source, tags: [nextTag] } } : prev
            );
          }
        }
      } catch (err) {
        setTagActionError(
          err instanceof Error ? err.message : 'Failed to update verdict.'
        );
      } finally {
        setUpdatingTagKey(null);
      }
    },
    [caseIdNum, selectedEvent]
  );

  const handleUndo = useCallback(async () => {
    if (!undoAction || caseIdNum == null) return;
    const { event, previousTag } = undoAction;
    setTagActionError(null);
    try {
      await bulkSaveRecordTags(caseIdNum, [
        {
          es_index: event._index,
          es_doc_id: event._id,
          tag: previousTag,
          event_timestamp: event._source?.['@timestamp'] ?? null,
          system_name: event._source?.system_name ?? null,
        },
      ]);
      const restored: SearchResult = {
        ...event,
        _source: { ...event._source, tags: [previousTag] },
      };
      setEvents((prev) =>
        prev.some((ev) => eventKey(ev) === eventKey(restored))
          ? prev
          : [...prev, restored]
      );
      setUndoAction(null);
    } catch (err) {
      setTagActionError(err instanceof Error ? err.message : 'Could not undo change.');
    }
  }, [undoAction, caseIdNum]);

  const handleExportCsv = () => {
    const csv = buildTimelineCsv(visibleDated, visibleUndated, latestCommentsByKey);
    const slug = caseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'incident';
    triggerDownload(`${slug}-timeline.csv`, csv, 'text/csv;charset=utf-8');
  };

  const handleExportMarkdown = () => {
    const md = buildTimelineMarkdown(caseName, visibleDated, visibleUndated, latestCommentsByKey);
    const slug = caseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'incident';
    triggerDownload(`${slug}-statement-of-facts.md`, md, 'text/markdown;charset=utf-8');
  };

  const handleExportExecutiveBrief = () => {
    const graph = buildAttackGraph(filteredEvents, systems, {
      milestones,
      graphState,
    });
    const html = buildExecutiveBriefHtml({
      caseName,
      events: filteredEvents,
      milestones,
      graph,
      graphState,
      latestCommentsByKey,
    });
    const slug = caseName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'incident';
    triggerDownload(`${slug}-executive-brief.html`, html, 'text/html;charset=utf-8');
  };

  const openNewMilestoneModal = () => {
    const fallbackTs =
      allPartition.dated[0]?._source?.['@timestamp']
        ? new Date(
            parseIncidentTimestampMs(allPartition.dated[0]._source['@timestamp']) ?? Date.now()
          )
            .toISOString()
            .slice(0, 16)
        : new Date().toISOString().slice(0, 16);
    setMsTitle('');
    setMsTimestamp(fallbackTs);
    setMsCategory('Phishing');
    setMsTactic('initial_access');
    setMsHost('');
    setMsTargetHost('');
    setMsDescription('');
    setMilestoneModalOpen(true);
  };

  const handleCreateMilestone = async () => {
    if (caseIdNum == null || !msTitle.trim()) return;
    setSavingMilestone(true);
    setTagActionError(null);
    try {
      const isoTs = msTimestamp.includes('T')
        ? msTimestamp.endsWith('Z')
          ? msTimestamp
          : `${msTimestamp}:00Z`
        : new Date().toISOString();
      const created = await createIncidentMilestone(caseIdNum, {
        title: msTitle.trim(),
        timestamp: isoTs,
        tactic: msTactic,
        source_label: msCategory.trim() || 'Analyst Milestone',
        host_name: msHost.trim(),
        target_host: msTargetHost.trim(),
        description: msDescription.trim(),
      });
      setMilestones((prev) =>
        [...prev, created].sort((a, b) => a.timestamp.localeCompare(b.timestamp))
      );
      setMilestoneModalOpen(false);
    } catch (err) {
      setTagActionError(
        err instanceof Error ? err.message : 'Failed to create milestone.'
      );
    } finally {
      setSavingMilestone(false);
    }
  };

  const handleDeleteMilestone = async (milestoneId: number) => {
    if (caseIdNum == null) return;
    setTagActionError(null);
    try {
      await deleteIncidentMilestone(caseIdNum, milestoneId);
      setMilestones((prev) => prev.filter((m) => m.id !== milestoneId));
    } catch (err) {
      setTagActionError(
        err instanceof Error ? err.message : 'Failed to delete milestone.'
      );
    }
  };

  const scrollToDate = (dateYmd: string) => {
    const el = document.getElementById(`timeline-date-${dateYmd}`);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const jumpToUndated = () => {
    setUndatedExpanded(true);
    window.setTimeout(() => {
      undatedSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }, 60);
  };

  if (loading) {
    if (isPreview) {
      return (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-primary" />
              <h2 className="text-sm font-semibold text-foreground">
                Incident Timeline
              </h2>
            </div>
            <Button
              asChild
              variant="ghost"
              size="sm"
              className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
            >
              <Link href={`/organization/${caseId}/incident-timeline`}>
                View full timeline
                <ChevronRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>
          <div className="space-y-2.5 p-4">
            {[1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-12 w-full rounded-md" />
            ))}
          </div>
        </section>
      );
    }

    return (
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div className="space-y-1.5">
            <Skeleton className="h-7 w-48" />
            <Skeleton className="h-4 w-80" />
          </div>
          <Skeleton className="h-8 w-52" />
        </div>
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {[1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-24 w-full rounded-lg" />
          ))}
        </div>
        <Skeleton className="h-10 w-full rounded-md" />
        <div className="space-y-3">
          {[1, 2, 3, 4].map((i) => (
            <Skeleton key={i} className="h-20 w-full rounded-lg" />
          ))}
        </div>
      </div>
    );
  }

  if (error) {
    if (isPreview) {
      return (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-primary" />
              <h2 className="text-sm font-semibold text-foreground">
                Incident Timeline
              </h2>
            </div>
          </div>
          <div className="p-4">
            <p className="text-sm text-destructive">{error}</p>
            <Button
              variant="outline"
              size="sm"
              className="mt-2.5 h-8 text-xs"
              onClick={() => void fetchData(true)}
            >
              Retry
            </Button>
          </div>
        </section>
      );
    }

    return (
      <div className="rounded-xl border border-border bg-card p-6 space-y-3">
        <div className="flex items-center gap-2">
          <Clock className="h-5 w-5 text-primary" />
          <h2 className="text-xl font-semibold">Incident Timeline</h2>
        </div>
        <p className="text-sm text-destructive">{error}</p>
        <Button variant="outline" size="sm" onClick={() => void fetchData(true)}>
          Retry
        </Button>
      </div>
    );
  }

  if (events.length === 0) {
    if (isPreview) {
      return (
        <section className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between border-b border-border px-4 py-3">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-primary" />
              <h2 className="text-sm font-semibold text-foreground">
                Incident Timeline
              </h2>
              <Badge
                variant="outline"
                className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
              >
                0
              </Badge>
            </div>
            <Button
              asChild
              variant="ghost"
              size="sm"
              className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
            >
              <Link href={`/organization/${caseId}/incident-timeline`}>
                View full timeline
                <ChevronRight className="h-3.5 w-3.5" />
              </Link>
            </Button>
          </div>
          <div className="px-4 py-6">
            <p className="text-sm text-muted-foreground">
              No Malicious or Suspicious Search records yet. Tag records in Search to build the Incident Timeline.
            </p>
          </div>
        </section>
      );
    }

    return (
      <div className="rounded-xl border border-border bg-card p-8 text-center space-y-3">
        <div className="mx-auto flex h-11 w-11 items-center justify-center rounded-full bg-muted/60">
          <Clock className="h-5 w-5 text-muted-foreground" />
        </div>
        <h2 className="text-xl font-semibold text-foreground">Incident Timeline</h2>
        <p className="mx-auto max-w-md text-sm text-muted-foreground">
          No Malicious or Suspicious Search records yet. Tag records in Search to build the master timeline and Statement of Facts.
        </p>
        <Button asChild variant="outline" size="sm">
          <Link href={`/organization/${caseId}/search`}>Open Search</Link>
        </Button>
      </div>
    );
  }

  const renderHostPill = (rawHost: string) => {
    const compact = formatCompactHostName(rawHost);
    const sysInfo =
      systemByName?.get(rawHost) ?? systemByName?.get(compact) ?? { name: rawHost };
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <span className="inline-flex cursor-default">
            <Badge
              variant="outline"
              className={cn(
                'h-5 max-w-[190px] truncate px-1.5 text-[11px] font-mono font-normal',
                hostBadgeClass(compact, hostColorIndex)
              )}
            >
              {compact}
            </Badge>
          </span>
        </TooltipTrigger>
        <TooltipContent
          side="top"
          sideOffset={6}
          className="z-[100] w-72 rounded-md border border-border bg-popover p-3 text-popover-foreground shadow-md"
        >
          <SystemHoverCardContent system={sysInfo} fullSystemName={rawHost} />
        </TooltipContent>
      </Tooltip>
    );
  };

  const renderEventCard = (
    event: SearchResult,
    opts: { deltaFromPrevMs: number | null; isUndated?: boolean }
  ) => {
    const {
      source,
      indexName,
      eventId,
      channelLabel,
      description,
      artifactInfo,
      isMalicious,
      isSuspicious,
    } = describeTimelineEvent(event);
    const k = eventKey(event);
    const commentKey = recordCommentPresenceKey(indexName, event._id);
    const commentAuthors = commentAuthorsByKey[commentKey] ?? [];
    const latestComment = latestCommentsByKey[commentKey];
    const isSelected = selectedEvent != null && eventKey(selectedEvent) === k;
    const isUpdating = updatingTagKey === k;
    const pathValue = String(source?.FullPath || source?.file?.path || '').trim();
    const pathLeaf = pathValue ? pathValue.split(/[/\\]/).pop() || pathValue : '';
    const aroundHref = buildAroundEventSearchHref(
      caseId,
      source?.['@timestamp'],
      source?.system_name,
      15
    );

    return (
      <div
        key={k}
        {...{ [SHEET_SELECTABLE_ROW_ATTR]: '' }}
        role="button"
        tabIndex={0}
        onClick={() => setSelectedEvent(event)}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setSelectedEvent(event);
          }
        }}
        className={cn(
          'group relative flex items-start gap-3 rounded-lg border bg-card px-3.5 py-2.5 text-left transition-colors cursor-pointer',
          isSelected
            ? 'border-violet-500/70 bg-violet-500/[0.06] ring-1 ring-violet-500/30'
            : 'border-border hover:border-border/80 hover:bg-muted/35'
        )}
      >
        {/* Verdict rail indicator */}
        <span
          className={cn(
            'mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full',
            isMalicious
              ? 'bg-rose-500'
              : isSuspicious
                ? 'bg-amber-400'
                : 'bg-muted-foreground'
          )}
        />

        {/* Time + delta column */}
        <div className="w-[84px] shrink-0 pt-0.5 tabular-nums">
          <div className="font-mono text-xs font-medium text-foreground">
            {opts.isUndated
              ? getIncidentUtcDatePart(source?.['@timestamp']) || 'Undated'
              : formatIncidentUtcTime(source?.['@timestamp'])}
          </div>
          {opts.isUndated ? (
            <div className="text-[10px] text-muted-foreground">placeholder</div>
          ) : opts.deltaFromPrevMs !== null ? (
            <div className="font-mono text-[10px] text-muted-foreground">
              {formatEventDelta(opts.deltaFromPrevMs)}
            </div>
          ) : (
            <div className="font-mono text-[10px] text-muted-foreground/70">UTC</div>
          )}
        </div>

        {/* Main event content */}
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {isMalicious ? (
              <Badge
                variant="outline"
                className="h-5 border-rose-500/40 bg-rose-500/15 px-1.5 text-[11px] font-medium text-rose-300"
              >
                Malicious
              </Badge>
            ) : isSuspicious ? (
              <Badge
                variant="outline"
                className="h-5 border-amber-500/40 bg-amber-500/15 px-1.5 text-[11px] font-medium text-amber-300"
              >
                Suspicious
              </Badge>
            ) : null}
            <Badge
              variant="outline"
              className="h-5 border-border bg-muted/50 px-1.5 text-[11px] font-normal text-foreground/85"
            >
              {artifactInfo.name}
            </Badge>
            {source?.system_name ? renderHostPill(source.system_name) : null}
            {eventId != null && eventId !== '' && (
              <Badge
                variant="outline"
                className="h-5 border-border/80 bg-background/40 px-1.5 text-[10px] font-mono font-normal text-muted-foreground"
              >
                EID {String(eventId)}
              </Badge>
            )}
            {channelLabel ? (
              <Badge
                variant="outline"
                className="h-5 border-border/80 bg-background/40 px-1.5 text-[10px] font-normal text-muted-foreground"
              >
                {channelLabel}
              </Badge>
            ) : null}
            {pathLeaf ? (
              <Badge
                variant="outline"
                title={pathValue}
                className="h-5 max-w-[220px] truncate border-border/80 bg-background/40 px-1.5 text-[10px] font-mono font-normal text-muted-foreground"
              >
                {pathLeaf}
              </Badge>
            ) : null}
          </div>

          <div className="text-sm text-foreground/95 leading-snug break-normal [overflow-wrap:anywhere]">
            {description}
          </div>

          {/* Inline analyst comment snippet (Statement of Facts) */}
          {latestComment?.body ? (
            <div className="flex items-start gap-2 rounded-md border-l-2 border-violet-500/60 bg-violet-500/[0.06] px-2.5 py-1.5 text-xs">
              <MessageSquare className="mt-0.5 h-3 w-3 shrink-0 text-violet-400" />
              <div className="min-w-0 flex-1">
                <span className="font-medium text-foreground/90">
                  {timelineAuthorLabel(latestComment.author)}:
                </span>{' '}
                <span className="text-muted-foreground line-clamp-2">
                  {latestComment.body}
                </span>
              </div>
              {latestComment.count > 1 && (
                <span className="shrink-0 text-[10px] text-muted-foreground tabular-nums">
                  +{latestComment.count - 1} more
                </span>
              )}
            </div>
          ) : null}
        </div>

        {/* Right-side compact avatars & quick actions */}
        <div
          className="flex shrink-0 items-center gap-1.5 pt-0.5"
          onClick={(e) => e.stopPropagation()}
        >
          {commentAuthors.length > 0 && (
            <div
              className="hidden sm:flex items-center -space-x-1.5 mr-1"
              aria-label="Analysts who commented"
            >
              {commentAuthors.map((a, ai) => (
                <Tooltip key={`${a.username}-${ai}`}>
                  <TooltipTrigger asChild>
                    <Avatar
                      className="h-6 w-6 border border-background"
                      style={{ zIndex: commentAuthors.length - ai }}
                    >
                      {a.avatar_url ? <AvatarImage src={a.avatar_url} alt="" /> : null}
                      <AvatarFallback className="text-[9px]">
                        {timelineAuthorInitials(a)}
                      </AvatarFallback>
                    </Avatar>
                  </TooltipTrigger>
                  <TooltipContent side="top">
                    Comment by {timelineAuthorLabel(a)}
                  </TooltipContent>
                </Tooltip>
              ))}
            </div>
          )}

          {!opts.isUndated && (
            <Tooltip>
              <TooltipTrigger asChild>
                <Button
                  asChild
                  variant="ghost"
                  size="icon"
                  className="h-7 w-7 text-muted-foreground opacity-70 hover:text-foreground hover:opacity-100"
                >
                  <Link
                    href={aroundHref}
                    target="_blank"
                    rel="noopener noreferrer"
                    aria-label="Pivot ±15 minutes in Search"
                  >
                    <Search className="h-3.5 w-3.5" />
                  </Link>
                </Button>
              </TooltipTrigger>
              <TooltipContent side="top">Pivot ±15m in Search</TooltipContent>
            </Tooltip>
          )}

          {caseIdNum != null && (
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  disabled={isUpdating}
                  aria-label="Event verdict actions"
                  className="h-7 w-7 text-muted-foreground opacity-70 hover:text-foreground hover:opacity-100"
                >
                  <MoreHorizontal className="h-3.5 w-3.5" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-48">
                <DropdownMenuItem
                  disabled={isMalicious}
                  onClick={() => void handleUpdateVerdict(event, 'm')}
                >
                  <ShieldAlert className="mr-2 h-3.5 w-3.5 text-rose-400" />
                  Mark Malicious
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={isSuspicious && !isMalicious}
                  onClick={() => void handleUpdateVerdict(event, 's')}
                >
                  <ShieldAlert className="mr-2 h-3.5 w-3.5 text-amber-400" />
                  Mark Suspicious
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem
                  className="text-destructive focus:text-destructive"
                  onClick={() => void handleUpdateVerdict(event, null)}
                >
                  <Trash2 className="mr-2 h-3.5 w-3.5" />
                  Remove from timeline
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          )}
        </div>
      </div>
    );
  };

  const selectedDocHref = selectedEvent
    ? orgSearchDocumentHref(caseId, {
        docId: selectedEvent._id,
        index: selectedEvent._index,
      })
    : null;
  const selectedAroundHref = selectedEvent
    ? buildAroundEventSearchHref(
        caseId,
        selectedEvent._source?.['@timestamp'],
        selectedEvent._source?.system_name,
        15
      )
    : null;
  const selectedIsMalicious = Boolean(selectedEvent?._source?.tags?.includes('m'));
  const selectedIsSuspicious = Boolean(
    selectedEvent?._source?.tags?.includes('s') && !selectedIsMalicious
  );

  return (
    <TooltipProvider delayDuration={0}>
      <>
        {isPreview ? (
          <section className="overflow-hidden rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between border-b border-border px-4 py-3">
              <div className="flex items-center gap-2">
                <Clock className="h-4 w-4 text-primary" />
                <h2 className="text-sm font-semibold text-foreground">
                  Incident Timeline
                </h2>
                <Badge
                  variant="outline"
                  className="h-5 border-border bg-muted/60 px-1.5 text-xs font-medium tabular-nums text-foreground/85"
                >
                  {previewFetchLimit != null && events.length >= previewFetchLimit
                    ? `${previewFetchLimit}+`
                    : events.length}
                </Badge>
              </div>
              <Button
                asChild
                variant="ghost"
                size="sm"
                className="h-7 gap-1 text-xs text-muted-foreground hover:text-foreground"
              >
                <Link href={`/organization/${caseId}/incident-timeline`}>
                  View full timeline
                  <ChevronRight className="h-3.5 w-3.5" />
                </Link>
              </Button>
            </div>

            <ul className="max-h-[360px] divide-y divide-border overflow-y-auto">
              {previewEvents.map((event) => {
                const {
                  source,
                  description,
                  artifactInfo,
                  isMalicious,
                  isSuspicious,
                } = describeTimelineEvent(event);

                return (
                  <li
                    key={eventKey(event)}
                    {...{ [SHEET_SELECTABLE_ROW_ATTR]: '' }}
                    onClick={() => setSelectedEvent(event)}
                    className="flex cursor-pointer items-start justify-between gap-3 px-4 py-3 transition-colors hover:bg-accent/40"
                  >
                    <div className="flex min-w-0 flex-1 items-start gap-2.5">
                      <span
                        className={cn(
                          'mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full',
                          isMalicious
                            ? 'bg-rose-500'
                            : isSuspicious
                              ? 'bg-amber-400'
                              : 'bg-muted-foreground'
                        )}
                      />
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-xs tabular-nums text-muted-foreground">
                            {formatIncidentUtcTimestamp(source?.['@timestamp']) || 'Undated'}
                          </span>
                          {isMalicious ? (
                            <Badge
                              variant="outline"
                              className="h-5 border-rose-500/40 bg-rose-500/15 px-1.5 text-[11px] text-rose-300"
                            >
                              Malicious
                            </Badge>
                          ) : isSuspicious ? (
                            <Badge
                              variant="outline"
                              className="h-5 border-amber-500/40 bg-amber-500/15 px-1.5 text-[11px] text-amber-300"
                            >
                              Suspicious
                            </Badge>
                          ) : null}
                          <Badge
                            variant="outline"
                            className="h-5 border-border bg-muted/50 px-1.5 text-[11px] font-normal text-muted-foreground"
                          >
                            {artifactInfo.name}
                          </Badge>
                          {source?.system_name ? renderHostPill(source.system_name) : null}
                        </div>
                        <div className="line-clamp-2 text-sm text-foreground break-normal">
                          {description}
                        </div>
                      </div>
                    </div>
                  </li>
                );
              })}
            </ul>
          </section>
        ) : (
          <div className="space-y-4">
            {/* Page header row */}
            <div className="flex flex-wrap items-start justify-between gap-3 lg:flex-nowrap">
              <div className="min-w-0 space-y-1">
                <h2 className="text-2xl font-semibold tracking-tight text-foreground">
                  Incident Timeline
                </h2>
                <p className="text-sm text-muted-foreground">
                  Master Statement of Facts built from Malicious and Suspicious tagged evidence across this organization.
                </p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {caseIdNum != null && (
                  <Button
                    type="button"
                    size="sm"
                    className="h-8 gap-1.5 px-2.5 text-xs"
                    onClick={openNewMilestoneModal}
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add Milestone
                  </Button>
                )}

                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  className="h-8 gap-1.5 px-2.5 text-xs"
                  onClick={() =>
                    setSortOrder((prev) => (prev === 'asc' ? 'desc' : 'asc'))
                  }
                >
                  {sortOrder === 'asc' ? (
                    <ArrowUpNarrowWide className="h-3.5 w-3.5" />
                  ) : (
                    <ArrowDownWideNarrow className="h-3.5 w-3.5" />
                  )}
                  {sortOrder === 'asc' ? 'Oldest first' : 'Newest first'}
                </Button>

                <DropdownMenu>
                  <DropdownMenuTrigger asChild>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      className="h-8 gap-1.5 px-2.5 text-xs"
                    >
                      <Download className="h-3.5 w-3.5" />
                      Export
                    </Button>
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="w-60">
                    <DropdownMenuItem onClick={handleExportExecutiveBrief}>
                      Export Executive Brief (HTML)
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem onClick={handleExportCsv}>
                      Export CSV
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={handleExportMarkdown}>
                      Export Markdown (SoF)
                    </DropdownMenuItem>
                  </DropdownMenuContent>
                </DropdownMenu>

                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-8 gap-1.5 px-2.5 text-xs"
                  disabled={refreshing}
                  onClick={() => void fetchData(true)}
                >
                  <RefreshCw
                    className={cn('h-3.5 w-3.5', refreshing && 'animate-spin')}
                  />
                  Refresh
                </Button>
              </div>
            </div>

            {/* Inline undo / error banners */}
            {undoAction && (
              <div className="flex items-center justify-between gap-3 rounded-lg border border-border bg-muted/40 px-3.5 py-2 text-xs">
                <span className="text-foreground">{undoAction.label}</span>
                <div className="flex items-center gap-2 shrink-0">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1 px-2 text-xs"
                    onClick={() => void handleUndo()}
                  >
                    <Undo2 className="h-3 w-3" />
                    Undo
                  </Button>
                  <button
                    type="button"
                    aria-label="Dismiss notice"
                    onClick={() => setUndoAction(null)}
                    className="text-muted-foreground hover:text-foreground"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>
            )}
            {tagActionError && (
              <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3.5 py-2 text-xs text-destructive">
                {tagActionError}
              </div>
            )}

            {/* 4-card KPI strip */}
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              <button
                type="button"
                onClick={() => setVerdictFilter('all')}
                className={cn(
                  'rounded-lg border bg-card p-3.5 text-left transition-colors hover:bg-muted/30',
                  verdictFilter === 'all' ? 'border-violet-500/60' : 'border-border'
                )}
              >
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Total Tagged</span>
                  <ShieldAlert className="h-3.5 w-3.5" />
                </div>
                <div className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
                  {verdictCounts.all}
                </div>
                <div className="mt-0.5 text-[11px] text-muted-foreground tabular-nums">
                  <span className="text-rose-300">{verdictCounts.m} Malicious</span>
                  {' · '}
                  <span className="text-amber-300">{verdictCounts.s} Suspicious</span>
                </div>
              </button>

              <div className="rounded-lg border border-border bg-card p-3.5">
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Incident Span</span>
                  <CalendarClock className="h-3.5 w-3.5" />
                </div>
                <div className="mt-1.5 text-lg font-semibold leading-8 truncate text-foreground">
                  {incidentSpan ? incidentSpan.label : '—'}
                </div>
                <div className="mt-0.5 text-[11px] text-muted-foreground">
                  {incidentSpan ? `${incidentSpan.duration} (UTC)` : 'No valid dates yet'}
                </div>
              </div>

              <div className="rounded-lg border border-border bg-card p-3.5">
                <div className="flex items-center justify-between text-xs text-muted-foreground">
                  <span>Affected Hosts</span>
                  <Server className="h-3.5 w-3.5" />
                </div>
                <div className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
                  {hostEntries.length}
                </div>
                <div className="mt-0.5 truncate text-[11px] text-muted-foreground font-mono">
                  {hostEntries.length > 0
                    ? hostEntries
                        .slice(0, 2)
                        .map((h) => h.compact)
                        .join(', ')
                    : '—'}
                </div>
              </div>

              {allPartition.undated.length > 0 ? (
                <button
                  type="button"
                  onClick={jumpToUndated}
                  className="rounded-lg border border-amber-500/30 bg-card p-3.5 text-left transition-colors hover:bg-amber-500/[0.06]"
                >
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>Undated</span>
                    <Clock className="h-3.5 w-3.5 text-amber-400" />
                  </div>
                  <div className="mt-1.5 text-2xl font-semibold tabular-nums text-amber-300">
                    {allPartition.undated.length}
                  </div>
                  <div className="mt-0.5 text-[11px] text-muted-foreground">
                    Placeholder dates · Click to view
                  </div>
                </button>
              ) : (
                <div className="rounded-lg border border-border bg-card p-3.5">
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>Artifact Types</span>
                    <List className="h-3.5 w-3.5" />
                  </div>
                  <div className="mt-1.5 text-2xl font-semibold tabular-nums text-foreground">
                    {artifactOptions.length}
                  </div>
                  <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                    {artifactOptions
                      .slice(0, 3)
                      .map((a) => a.label)
                      .join(', ')}
                  </div>
                </div>
              )}
            </div>

            {/* Visual Activity Scrubber / Date-Jump Bar */}
            {viewMode !== 'graph' && dateSummaries.length > 0 && (
              <div className="rounded-lg border border-border bg-card px-3.5 py-2.5 flex flex-wrap items-center gap-2">
                <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground mr-1">
                  Jump to date
                </span>
                {dateSummaries.map((d) => {
                  const maxCount = Math.max(...dateSummaries.map((x) => x.count), 1);
                  const malPct = Math.round((d.maliciousCount / maxCount) * 100);
                  const susPct = Math.round((d.suspiciousCount / maxCount) * 100);
                  return (
                    <button
                      key={d.date}
                      type="button"
                      onClick={() => scrollToDate(d.date)}
                      className="group flex flex-col gap-1 rounded-md border border-border bg-muted/30 px-2.5 py-1.5 text-left transition-colors hover:border-violet-500/50 hover:bg-violet-500/[0.08]"
                    >
                      <div className="flex items-center gap-1.5 text-xs">
                        <span className="font-medium text-foreground">
                          {formatShortDate(d.date)}
                        </span>
                        <span className="tabular-nums text-[11px] text-muted-foreground">
                          ({d.count})
                        </span>
                      </div>
                      <div className="flex h-1 w-16 overflow-hidden rounded-full bg-muted">
                        {malPct > 0 && (
                          <div
                            className="h-full bg-rose-500"
                            style={{ width: `${Math.max(malPct, 12)}%` }}
                          />
                        )}
                        {susPct > 0 && (
                          <div
                            className="h-full bg-amber-400"
                            style={{ width: `${Math.max(susPct, 10)}%` }}
                          />
                        )}
                      </div>
                    </button>
                  );
                })}
              </div>
            )}

            {/* Single-row Filter & View Toolbar */}
            <div className="flex flex-wrap items-center gap-2">
              <ToggleGroup
                type="single"
                value={verdictFilter}
                onValueChange={(v) => {
                  if (v === 'all' || v === 'm' || v === 's') setVerdictFilter(v);
                }}
                className="rounded-md border border-border bg-card p-0.5 shrink-0"
              >
                <ToggleGroupItem
                  value="all"
                  className="h-7 px-2.5 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground"
                >
                  All ({verdictCounts.all})
                </ToggleGroupItem>
                <ToggleGroupItem
                  value="m"
                  className="h-7 px-2.5 text-xs data-[state=on]:bg-rose-500/20 data-[state=on]:text-rose-300"
                >
                  Malicious ({verdictCounts.m})
                </ToggleGroupItem>
                <ToggleGroupItem
                  value="s"
                  className="h-7 px-2.5 text-xs data-[state=on]:bg-amber-500/20 data-[state=on]:text-amber-300"
                >
                  Suspicious ({verdictCounts.s})
                </ToggleGroupItem>
              </ToggleGroup>

              {hostEntries.length > 0 && (
                <IncidentTimelineHostPicker
                  hostEntries={hostEntries}
                  selectedHosts={selectedHosts}
                  onChange={setSelectedHosts}
                />
              )}

              <Select value={artifactFilter} onValueChange={setArtifactFilter}>
                <SelectTrigger className="h-8 w-[150px] text-xs shrink-0">
                  <SelectValue placeholder="All sources" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All sources</SelectItem>
                  {artifactOptions.map((opt) => (
                    <SelectItem key={opt.key} value={opt.key}>
                      {opt.label} ({opt.count})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>

              <div className="relative min-w-[190px] flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-muted-foreground" />
                <Input
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter summary, path, host, notes…"
                  className="h-8 pl-8 pr-7 text-xs"
                />
                {searchQuery && (
                  <button
                    type="button"
                    aria-label="Clear search"
                    onClick={() => setSearchQuery('')}
                    className="absolute right-2 top-2 text-muted-foreground hover:text-foreground"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              {viewMode === 'timeline' && (
                <Select
                  value={gapOption}
                  onValueChange={(v) => setGapOption(v as GapThresholdOption)}
                >
                  <SelectTrigger className="h-8 w-[124px] text-xs shrink-0">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="15m">Gaps: &gt;15m</SelectItem>
                    <SelectItem value="1h">Gaps: &gt;1h</SelectItem>
                    <SelectItem value="24h">Gaps: &gt;24h</SelectItem>
                    <SelectItem value="off">Gaps: Off</SelectItem>
                  </SelectContent>
                </Select>
              )}

              <ToggleGroup
                type="single"
                value={viewMode}
                onValueChange={(v) => {
                  if (v === 'timeline' || v === 'table' || v === 'graph') setViewMode(v);
                }}
                className="rounded-md border border-border bg-card p-0.5 shrink-0"
              >
                <ToggleGroupItem
                  value="timeline"
                  aria-label="Timeline view"
                  className="h-7 gap-1 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground"
                >
                  <List className="h-3.5 w-3.5" />
                  Timeline
                </ToggleGroupItem>
                <ToggleGroupItem
                  value="table"
                  aria-label="Table view"
                  className="h-7 gap-1 px-2 text-xs data-[state=on]:bg-muted data-[state=on]:text-foreground"
                >
                  <Table2 className="h-3.5 w-3.5" />
                  Table
                </ToggleGroupItem>
                <ToggleGroupItem
                  value="graph"
                  aria-label="Attack Graph view"
                  className="h-7 gap-1 px-2 text-xs data-[state=on]:bg-violet-500/20 data-[state=on]:text-violet-200"
                >
                  <Network className="h-3.5 w-3.5" />
                  Attack Graph
                </ToggleGroupItem>
              </ToggleGroup>

              {hasActiveFilters && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="h-8 px-2 text-xs text-muted-foreground hover:text-foreground shrink-0"
                  onClick={clearAllFilters}
                >
                  Clear
                </Button>
              )}
            </div>

            {/* Main canvas: Chronological Rail, Dense Table, or Interactive Attack Graph */}
            {visibleDated.length === 0 && visibleUndated.length === 0 ? (
              <div className="rounded-lg border border-border bg-card p-8 text-center space-y-2">
                <p className="text-sm text-muted-foreground">
                  No tagged records match the current filters.
                </p>
                {hasActiveFilters && (
                  <Button variant="outline" size="sm" onClick={clearAllFilters}>
                    Clear filters
                  </Button>
                )}
              </div>
            ) : viewMode === 'graph' ? (
              <IncidentAttackGraph
                caseId={caseId}
                caseName={caseName}
                events={filteredEvents}
                systems={systems}
                milestones={milestones}
                graphState={graphState}
                onGraphStateChange={setGraphState}
                latestCommentsByKey={latestCommentsByKey}
                onSelectEvent={(ev) => setSelectedEvent(ev)}
                onFilterToHost={(rawHost) => {
                  setSelectedHosts([rawHost]);
                  setViewMode('timeline');
                }}
              />
            ) : viewMode === 'timeline' ? (
              <div className="space-y-1.5">
                {milestones.length > 0 && (
                  <div className="rounded-lg border border-violet-500/35 bg-violet-500/[0.06] px-3.5 py-2.5 space-y-2">
                    <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-violet-300">
                      <Flag className="h-3.5 w-3.5" />
                      Analyst Milestones ({milestones.length})
                    </div>
                    <div className="space-y-1.5">
                      {milestones.map((m) => (
                        <div
                          key={m.id}
                          className="flex flex-wrap items-start justify-between gap-2 rounded-md border border-violet-500/25 bg-card/80 px-3 py-2 text-xs"
                        >
                          <div className="min-w-0 flex-1 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-[11px] tabular-nums text-muted-foreground">
                                {formatIncidentUtcTimestamp(m.timestamp)} UTC
                              </span>
                              <Badge
                                variant="outline"
                                className="h-4 border-violet-500/40 bg-violet-500/15 px-1.5 text-[10px] text-violet-200"
                              >
                                {m.source_label}
                              </Badge>
                              <Badge
                                variant="outline"
                                className={cn(
                                  'h-4 px-1.5 text-[10px]',
                                  ATTACK_TACTICS[m.tactic]?.badgeClass
                                )}
                              >
                                {ATTACK_TACTICS[m.tactic]?.shortLabel}
                              </Badge>
                              {m.host_name && (
                                <span className="font-mono text-[11px] text-foreground/85">
                                  {formatCompactHostName(m.host_name)}
                                  {m.target_host ? ` → ${formatCompactHostName(m.target_host)}` : ''}
                                </span>
                              )}
                            </div>
                            <div className="font-medium text-foreground">{m.title}</div>
                            {m.description && (
                              <div className="text-muted-foreground">{m.description}</div>
                            )}
                          </div>
                          <Button
                            type="button"
                            variant="ghost"
                            size="icon"
                            aria-label={`Delete milestone ${m.title}`}
                            className="h-6 w-6 text-muted-foreground hover:text-destructive shrink-0"
                            onClick={() => void handleDeleteMilestone(m.id)}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
                {timelineItems.map((item, idx) => {
                  if (item.type === 'date') {
                    return (
                      <div
                        key={`date-${item.date}-${idx}`}
                        id={`timeline-date-${item.date}`}
                        className="sticky top-0 z-10 -mx-1 mt-3 first:mt-0 flex items-center gap-2.5 bg-background/95 px-1 py-2 backdrop-blur-sm scroll-mt-16"
                      >
                        <span className="h-2.5 w-2.5 rounded-full bg-violet-500 shrink-0" />
                        <span className="text-xs font-semibold tracking-wide text-foreground">
                          {formatDateHeading(item.date)}
                        </span>
                        <span className="text-[11px] text-muted-foreground tabular-nums">
                          {item.eventCount} event{item.eventCount === 1 ? '' : 's'}
                          {item.hostCount > 0
                            ? ` · ${item.hostCount} host${item.hostCount === 1 ? '' : 's'}`
                            : ''}
                        </span>
                        <Separator className="flex-1" />
                      </div>
                    );
                  }
                  if (item.type === 'gap') {
                    const gapHref = buildGapSearchHref(
                      caseId,
                      { startTs: item.startTs, endTs: item.endTs },
                      selectedHosts
                    );
                    const startLabel = formatIncidentUtcTimestamp(item.startTs).slice(5, 16);
                    const endLabel = formatIncidentUtcTimestamp(item.endTs).slice(5, 16);
                    return (
                      <div
                        key={`gap-${item.startTs}-${idx}`}
                        className="flex items-center gap-3 py-1.5 pl-1"
                      >
                        <div className="flex w-full flex-wrap items-center justify-between gap-2 rounded-md border border-dashed px-3 py-1.5 text-xs border-border/90 bg-muted/20">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={cn(
                                'font-medium tabular-nums',
                                item.isMajor ? 'text-amber-300' : 'text-muted-foreground'
                              )}
                            >
                              {formatGapDuration(item.ms)} quiet gap
                            </span>
                            <span className="font-mono text-[11px] text-muted-foreground">
                              {startLabel} → {endLabel} UTC
                            </span>
                          </div>
                          <Link
                            href={gapHref}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-[11px] font-medium text-violet-300 hover:text-violet-200 hover:underline underline-offset-2"
                          >
                            Investigate gap in Search
                            <ExternalLink className="h-3 w-3" />
                          </Link>
                        </div>
                      </div>
                    );
                  }
                  return renderEventCard(item.event, {
                    deltaFromPrevMs: item.deltaFromPrevMs,
                  });
                })}
              </div>
            ) : (
              <div className="overflow-hidden rounded-lg border border-border bg-card">
                <Table>
                  <TableHeader>
                    <TableRow className="hover:bg-transparent">
                      <TableHead className="w-[165px] text-xs">Timestamp (UTC)</TableHead>
                      <TableHead className="w-[100px] text-xs">Verdict</TableHead>
                      <TableHead className="w-[160px] text-xs">Host</TableHead>
                      <TableHead className="w-[100px] text-xs">Artifact</TableHead>
                      <TableHead className="text-xs">Summary &amp; Note</TableHead>
                      <TableHead className="w-[76px] text-right text-xs">Actions</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {orderedTableEvents.map((event) => {
                      const { source, description, artifactInfo, isMalicious, isSuspicious } =
                        describeTimelineEvent(event);
                      const k = eventKey(event);
                      const latestComment =
                        latestCommentsByKey[
                          recordCommentPresenceKey(event._index ?? '', event._id ?? '')
                        ];
                      const isSelected = selectedEvent != null && eventKey(selectedEvent) === k;
                      const aroundHref = buildAroundEventSearchHref(
                        caseId,
                        source?.['@timestamp'],
                        source?.system_name,
                        15
                      );
                      return (
                        <TableRow
                          key={k}
                          {...{ [SHEET_SELECTABLE_ROW_ATTR]: '' }}
                          onClick={() => setSelectedEvent(event)}
                          className={cn(
                            'cursor-pointer',
                            isSelected && 'bg-violet-500/[0.08] hover:bg-violet-500/[0.12]'
                          )}
                        >
                          <TableCell className="font-mono text-xs tabular-nums whitespace-nowrap text-muted-foreground">
                            {formatIncidentUtcTimestamp(source?.['@timestamp'])}
                          </TableCell>
                          <TableCell>
                            {isMalicious ? (
                              <Badge
                                variant="outline"
                                className="h-5 border-rose-500/40 bg-rose-500/15 px-1.5 text-[11px] text-rose-300"
                              >
                                Malicious
                              </Badge>
                            ) : isSuspicious ? (
                              <Badge
                                variant="outline"
                                className="h-5 border-amber-500/40 bg-amber-500/15 px-1.5 text-[11px] text-amber-300"
                              >
                                Suspicious
                              </Badge>
                            ) : null}
                          </TableCell>
                          <TableCell>
                            {source?.system_name ? renderHostPill(source.system_name) : '—'}
                          </TableCell>
                          <TableCell className="text-xs text-muted-foreground">
                            {artifactInfo.name}
                          </TableCell>
                          <TableCell className="max-w-[460px]">
                            <div className="truncate text-xs text-foreground">{description}</div>
                            {latestComment?.body ? (
                              <div className="mt-0.5 truncate text-[11px] text-violet-300/90">
                                {timelineAuthorLabel(latestComment.author)}: {latestComment.body}
                              </div>
                            ) : null}
                          </TableCell>
                          <TableCell
                            className="text-right"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <div className="flex items-center justify-end gap-1">
                              <Button
                                asChild
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 text-muted-foreground hover:text-foreground"
                              >
                                <Link
                                  href={aroundHref}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  aria-label="Pivot ±15m in Search"
                                >
                                  <Search className="h-3.5 w-3.5" />
                                </Link>
                              </Button>
                              {caseIdNum != null && (
                                <DropdownMenu>
                                  <DropdownMenuTrigger asChild>
                                    <Button
                                      type="button"
                                      variant="ghost"
                                      size="icon"
                                      aria-label="Event verdict actions"
                                      className="h-7 w-7 text-muted-foreground hover:text-foreground"
                                    >
                                      <MoreHorizontal className="h-3.5 w-3.5" />
                                    </Button>
                                  </DropdownMenuTrigger>
                                  <DropdownMenuContent align="end" className="w-48">
                                    <DropdownMenuItem
                                      disabled={isMalicious}
                                      onClick={() => void handleUpdateVerdict(event, 'm')}
                                    >
                                      Mark Malicious
                                    </DropdownMenuItem>
                                    <DropdownMenuItem
                                      disabled={isSuspicious}
                                      onClick={() => void handleUpdateVerdict(event, 's')}
                                    >
                                      Mark Suspicious
                                    </DropdownMenuItem>
                                    <DropdownMenuSeparator />
                                    <DropdownMenuItem
                                      className="text-destructive focus:text-destructive"
                                      onClick={() => void handleUpdateVerdict(event, null)}
                                    >
                                      Remove from timeline
                                    </DropdownMenuItem>
                                  </DropdownMenuContent>
                                </DropdownMenu>
                              )}
                            </div>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </div>
            )}

            {/* Collapsible Undated / Placeholder Timestamps Section */}
            {viewMode !== 'graph' && visibleUndated.length > 0 && (
              <section
                ref={undatedSectionRef}
                className="rounded-lg border border-amber-500/25 bg-card overflow-hidden scroll-mt-16"
              >
                <button
                  type="button"
                  onClick={() => setUndatedExpanded((prev) => !prev)}
                  className="flex w-full items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-muted/30"
                >
                  <div className="flex items-center gap-2">
                    {undatedExpanded ? (
                      <ChevronDown className="h-4 w-4 text-amber-400" />
                    ) : (
                      <ChevronRight className="h-4 w-4 text-amber-400" />
                    )}
                    <span className="text-sm font-medium text-foreground">
                      Undated / Unverified Timestamps
                    </span>
                    <Badge
                      variant="outline"
                      className="h-5 border-amber-500/40 bg-amber-500/15 px-1.5 text-[11px] tabular-nums text-amber-300"
                    >
                      {visibleUndated.length}
                    </Badge>
                  </div>
                  <span className="hidden sm:inline text-xs text-muted-foreground">
                    Excluded from incident span and gap math (e.g. 1700-01-01 placeholders)
                  </span>
                </button>
                {undatedExpanded && (
                  <div className="border-t border-border p-3 space-y-2 bg-background/40">
                    {visibleUndated.map((event) =>
                      renderEventCard(event, { deltaFromPrevMs: null, isUndated: true })
                    )}
                  </div>
                )}
              </section>
            )}
          </div>
        )}

        {/* Standard Resizable Caret Detail Sidebar */}
        <ResizableDetailSheet
          open={selectedEvent != null}
          onOpenChange={(open) => {
            if (!open) setSelectedEvent(null);
          }}
          storageKey="fe.incident-timeline-sidebar.width"
          defaultWidth={640}
          resizeLabel="Resize event details panel"
          closeLabel="Close event details panel"
        >
          {selectedEvent && (
            <div className="flex h-full min-h-0 flex-col">
              <SheetTitle className="sr-only">Event Details</SheetTitle>
              <SheetDescription className="sr-only">
                Detailed forensic record, raw JSON, comments, and quick verdict controls.
              </SheetDescription>

              {/* Quick verdict & Search pivot action bar */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/20 px-4 py-2 shrink-0">
                {caseIdNum != null ? (
                  <div className="flex items-center gap-1.5">
                    <Button
                      type="button"
                      size="sm"
                      variant={selectedIsMalicious ? 'destructive' : 'outline'}
                      className="h-7 px-2 text-xs"
                      disabled={updatingTagKey === eventKey(selectedEvent)}
                      onClick={() => void handleUpdateVerdict(selectedEvent, 'm')}
                    >
                      Malicious
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className={cn(
                        'h-7 px-2 text-xs',
                        selectedIsSuspicious &&
                          'border-amber-500/50 bg-amber-500/20 text-amber-300'
                      )}
                      disabled={updatingTagKey === eventKey(selectedEvent)}
                      onClick={() => void handleUpdateVerdict(selectedEvent, 's')}
                    >
                      Suspicious
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="h-7 px-2 text-xs text-muted-foreground hover:text-destructive"
                      disabled={updatingTagKey === eventKey(selectedEvent)}
                      onClick={() => void handleUpdateVerdict(selectedEvent, null)}
                    >
                      Remove
                    </Button>
                  </div>
                ) : (
                  <span />
                )}

                <div className="flex items-center gap-1.5">
                  {selectedAroundHref && (
                    <Button asChild size="sm" variant="outline" className="h-7 px-2 text-xs gap-1">
                      <Link
                        href={selectedAroundHref}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <Clock className="h-3 w-3" />
                        ±15m
                      </Link>
                    </Button>
                  )}
                  {selectedDocHref && (
                    <Button asChild size="sm" variant="outline" className="h-7 px-2 text-xs gap-1">
                      <Link
                        href={selectedDocHref}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <ExternalLink className="h-3 w-3" />
                        Search
                      </Link>
                    </Button>
                  )}
                </div>
              </div>

              <div className="min-h-0 flex-1 overflow-hidden">
                <SystemSidebar
                  selectedEvent={selectedEvent}
                  hideCloseButton
                  caseId={caseIdNum}
                  onRecordCommentChanged={refetchCommentPresence}
                  onOpenSession={
                    caseIdNum != null
                      ? ({
                          systemName,
                          logonId,
                          identityDisplayName,
                          identitySid,
                          identityDomain,
                        }) => {
                          setSessionTarget({
                            systemName,
                            logonId,
                            identityDisplayName,
                            identitySid,
                            identityDomain,
                          });
                          setSessionPanelOpen(true);
                        }
                      : undefined
                  }
                  onClose={() => setSelectedEvent(null)}
                />
              </div>
            </div>
          )}
        </ResizableDetailSheet>

        {caseIdNum != null ? (
          <SessionTimelinePanel
            orgId={caseIdNum}
            target={sessionTarget}
            open={sessionPanelOpen}
            onOpenChange={(open) => {
              setSessionPanelOpen(open);
              if (!open) setSessionTarget(null);
            }}
          />
        ) : null}

        {/* Phase 2: Add Manual Analyst Milestone Dialog */}
        <Dialog open={milestoneModalOpen} onOpenChange={setMilestoneModalOpen}>
          <DialogContent className="sm:max-w-lg">
            <DialogHeader>
              <DialogTitle>Add Analyst Milestone</DialogTitle>
              <DialogDescription>
                Add a non-artifact event (e.g., phishing reported, host isolated, helpdesk call) to the Statement of Facts timeline and Attack Graph.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-3 py-1">
              <div className="flex flex-wrap items-center gap-1.5">
                {['Phishing', 'Containment', 'Helpdesk', 'Ransom Note', 'Legal', 'Observation'].map(
                  (preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => {
                        setMsCategory(preset);
                        if (preset === 'Phishing') setMsTactic('initial_access');
                        else if (preset === 'Containment') setMsTactic('defense_evasion');
                        else if (preset === 'Ransom Note') setMsTactic('defense_evasion');
                      }}
                      className={cn(
                        'rounded-md border px-2 py-0.5 text-[11px] font-medium transition-colors',
                        msCategory === preset
                          ? 'border-violet-500/60 bg-violet-500/20 text-violet-200'
                          : 'border-border bg-muted/20 text-muted-foreground hover:text-foreground'
                      )}
                    >
                      {preset}
                    </button>
                  )
                )}
              </div>

              <div className="space-y-1.5">
                <Label className="text-xs">Title</Label>
                <Input
                  value={msTitle}
                  onChange={(e) => setMsTitle(e.target.value)}
                  placeholder="e.g., Phishing email opened by finance user"
                  className="h-9 text-xs"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-xs">Timestamp (UTC)</Label>
                  <Input
                    type="datetime-local"
                    value={msTimestamp}
                    onChange={(e) => setMsTimestamp(e.target.value)}
                    className="h-9 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-xs">Kill-chain stage</Label>
                  <Select
                    value={msTactic}
                    onValueChange={(v) => setMsTactic(v as AttackTactic)}
                  >
                    <SelectTrigger className="h-9 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TACTIC_ORDER.map((t) => (
                        <SelectItem key={t} value={t}>
                          {ATTACK_TACTICS[t].label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="space-y-1.5">
                  <Label className="text-xs">Source / Host (optional)</Label>
                  <Input
                    value={msHost}
                    onChange={(e) => setMsHost(e.target.value)}
                    placeholder="e.g., Phishing Email or WS-01"
                    className="h-9 text-xs font-mono"
                  />
                </div>
                <div className="space-y-1.5">
                  <Label className="text-xs">Target Host (optional arrow)</Label>
                  <Input
                    value={msTargetHost}
                    onChange={(e) => setMsTargetHost(e.target.value)}
                    placeholder="e.g., LELCO1D-MAORTI1"
                    className="h-9 text-xs font-mono"
                  />
                </div>
              </div>

              <div className="space-y-1.5">
                <Label className="text-xs">Description / Notes (optional)</Label>
                <Input
                  value={msDescription}
                  onChange={(e) => setMsDescription(e.target.value)}
                  placeholder="Context for the Statement of Facts and Executive Brief"
                  className="h-9 text-xs"
                />
              </div>
            </div>
            <DialogFooter>
              <Button
                variant="outline"
                size="sm"
                onClick={() => setMilestoneModalOpen(false)}
              >
                Cancel
              </Button>
              <Button
                size="sm"
                disabled={savingMilestone || !msTitle.trim()}
                onClick={() => void handleCreateMilestone()}
              >
                {savingMilestone ? 'Saving…' : 'Save Milestone'}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </>
    </TooltipProvider>
  );
}
