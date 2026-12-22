"use client"

import * as React from "react"
import { apiFetch } from '@/lib/api-client'
import { SEARCH_UNAVAILABLE_MESSAGE } from '@/lib/analyst-load-error'
import {
  SEARCH_BULK_UPDATE_PATH,
  SEARCH_DSL_PATH,
  SEARCH_ESQL_PATH,
  SEARCH_UPDATE_PATH,
  buildDslProxyPayload,
} from '@/lib/elasticsearch-public'
import {
  SEARCH_RESULT_WINDOW,
  classicSearchPaging,
  classicTotalRecordsLabel,
  formatRecordCount,
} from '@/lib/classic-search-totals'
import {
  TAG_FILTER_LETTERS,
  buildClassicElasticsearchBody,
  normalizeTagFilterParam,
  tagFilterLetters,
  type TagFilterLetter,
} from '@/lib/classic-search-body'
import {
  Folder,
  FileText,
  Tag,
  ChevronDown,
  ChevronUp,
  Database,
  Server,
  Calendar as CalendarIcon,
  AlertCircle,
  Bug,
  Octagon,
  Play,
  Download,
  Terminal,
  Loader2,
  MessageSquare,
  Link2,
  X,
} from "lucide-react"
import {
  ColumnDef,
  ColumnFiltersState,
  SortingState,
  VisibilityState,
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useReactTable,
} from "@tanstack/react-table"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Input } from "@/components/ui/input"
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table"
import { cn } from "@/lib/utils"
import { useRef, useState, useEffect, useCallback, useMemo } from "react"
import { AppliedFieldFiltersBar } from "@/components/AppliedFieldFiltersBar"
import { EsqlQueryInput } from "@/components/EsqlQueryInput"
import { extractEsqlFromIndices } from "@/lib/esql-suggestions"
import {
  ResizableDetailSheet,
  SHEET_SELECTABLE_ROW_ATTR,
} from "@/components/ResizableDetailSheet"
import { SystemSidebar } from "./SystemSidebar"
import {
  SessionTimelinePanel,
  type SessionTimelineTarget,
} from "@/components/SessionTimelinePanel"
import {
  canonicalArtifactIndex,
  getArtifactInfo,
  resolveArtifactIndexForDetails,
} from "@/lib/artifacts"
import {
  getEvtxChannel,
  getEvtxEventId,
} from "@/lib/evtx-normalize"
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select"
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu"
import { useRouter, useSearchParams } from "next/navigation"
import { Calendar } from "@/components/ui/calendar"
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover"
import { DateRange } from "react-day-picker"
import { Label } from "@/components/ui/label"
import { formatters } from "@/lib/formatters"
import type { ArtifactSource as FormatterArtifactSource } from "@/lib/formatters/types"
import { lnkShortcutBasename } from "@/lib/formatters/lnk"
import {
  PATH_AS_OF_MFT_LABEL,
  PATH_MAY_BE_STALE_LABEL,
  usnPathDisplayFromSource,
} from "@/lib/formatters/usnjrnl"
import {
  fetchRecordCommentBodies,
  fetchRecordCommentPresence,
  recordCommentPresenceKey,
} from "@/lib/record-comment-keys"
import {
  bulkSaveRecordTags,
  fetchRecordTagsLookup,
  overlayPostgresRecordTags,
  type TriageTagLetter,
} from "@/lib/record-tags"
import {
  buildSearchCsv,
  downloadCsvFile,
  searchCsvFilename,
} from "@/lib/search-csv-export"
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from "@/components/ui/tooltip"
import { FilterableArtifactChipsRow } from "@/components/FilterableArtifactChipsRow"
import {
  TimeRangeEditor,
  TimeRangePopover,
} from "@/components/TimeRangePopover"
import { HostnameFilterButton } from "@/components/HostnameFilterButton"
import type { ArtifactSource } from "@/lib/artifact-filterable-fields"
import {
  usnAttributesFromSource,
  usnMftReferenceFromSource,
  ntfsReferenceFromSource,
} from "@/lib/artifact-filterable-fields"
import {
  fetchFileVaultResidentPresence,
  fileVaultResidentPresenceKey,
  type FileVaultResidentPresenceHit,
} from "@/lib/filevault-resident-presence"
import { FileVaultResidentBadge } from "@/components/FileVaultResidentBadge"
import { formatUTCTimestamp } from "@/lib/formatUTCTimestamp"
import {
  HOSTNAME_ES_FIELD,
  appendFieldFilter,
  createFieldFilterRule,
  fieldFilterIdentity,
  mergeUrlFieldFilters,
  replaceFieldFilter,
  serializeFieldFilterRules,
  type FieldFilterRule,
  type HostnameFilterOp,
  type HostnameFilterRule,
} from "@/lib/field-filters"

export type { HostnameFilterOp } from "@/lib/field-filters"

// Update the SearchResult type to match the new structure
export interface SearchResult {
  _id: string;
  _index: string;
  _score?: number;
  _source: {
    '@timestamp': string;
    case_name: string;
    system_name: string;
    tags?: string[];
    // Registry specific fields
    type?: 'key' | 'value';
    key_path?: string;
    value_name?: string;
    value_type?: string;
    data?: string;
    hive_type?: string;
    is_deleted?: boolean;
    // MFT fields
    FullPath?: string;
    FileSize?: string | number;
    event_types?: string[];
    // EVTX fields
    Event?: {
      System?: {
        EventID?: number;
        Channel?: string;
        Computer?: string;
        Provider_attributes?: {
          Name?: string;
        };
      }
    };
    // USN fields
    filename?: string;
    reason?: string;
    fileAttributes?: string;
    mftEntryNumber?: number;
    mftSeqNumber?: number;
    
    // Add Defender-specific fields
    event_type?: string;
    detection_category?: string;
    detection_platform?: string;
    detection_name?: string;
    av_signature?: string;
    detection_type?: string;
    process_info?: {
      pid?: string;
      process_id?: string;
      process_start?: string;
    };
    file_path?: string;
    cmdline?: string;
    /** PowerShell / OCSF-style user attribution */
    actor?: { user?: { name?: string } };
    user?: { name?: string };
    version_info?: {
      product?: string;
    };
    // Update/add service-specific fields
    service_action?: string | 'started' | 'stopped';
    service_name?: string;
    service_id?: string;
    exit_code?: number;
    message?: string;  // For the full service message
    process?: {
      cmd_line?: string;
      command_line?: string;
    };
    // Shellbags fields (OCSF format)
    file?: {
      name?: string;
      path?: string;
    };
    unmapped?: {
      shell_type?: string;
      navigation_path?: string;
      mft_reference?: string;
      has_been_explored?: boolean;
      mru_position?: number;
      execution_time_unknown?: boolean;
    };
  };
  _meta?: {
    rawHit?: {
      _source?: {
        '@timestamp': string;
        // ... other source fields
      };
      _index?: string;
    };
  };
  /** TanStack table row shape (some code paths attach nested `original`) */
  original?: Pick<SearchResult, '_meta' | '_index'>;
}

// Helper function to get raw value
const getRawValue = (value: unknown): unknown => {
  if (value && typeof value === 'object' && 'raw' in value) {
    return value.raw;
  }
  return value;
}

/**
 * Normalize `tags` from classic `_search` hits (string[]) or ES|QL rows (often a
 * scalar string or other shape) so row styling and stats can use `.includes`.
 */
function normalizeTagsToArray(tags: unknown): string[] {
  if (tags == null) return [];
  if (Array.isArray(tags)) {
    return tags.filter((t): t is string => typeof t === 'string');
  }
  if (typeof tags === 'string') {
    if (tags === '') return [];
    return tags
      .split(/[, ]+/)
      .map((t) => t.trim())
      .filter(Boolean);
  }
  return [];
}

function sourceTagsHasTag(tags: unknown, tag: string): boolean {
  return normalizeTagsToArray(tags).includes(tag);
}

/** Skip global shortcuts while the user is typing in a field (e.g. comment box). */
function eventTargetIsEditableField(target: EventTarget | null): boolean {
  const el = target instanceof HTMLElement ? target : null;
  if (!el) return false;
  if (el.isContentEditable) return true;
  const tag = el.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (el.closest('[contenteditable="true"]')) return true;
  return false;
}

// Update getRowColorClass with more distinct and darker colors; selected rows are highly visible
const getRowColorClass = (row: SearchResult, isSelected: boolean) => {
  const tags = normalizeTagsToArray(row._source?.tags)
  const selectedStyles = 'border-l-4 border-primary bg-primary/20 hover:bg-primary/25 dark:bg-primary/25 dark:hover:bg-primary/30'
  if (tags.includes('m')) {
    return isSelected
      ? 'bg-red-500/50 hover:bg-red-500/60 dark:bg-red-900/70 dark:hover:bg-red-900/90 border-l-4 border-red-600 dark:border-red-500'
      : 'bg-red-500/30 hover:bg-red-500/40 dark:bg-red-900/40 dark:hover:bg-red-900/60'
  }
  if (tags.includes('s')) {
    return isSelected
      ? 'bg-yellow-500/50 hover:bg-yellow-500/60 dark:bg-yellow-900/70 dark:hover:bg-yellow-900/90 border-l-4 border-yellow-600 dark:border-yellow-500'
      : 'bg-yellow-500/30 hover:bg-yellow-500/40 dark:bg-yellow-900/40 dark:hover:bg-yellow-900/60'
  }
  if (tags.includes('g')) {
    return isSelected
      ? 'bg-emerald-500/50 hover:bg-emerald-500/60 dark:bg-emerald-900/70 dark:hover:bg-emerald-900/90 border-l-4 border-emerald-600 dark:border-emerald-500'
      : 'bg-emerald-500/30 hover:bg-emerald-500/40 dark:bg-emerald-900/40 dark:hover:bg-emerald-900/60'
  }
  return isSelected
    ? selectedStyles
    : ''
}


const SEARCH_SOURCE_FIELDS = [
  '@timestamp',
  'case_name',
  'system_name',
  'tags',
  'type',
  'key_path',
  'value_name',
  'value_type',
  'data',
  'hive_type',
  'is_deleted',
  'FullPath',
  'FileSize',
  'IsADirectory',
  'event_types',
  'Event',
  'filename',
  'reason',
  'fileAttributes',
  'mftEntryNumber',
  'file',
  'unmapped',
  'event_type',
  'detection_category',
  'detection_platform',
  'detection_name',
  'av_signature',
  'detection_type',
  'process_info',
  'file_path',
  'cmdline',
  'service_action',
  'version_info',
  'service_name',
  'service_id',
  'exit_code',
  'message',
  'process',
  'reference_number',
  // OCSF envelope (defender and other OCSF indices) – include so Raw Data tab shows full doc
  'class_uid',
  'type_uid',
  'activity_id',
  'category_uid',
  'severity_id',
  'time',
  'finding_info',
  'device',
  'metadata',
  'is_alert',
  'status_id',
  'impact_id',
  'resources',
  'malware',
  'observables',
  'evidences',
  // UAL / OCSF access logs
  'actor',
  'user',
  'win_service',
  'src_endpoint',
  'count',
  'authenticated_user',
  'role_description',
  'ip_address',
  'total_accesses',
  'mftSeqNumber',
  // Extended artifact fields (amcache, shimcache, srum, jumplist, browser, iis, memory, evtx/sysmon)
  'package',
  'http_request',
  'http_response',
  'dst_endpoint',
  'start_time',
  'end_time',
  'connection_info',
  'query',
  'reg_key',
  'reg_value',
  'activity_name',
  'module',
  'kind',
  'analytic',
  'capture_time_known',
  'path',
  'position',
  'last_modified',
  'executed',
  'layout',
  'control_set',
  'hive_source',
  'source_path',
  'is_current_control_set',
  'url',
];

// Export for incident timeline fetch (reuse same _source shape)
export { SEARCH_SOURCE_FIELDS };

type QueryLanguageMode = 'classic' | 'esql';

interface EsqlColumnMeta {
  name: string;
  type?: string;
}

function setNestedSourceField(target: Record<string, unknown>, path: string, value: unknown) {
  const parts = path.split('.');
  if (parts.length === 1) {
    target[parts[0]] = value;
    return;
  }
  let cur: Record<string, unknown> = target;
  for (let i = 0; i < parts.length - 1; i++) {
    const p = parts[i];
    const next = cur[p];
    if (next == null) {
      cur[p] = {};
    } else if (typeof next !== 'object' || Array.isArray(next)) {
      return;
    }
    cur = cur[p] as Record<string, unknown>;
  }
  cur[parts[parts.length - 1]] = value;
}

function esqlResponseToSearchResults(
  data: { columns?: Array<EsqlColumnMeta | string>; values?: unknown[][] },
  fallbackIndex: string
): SearchResult[] {
  const columns = data.columns ?? [];
  const values = data.values ?? [];
  const names = columns.map((c) => (typeof c === 'string' ? c : c.name));
  const nameSet = new Set(names);

  return values.map((row, rowIndex) => {
    const source: Record<string, unknown> = {};
    let idFromRow: string | undefined;
    let indexFromRow: string | undefined;

    names.forEach((name, i) => {
      const v = row[i];
      if (name === '_id') {
        idFromRow = v != null ? String(v) : undefined;
        return;
      }
      if (name === '_index') {
        indexFromRow = v != null ? String(v) : undefined;
        return;
      }
      // Avoid overwriting scalar fields like `process.cmd_line` with `{ keyword: ... }`.
      if (name.endsWith('.keyword') && nameSet.has(name.slice(0, -'.keyword'.length))) {
        return;
      }
      if (v == null) {
        return;
      }
      if (name.includes('.')) {
        setNestedSourceField(source, name, v);
      } else {
        source[name] = v;
      }
    });

    const _id = idFromRow ?? `esql-row-${rowIndex}`;
    const _index = indexFromRow ?? fallbackIndex;

    return {
      _id,
      _index,
      _source: source as SearchResult['_source'],
    };
  });
}

// Add this helper function near the top with other utility functions
const convertWindowsFileTime = (fileTime: string): string => {
  try {
    // Convert string to BigInt since the number is too large for regular JavaScript numbers
    const hundred_nano = BigInt(fileTime);
    // Convert to milliseconds (divide by 10000 to convert from 100-nanosecond intervals to milliseconds)
    const milliseconds = Number(hundred_nano / BigInt(10000));
    // Subtract Windows epoch (January 1, 1601) to get Unix epoch (January 1, 1970)
    const unixTimestamp = milliseconds - 11644473600000;
    
    // Create Date object and format
    const date = new Date(unixTimestamp);
    return date.toLocaleString();
  } catch (error) {
    console.error('Error converting Windows file time:', error);
    return fileTime; // Return original string if conversion fails
  }
};

export type { HostnameFilterRule };

/** Artifact type filter ↔ URL `index` (comma-separated canonical names, e.g. evtx,mft). */
function parseArtifactIndexParam(raw: string | null | undefined): string[] | null {
  if (raw == null) return null;
  const parts = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : null;
}

function serializeArtifactIndexParam(filter: string[]): string | null {
  if (!filter.length || filter.includes('all')) return null;
  return filter.join(',');
}

function readSearchParam(name: string, searchParams: URLSearchParams | null): string | null {
  if (typeof window !== 'undefined') {
    const fromWindow = new URLSearchParams(window.location.search).get(name);
    if (fromWindow != null) return fromWindow;
  }
  return searchParams?.get(name) ?? null;
}

async function commentsForSearchCsv(
  caseId: number | null | undefined,
  rows: SearchResult[],
  presence: Record<string, boolean>
): Promise<Record<string, string>> {
  if (caseId == null || !Number.isFinite(caseId)) return {};
  const records = rows
    .filter(
      (row) =>
        presence[recordCommentPresenceKey(row._index, row._id)] === true
    )
    .map((row) => ({ es_index: row._index, es_doc_id: row._id }));
  if (records.length === 0) return {};
  try {
    return await fetchRecordCommentBodies(caseId, records);
  } catch {
    return {};
  }
}

interface SearchResultsProps {
  systemName: string | null;
  caseName?: string;
  artifactFilter?: string[];
  /** Django case id for record comments API */
  caseId?: number | null;
}

export default function SearchResults({ systemName, caseName, artifactFilter = ['all'], caseId }: SearchResultsProps) {
  const router = useRouter()
  const searchParams = useSearchParams()

  const updateUrl = useCallback(
    (updates: Record<string, string | null>) => {
      const params = new URLSearchParams(searchParams?.toString() ?? '');

      Object.entries(updates).forEach(([key, value]) => {
        if (value === null) {
          params.delete(key);
        } else {
          params.set(key, value);
        }
      });

      router.replace(`?${params.toString()}`, { scroll: false });
    },
    [router, searchParams]
  );

  const [sorting, setSorting] = useState<SortingState>([])
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([])
  const [columnVisibility, setColumnVisibility] = useState<VisibilityState>({})
  const [rowSelection, setRowSelection] = useState({})
  const [pageSize, setPageSize] = useState(() => {
    // Prefer window on client so refresh/hydration matches the address bar
    // (useSearchParams can be empty on the first client render).
    const fromWindow =
      typeof window !== 'undefined'
        ? new URLSearchParams(window.location.search).get('size')
        : null;
    const raw = Number(fromWindow ?? searchParams?.get('size') ?? '20');
    return Number.isFinite(raw) && raw > 0 ? Math.min(200, Math.floor(raw)) : 20;
  })
  // URL `page` is 0-based (same value written by handlePageChange).
  const [pageIndex, setPageIndex] = useState(() => {
    const fromWindow =
      typeof window !== 'undefined'
        ? new URLSearchParams(window.location.search).get('page')
        : null;
    const raw = Number(fromWindow ?? searchParams?.get('page') ?? '0');
    return Number.isFinite(raw) && raw >= 0 ? Math.floor(raw) : 0;
  })
  const [totalDocuments, setTotalDocuments] = useState<number | null>(null);
  const [totalHitsRelation, setTotalHitsRelation] = useState<'eq' | 'gte' | undefined>(undefined);
  
  // Add missing state variables
  const [selectedRows, setSelectedRows] = useState<Set<number>>(new Set())
  const [lastSelectedIndex, setLastSelectedIndex] = useState<number>(-1)
  const [selectedRowIndex, setSelectedRowIndex] = useState<number>(-1)
  const [selectedEvent, setSelectedEvent] = useState<SearchResult | null>(null)
  const [sessionTarget, setSessionTarget] = useState<SessionTimelineTarget | null>(null)
  const [sessionPanelOpen, setSessionPanelOpen] = useState(false)
  const tableContainerRef = useRef<HTMLDivElement>(null)

  // Helper: convert selectedRows Set to TanStack Table rowSelection object (string keys)
  const selectedRowsToRowSelection = (rows: Set<number>) =>
    Object.fromEntries(Array.from(rows).map((i) => [String(i), true]))

  // Committed query sent to Elasticsearch vs. draft text currently typed in the box.
  const qParam = searchParams?.get("q") || "";
  const [searchTerm, setSearchTerm] = useState(qParam);
  const [searchInput, setSearchInput] = useState(qParam);
  useEffect(() => {
    setSearchTerm((prev) => (prev === qParam ? prev : qParam));
    setSearchInput((prev) => (prev === qParam ? prev : qParam));
  }, [qParam]);
  const [searchResults, setSearchResults] = useState<SearchResult[]>([]);
  const [queryLanguageMode, setQueryLanguageMode] = useState<QueryLanguageMode>(() =>
    searchParams?.get('ql') === 'esql' ? 'esql' : 'classic'
  );
  const [isLoading, setIsLoading] = useState(() =>
    searchParams?.get('ql') !== 'esql'
  );
  const [searchUnavailable, setSearchUnavailable] = useState(false);
  const paging = classicSearchPaging(
    totalDocuments,
    pageIndex,
    pageSize,
    queryLanguageMode === 'classic' ? SEARCH_RESULT_WINDOW : Number.POSITIVE_INFINITY
  );
  const [esqlError, setEsqlError] = useState<string | null>(null);

  const [fieldFilters, setFieldFilters] = useState<FieldFilterRule[]>(() =>
    mergeUrlFieldFilters(
      searchParams?.get('df') ?? null,
      searchParams?.get('hs') ?? null
    )
  );

  // Deep-links from investigation citations: ?doc_id=&index=&df=&hs=
  const docIdParam = searchParams?.get('doc_id')?.trim() || null;
  const indexParam = searchParams?.get('index')?.trim() || null;
  const dfParam = searchParams?.get('df') ?? null;
  const hsParam = searchParams?.get('hs') ?? null;

  useEffect(() => {
    if (!docIdParam && !dfParam && !hsParam && !indexParam) return;

    let next = mergeUrlFieldFilters(dfParam, hsParam);
    if (docIdParam) {
      const hasId = next.some(
        (r) => r.field === '_id' && r.op === 'eq' && r.value === docIdParam
      );
      if (!hasId) {
        next = [
          ...next.filter((r) => !(r.field === '_id' && r.op === 'eq')),
          createFieldFilterRule('_id', 'eq', docIdParam),
        ];
      }
    }
    if (next.length > 0) {
      setFieldFilters((prev) => {
        if (
          prev.length === next.length &&
          prev.every((rule, i) => fieldFilterIdentity(rule) === fieldFilterIdentity(next[i]))
        ) {
          return prev;
        }
        return next;
      });
    }
    // Doc-id deep-links search all artifact indices so alias vs versioned
    // names (evtx vs evtx-v2) do not miss the hit.
    if (docIdParam) {
      setArtifactTypeFilter(['all']);
    } else {
      const fromIndex = parseArtifactIndexParam(indexParam);
      if (fromIndex) {
        setArtifactTypeFilter(fromIndex);
      }
    }
  }, [docIdParam, indexParam, dfParam, hsParam]);

  // Tag filter (default: all records; URL ?tag=m,s for multi-select)
  const [tagFilter, setTagFilter] = useState(() =>
    normalizeTagFilterParam(readSearchParam('tag', searchParams))
  );

  // Add state for time range filter
  const [timeRangeFilter, setTimeRangeFilter] = useState<{
    timestamp: string;
    minutes: number;
  } | null>(() => {
    const timestamp = readSearchParam('time', searchParams);
    const minutes = readSearchParam('range', searchParams);
    return timestamp && minutes ? {
      timestamp,
      minutes: parseInt(minutes)
    } : null;
  });

  // Add this state at the component level
  const [timeInputMinutes, setTimeInputMinutes] = useState("5");

  // Artifact type — URL `index` is shareable (e.g. ?q=winscp&index=evtx).
  const [artifactTypeFilter, setArtifactTypeFilter] = useState<string[]>(() => {
    const fromUrl = parseArtifactIndexParam(readSearchParam('index', searchParams));
    return fromUrl ?? artifactFilter;
  });

  // Add state for available artifact types & hosts with counts
  const [availableArtifacts, setAvailableArtifacts] = useState<string[]>([]);
  const [artifactCounts, setArtifactCounts] = useState<Record<string, number>>({});
  const [availableHosts, setAvailableHosts] = useState<Array<{ name: string; count: number }>>([]);
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [includeUndated, setIncludeUndated] = useState(false);

  // Add state for date range
  const [dateRange, setDateRange] = useState<DateRange | undefined>()

  // Add state for sidebar visibility
  const [isSidebarVisible, setIsSidebarVisible] = useState(true);

  /** Which ES docs on the current result page have at least one analyst comment */
  const [commentPresence, setCommentPresence] = useState<Record<string, boolean>>({});
  const [csvExporting, setCsvExporting] = useState(false);
  /** FileVault resident presence keyed by host::reference_number */
  const [residentPresence, setResidentPresence] = useState<
    Record<string, FileVaultResidentPresenceHit>
  >({});

  // Add ref to track current request
  const currentRequestRef = useRef<AbortController | null>(null);

  const hydrateRowsWithPostgresTags = useCallback(
    async (rows: SearchResult[]): Promise<SearchResult[]> => {
      if (caseId == null || !Number.isFinite(caseId) || rows.length === 0) {
        return rows;
      }
      try {
        const pgTags = await fetchRecordTagsLookup(
          caseId,
          rows.map((r) => ({ es_index: r._index, es_doc_id: String(r._id) }))
        );
        return overlayPostgresRecordTags(rows, pgTags);
      } catch {
        return rows;
      }
    },
    [caseId]
  );

  const refetchCommentPresence = useCallback(async () => {
    if (caseId == null || !Number.isFinite(caseId) || searchResults.length === 0) {
      setCommentPresence({});
      return;
    }
    try {
      const p = await fetchRecordCommentPresence(caseId, searchResults.map((r) => ({
        es_index: r._index,
        es_doc_id: r._id,
      })));
      setCommentPresence(p);
    } catch {
      setCommentPresence({});
    }
  }, [caseId, searchResults]);

  useEffect(() => {
    void refetchCommentPresence();
  }, [refetchCommentPresence]);

  const refetchResidentPresence = useCallback(async () => {
    if (caseId == null || !Number.isFinite(caseId) || searchResults.length === 0) {
      setResidentPresence({});
      return;
    }
    const lookups: Array<{ host: string; reference_number: string }> = [];
    for (const row of searchResults) {
      const index = resolveArtifactIndexForDetails(
        String(row._meta?.rawHit?._index || row._index || '')
      );
      if (index !== 'mft' && index !== 'usnjrnl' && index !== 'shellbags') {
        continue;
      }
      const src = (row._source || {}) as ArtifactSource;
      const ref = ntfsReferenceFromSource(src);
      const host = String(src.system_name || '').trim();
      if (!ref || !host) continue;
      lookups.push({ host, reference_number: ref });
    }
    if (lookups.length === 0) {
      setResidentPresence({});
      return;
    }
    try {
      const p = await fetchFileVaultResidentPresence(caseId, lookups);
      setResidentPresence(p);
    } catch {
      setResidentPresence({});
    }
  }, [caseId, searchResults]);

  useEffect(() => {
    void refetchResidentPresence();
  }, [refetchResidentPresence]);

  // Memoize complex dependencies to prevent unnecessary re-renders
  const stableTimeRangeFilter = useMemo(() => timeRangeFilter, [timeRangeFilter]);

  const stableArtifactTypeFilter = useMemo(() => artifactTypeFilter, [artifactTypeFilter]);

  const stableDateRange = useMemo(() => dateRange, [dateRange]);

  const persistFieldFilters = useCallback(
    (next: FieldFilterRule[]) => {
      updateUrl({
        df: serializeFieldFilterRules(next),
        hs: null,
        page: '0',
      });
    },
    [updateUrl]
  );

  const addFieldFilter = useCallback(
    (field: string, op: HostnameFilterOp, value: string) => {
      setFieldFilters((prev) => {
        const next = appendFieldFilter(prev, field, op, value);
        if (next === prev) return prev;
        queueMicrotask(() => persistFieldFilters(next));
        return next;
      });
      setPageIndex(0);
    },
    [persistFieldFilters]
  );

  const addHostnameFilter = useCallback(
    (op: HostnameFilterOp, value: string) => {
      addFieldFilter(HOSTNAME_ES_FIELD, op, value);
    },
    [addFieldFilter]
  );

  const clearFieldFilters = useCallback(() => {
    setFieldFilters([]);
    queueMicrotask(() => persistFieldFilters([]));
    setPageIndex(0);
  }, [persistFieldFilters]);

  const handleTimeRangeChange = useCallback(
    (filter: { timestamp: string; minutes: number } | null) => {
      setTimeRangeFilter(filter);
      setPageIndex(0);
      if (filter) {
        setDateRange(undefined);
        setTimeInputMinutes(String(filter.minutes));
      }
      queueMicrotask(() => {
        updateUrl({
          time: filter?.timestamp ?? null,
          range: filter != null ? String(filter.minutes) : null,
          page: '0',
        });
      });
    },
    [updateUrl]
  );

  const removeFieldFilterById = useCallback(
    (id: string) => {
      setFieldFilters((prev) => {
        const next = prev.filter((r) => r.id !== id);
        queueMicrotask(() => persistFieldFilters(next));
        return next;
      });
      setPageIndex(0);
    },
    [persistFieldFilters]
  );

  const updateFieldFilterById = useCallback(
    (id: string, field: string, op: HostnameFilterOp, value: string) => {
      setFieldFilters((prev) => {
        const next = replaceFieldFilter(prev, id, { field, op, value });
        if (next === prev) return prev;
        queueMicrotask(() => persistFieldFilters(next));
        return next;
      });
      setPageIndex(0);
    },
    [persistFieldFilters]
  );

  // Fetch artifact types (ES index names) for the current scope: system, case, or both — same bool must as search
  useEffect(() => {
    const fetchAvailableArtifacts = async () => {
      if (!systemName && !caseName) {
        setAvailableArtifacts([]);
        return;
      }
      try {
        const must: object[] = [];
        if (systemName) {
          must.push({ term: { system_name: systemName } });
        }
        if (caseName) {
          must.push({ term: { case_name: caseName } });
        }
        const response = await apiFetch(SEARCH_DSL_PATH, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify(
            buildDslProxyPayload({
              size: 0,
              query: { bool: { must } },
              aggs: {
                indices: {
                  terms: { field: '_index', size: 100 },
                },
                hosts: {
                  terms: { field: 'system_name', size: 100 },
                },
              },
            })
          ),
        });

        if (response.ok) {
          const data = await response.json();
          const buckets: Array<{ key: string; doc_count?: number }> = data?.aggregations?.indices?.buckets ?? [];
          const raw: string[] = buckets.map((bucket) => bucket.key);
          const countsMap: Record<string, number> = {};
          for (const bucket of buckets) {
            if (bucket.key.startsWith('.') || bucket.key.includes('kibana')) continue;
            const canonical = canonicalArtifactIndex(bucket.key);
            if (canonical) {
              countsMap[canonical] = (countsMap[canonical] ?? 0) + Number(bucket.doc_count ?? 0);
            }
          }
          const indices: string[] = Array.from(
            new Set(
              raw
                .filter(
                  (index) =>
                    !index.startsWith('.') && !index.includes('kibana')
                )
                .flatMap((index) => {
                  const canonical = canonicalArtifactIndex(index);
                  return canonical ? [canonical] : [];
                })
            )
          ).sort((a, b) => (countsMap[b] ?? 0) - (countsMap[a] ?? 0));
          setAvailableArtifacts(indices);
          setArtifactCounts(countsMap);
          const hostBuckets: Array<{ key: string; doc_count?: number }> = data?.aggregations?.hosts?.buckets ?? [];
          setAvailableHosts(
            hostBuckets
              .filter((b) => typeof b.key === 'string' && b.key.trim().length > 0)
              .map((b) => ({ name: b.key, count: Number(b.doc_count ?? 0) }))
          );
        }
      } catch (error) {
        console.error('Error fetching available artifacts:', error);
        setAvailableArtifacts([]);
      }
    };

    void fetchAvailableArtifacts();
  }, [systemName, caseName]);

  // Add keyboard event listener
  useEffect(() => {
    const handleKeyPress = (event: KeyboardEvent) => {
      if (event.key.toLowerCase() !== "i" || !selectedEvent) return;
      if (eventTargetIsEditableField(event.target)) return;
      setIsSidebarVisible((prev) => !prev);
    };

    window.addEventListener("keydown", handleKeyPress);
    return () => window.removeEventListener("keydown", handleKeyPress);
  }, [selectedEvent]);

  // Move columns definition here so it has access to the state
  const renderDetailsColumnCell = useCallback((original: SearchResult) => {
    const row = original;
          const rawIndex = row._meta?.rawHit?._index || row._index;
          const index = resolveArtifactIndexForDetails(String(rawIndex || ''));

          switch(index) {
            case 'powershell':
              const psSource = row._source;
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    <Terminal className="h-4 w-4 text-teal-500" />
                    <span className="font-medium">
                      {(psSource.actor?.user?.name ?? psSource.user?.name) || 'Unknown User'} executed command
                    </span>
                  </div>
                  <div className="text-xs text-muted-foreground font-mono break-all">
                    {psSource.process?.cmd_line || psSource.process?.command_line || 'No command line'}
                  </div>
                </div>
              );
            case 'mft': {
              const src = row._source as ArtifactSource;
              const file = src.file as
                | { path?: string; name?: string; type_id?: number }
                | undefined;
              const fp = file?.path ?? src.FullPath;
              const pathDisplay =
                (fp != null && String(fp).trim() !== '' && String(fp)) ||
                file?.name ||
                'No path';
              const isDirectory =
                file?.type_id === 2 ||
                src.IsADirectory === 'true' ||
                src.IsADirectory === true;
              const ref = ntfsReferenceFromSource(src);
              const host = String(src.system_name || '').trim();
              const hit =
                caseId != null && ref && host
                  ? residentPresence[fileVaultResidentPresenceKey(host, ref)]
                  : undefined;
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    {isDirectory ? (
                      <Folder className="w-4 h-4 min-w-4 min-h-4 text-blue-500" />
                    ) : (
                      <FileText className="w-4 h-4 min-w-4 min-h-4 text-gray-500" />
                    )}
                    <span className="break-all">
                      {typeof pathDisplay === 'string'
                        ? pathDisplay
                        : String(pathDisplay)}
                    </span>
                  </div>
                  {hit?.available && caseId != null ? (
                    <FileVaultResidentBadge orgId={caseId} hit={hit} />
                  ) : null}
                </div>
              );
            }
            case 'evtx': {
              const src = row._source as Record<string, unknown>;
              const hasId = getEvtxEventId(src) != null;
              const hasCh =
                (getEvtxChannel(src) ?? '').trim() !== '';
              const formatter = formatters.getFormatter(
                'evtx',
                getEvtxEventId(src) ?? undefined
              );
              return (
                <div className="flex flex-wrap items-start gap-2">
                  <AlertCircle className="h-4 w-4 min-w-4 min-h-4 shrink-0 text-purple-500 mt-0.5" />
                  <div className="min-w-0 flex-1 space-y-1">
                    <FilterableArtifactChipsRow
                      index="evtx"
                      source={src as ArtifactSource}
                      showFilter={queryLanguageMode === 'classic'}
                      onAddFilter={addFieldFilter}
                    />
                    <div className="text-sm text-foreground [&_svg]:shrink-0">
                      {formatter.format(src as FormatterArtifactSource)}
                    </div>
                    {!hasId && !hasCh ? (
                      <span className="text-xs text-muted-foreground">
                        No Event ID or channel in indexed fields
                      </span>
                    ) : null}
                  </div>
                </div>
              );
            }
            case 'useraccesslogging': {
              const src = row._source;
              const formatter = formatters.getFormatter('useraccesslogging');
              return (
                <div className="flex flex-col gap-1 text-sm [&_svg]:shrink-0">
                  {formatter.format(src as FormatterArtifactSource)}
                </div>
              );
            }
            case 'usnjrnl': {
              const usnSource = (row._source || row._meta?.rawHit?._source) as
                | ArtifactSource
                | undefined;
              if (!usnSource) {
                return <div className="break-all">No data available</div>;
              }
              const pathDisplay = usnPathDisplayFromSource(usnSource);
              const attrs = usnAttributesFromSource(usnSource);
              const mftRef = usnMftReferenceFromSource(usnSource) || 'Unknown reference';
              const host = String(usnSource.system_name || '').trim();
              const ref = usnMftReferenceFromSource(usnSource);
              const hit =
                caseId != null && ref && host
                  ? residentPresence[fileVaultResidentPresenceKey(host, ref)]
                  : undefined;
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <FileText className="w-4 h-4 min-w-4 min-h-4 text-purple-500" />
                    <span className="font-medium font-mono break-all">
                      {pathDisplay.displayPath}
                    </span>
                    {pathDisplay.showStaleMarker ? (
                      <span
                        className="bg-amber-100 text-amber-900 dark:bg-amber-950/50 dark:text-amber-200 px-2 py-0.5 rounded text-xs font-medium"
                        title={PATH_MAY_BE_STALE_LABEL}
                        data-testid="usn-path-stale-marker"
                      >
                        {PATH_MAY_BE_STALE_LABEL}
                      </span>
                    ) : null}
                  </div>
                  {pathDisplay.showAsOfMftLabel ? (
                    <div
                      className="text-xs text-muted-foreground"
                      data-testid="usn-path-as-of-mft"
                    >
                      {PATH_AS_OF_MFT_LABEL}
                    </div>
                  ) : null}
                  <div className="text-sm text-gray-600">
                    <FilterableArtifactChipsRow
                      index="usnjrnl"
                      source={usnSource}
                      showFilter={queryLanguageMode === 'classic'}
                      onAddFilter={addFieldFilter}
                    />
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs text-gray-500">
                    <span>
                      {attrs} (MFT: {mftRef})
                    </span>
                    {hit?.available && caseId != null ? (
                      <FileVaultResidentBadge orgId={caseId} hit={hit} />
                    ) : null}
                  </div>
                </div>
              );
            }
            case 'registry': {
              const regSource = row._source;
              return (
                <FilterableArtifactChipsRow
                  index="registry"
                  source={regSource as ArtifactSource}
                  showFilter={queryLanguageMode === 'classic'}
                  onAddFilter={addFieldFilter}
                  leading={
                    regSource?.type === 'key' ? (
                      <Folder className="w-4 h-4 min-w-4 min-h-4 shrink-0 text-blue-500" />
                    ) : (
                      <FileText className="w-4 h-4 min-w-4 min-h-4 shrink-0 text-purple-500" />
                    )
                  }
                />
              );
            }
            case 'shellbags': {
              const sb = row._source;
              const fileName = sb?.file?.name || 'Unknown';
              const filePath = sb?.file?.path || '';
              const shellType = sb?.unmapped?.shell_type || 'Unknown';
              const navigationPath = sb?.unmapped?.navigation_path || '';
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2">
                    <Folder className="w-4 h-4 min-w-4 min-h-4 text-emerald-500" />
                    <span className="font-medium">
                      {shellType}: &quot;{fileName}&quot;
                    </span>
                  </div>
                  {filePath ? (
                    <div className="text-sm text-gray-600 font-mono">{filePath}</div>
                  ) : null}
                  {navigationPath && navigationPath !== filePath ? (
                    <div className="text-xs text-gray-500">
                      Navigation: {navigationPath}
                    </div>
                  ) : null}
                  <FilterableArtifactChipsRow
                    index="shellbags"
                    source={sb as ArtifactSource}
                    showFilter={queryLanguageMode === 'classic'}
                    onAddFilter={addFieldFilter}
                  />
                </div>
              );
            }
            case 'lnk': {
              const lnk = row._source as {
                file?: { name?: string; path?: string };
                unmapped?: {
                  source_path?: string;
                  recovered_from_mft_resident?: boolean;
                  is_deleted?: boolean;
                  IsDeleted?: string | boolean;
                };
              };
              const lnkName =
                lnkShortcutBasename(lnk?.unmapped?.source_path) ||
                lnk?.file?.name ||
                'shortcut.lnk';
              const targetPath = lnk?.file?.path || '';
              const recovered = Boolean(lnk?.unmapped?.recovered_from_mft_resident);
              const deletedRaw = lnk?.unmapped?.is_deleted ?? lnk?.unmapped?.IsDeleted;
              const deleted =
                deletedRaw === true ||
                String(deletedRaw ?? '').toLowerCase() === 'true';
              return (
                <div className="flex flex-col gap-1">
                  <div className="flex items-center gap-2 flex-wrap">
                    <Link2 className="w-4 h-4 min-w-4 min-h-4 shrink-0 text-sky-500" />
                    <span className="font-medium break-all">{lnkName}</span>
                    {recovered ? (
                      <span className="bg-amber-100 text-amber-900 px-2 py-0.5 rounded-full text-xs">
                        Recovered
                      </span>
                    ) : null}
                    {deleted ? (
                      <span className="bg-red-100 text-red-800 px-2 py-0.5 rounded-full text-xs">
                        Deleted MFT
                      </span>
                    ) : null}
                  </div>
                  {targetPath ? (
                    <div className="text-sm text-gray-600 font-mono break-all">
                      {targetPath}
                    </div>
                  ) : null}
                  <FilterableArtifactChipsRow
                    index="lnk"
                    source={lnk as ArtifactSource}
                    showFilter={queryLanguageMode === 'classic'}
                    onAddFilter={addFieldFilter}
                  />
                </div>
              );
            }
            case 'prefetch': {
              const pfSource = (row._source || row._meta?.rawHit?._source) as
                | ArtifactSource
                | undefined;
              if (!pfSource) {
                return <div className="break-all">No data available</div>;
              }
              const formatter = formatters.getFormatter('prefetch');
              return (
                <div className="flex flex-col gap-1">
                  <div className="text-sm text-foreground [&_svg]:shrink-0">
                    {formatter.format(pfSource as FormatterArtifactSource)}
                  </div>
                  <FilterableArtifactChipsRow
                    index="prefetch"
                    source={pfSource}
                    showFilter={queryLanguageMode === 'classic'}
                    onAddFilter={addFieldFilter}
                  />
                </div>
              );
            }
            case 'logfile': {
              const lfSource = (row._source || row._meta?.rawHit?._source) as
                | ArtifactSource
                | undefined;
              if (!lfSource) {
                return <div className="break-all">No data available</div>;
              }
              const formatter = formatters.getFormatter('logfile');
              return (
                <div className="flex flex-col gap-1">
                  <div className="text-sm text-foreground [&_svg]:shrink-0">
                    {formatter.format(lfSource as FormatterArtifactSource)}
                  </div>
                  <FilterableArtifactChipsRow
                    index="logfile"
                    source={lfSource}
                    showFilter={queryLanguageMode === 'classic'}
                    onAddFilter={addFieldFilter}
                  />
                </div>
              );
            }
            case 'iis': {
              const iisSource = (row._source || row._meta?.rawHit?._source) as
                | ArtifactSource
                | undefined;
              if (!iisSource) {
                return <div className="break-all">No data available</div>;
              }
              const formatter = formatters.getFormatter('iis');
              return (
                <div className="flex flex-col gap-1">
                  <div className="text-sm text-foreground [&_svg]:shrink-0">
                    {formatter.format(iisSource as FormatterArtifactSource)}
                  </div>
                  <FilterableArtifactChipsRow
                    index="iis"
                    source={iisSource}
                    showFilter={queryLanguageMode === 'classic'}
                    onAddFilter={addFieldFilter}
                  />
                </div>
              );
            }
            case 'defender': {
              const defSource = row._source as Record<string, unknown> & {
                unmapped?: Record<string, unknown>;
                finding?: { title?: string; desc?: string };
                process?: { name?: string; command_line?: string; pid?: string | number };
              };
              const u = defSource.unmapped;
              const ev = (u?.event_type ?? defSource.event_type) as string | undefined;
              const avSig = (u?.av_signature ?? defSource.av_signature ?? defSource.finding?.title) as string | undefined;
              const detType = (u?.detection_type ?? defSource.detection_type) as string | undefined;
              const procInfo = (u?.process_info ?? defSource.process_info) as { pid?: string; process_id?: string; process_start?: string } | undefined;
              const filePath = (u?.file_path ?? defSource.file_path ?? defSource.finding?.desc) as string | undefined;
              const cmdlineVal = (u?.cmdline ?? defSource.cmdline) as string | undefined;
              const svcAction = (u?.service_action ?? defSource.service_action) as string | undefined;
              const svcName = (u?.service_name ?? defSource.service_name) as string | undefined;
              const svcId = (u?.service_id ?? defSource.service_id) as string | undefined;
              const msg = (u?.message ?? defSource.message) as string | undefined;
              const verInfo = (u?.version_info ?? defSource.version_info) as { product?: string } | undefined;
              const procImg = (u?.process_image_name ?? defSource.process_image_name ?? defSource.process?.name) as string | undefined;
              const estImpact = (u?.estimated_impact ?? defSource.estimated_impact) as string | undefined;
              switch (ev) {
                case 'Detection':
                case 'Detection_add':
                  return (
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <Bug className="h-4 w-4 text-red-500" />
                        <span className="font-medium">{avSig}</span>
                      </div>
                      <div className="text-sm text-gray-600">
                        <FilterableArtifactChipsRow
                          index="defender"
                          source={defSource as ArtifactSource}
                          showFilter={queryLanguageMode === 'classic'}
                          onAddFilter={addFieldFilter}
                        />
                      </div>
                      <div className="text-xs text-gray-500">
                        {detType === 'process' ? (
                          <>
                            PID: {procInfo?.pid}
                            {procInfo?.process_id && ` (ID: ${procInfo.process_id})`}
                            {procInfo?.process_start &&
                              ` (Started: ${convertWindowsFileTime(procInfo.process_start)})`}
                          </>
                        ) : (
                          filePath || cmdlineVal || 'No path'
                        )}
                      </div>
                    </div>
                  );
                case 'Service':
                  return (
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        {svcAction === 'started' ? (
                          <Play className="h-4 w-4 text-green-500" fill="currentColor" />
                        ) : (
                          <Octagon className="h-4 w-4 text-red-500" />
                        )}
                        <span className="font-medium">
                          Windows Defender {svcAction === 'started' ? 'Service started' : 'Service stopped'}
                        </span>
                      </div>
                      {svcName && (
                        <div className="text-sm text-gray-600 flex flex-wrap items-center gap-2">
                          <FilterableArtifactChipsRow
                            index="defender"
                            source={defSource as ArtifactSource}
                            showFilter={queryLanguageMode === 'classic'}
                            onAddFilter={addFieldFilter}
                          />
                          {svcId && (
                            <span className="text-xs text-gray-500">
                              ({svcId})
                            </span>
                          )}
                        </div>
                      )}
                      <div className="text-xs text-gray-400 mt-1">
                        {msg?.replace('started - ', '')}
                      </div>
                    </div>
                  );
                case 'Version':
                  return (
                    <div className="flex items-center gap-2">
                      <Bug className="h-4 w-4 text-green-500" />
                      <span>Version Update: {verInfo?.product || 'Unknown'}</span>
                    </div>
                  );
                case 'console_history': {
                  const consoleSource = defSource as typeof defSource & {
                    actor?: { user?: { name?: string } };
                    user?: { name?: string };
                    cmdline?: string;
                  };
                  return (
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <Play className="h-4 w-4 text-blue-500" />
                        <span className="font-medium">
                          {(consoleSource.actor?.user?.name ?? consoleSource.user?.name) || 'Unknown User'} executed command
                        </span>
                      </div>
                      <div className="text-xs text-gray-500 font-mono break-all">
                        {(consoleSource.process?.command_line ?? consoleSource.cmdline) || 'No command line'}
                      </div>
                    </div>
                  );
                }
                default:
                  return (
                    <div className="flex flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <Tag className="h-4 w-4 text-gray-500" />
                        <span className="font-medium">{ev ?? defSource.finding?.title ?? 'Defender'}</span>
                      </div>
                      <div className="text-xs text-gray-500">
                        {procImg && `Process: ${procImg}`}
                        {estImpact && ` (Impact: ${estImpact})`}
                      </div>
                    </div>
                  );
              }
            }
            default: {
              const formatter = formatters.getFormatter(index);
              return (
                <div className="text-sm text-foreground [&_svg]:shrink-0 min-w-0">
                  {formatter.format(row._source as FormatterArtifactSource)}
                </div>
              );
            }
          }
  }, [queryLanguageMode, addFieldFilter, caseId, residentPresence]);

  const columns: ColumnDef<SearchResult>[] = [
    {
      accessorFn: (row) => {
        return row._source?.['@timestamp'];
      },
      id: "timestamp",
      header: () => {
        return (
          <Button
            variant="ghost"
            size="sm"
            className="h-8 -ml-2 px-2 text-xs font-medium uppercase tracking-wider text-muted-foreground hover:text-foreground"
            onClick={() => {
              setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'));
              setPageIndex(0);
            }}
          >
            Timestamp
            {sortOrder === 'desc' ? (
              <ChevronDown className="ml-1 h-3.5 w-3.5" />
            ) : (
              <ChevronUp className="ml-1 h-3.5 w-3.5" />
            )}
          </Button>
        )
      },
      cell: ({ row: { original } }) => {
        const timestamp = original._source?.['@timestamp'];
        const executionTimeUnknown =
          original._source?.unmapped?.execution_time_unknown === true;
        const formattedTime = executionTimeUnknown
          ? 'Unknown'
          : formatUTCTimestamp(timestamp);
        const hasComment =
          caseId != null &&
          commentPresence[recordCommentPresenceKey(original._index, original._id)] === true;

        return (
          <div className="flex items-center gap-2">
            {hasComment && (
              <TooltipProvider delayDuration={200}>
                <Tooltip>
                  <TooltipTrigger asChild>
                    <span
                      className="inline-flex shrink-0 text-sky-600 dark:text-sky-400"
                      aria-label="Has analyst comment"
                    >
                      <MessageSquare className="h-4 w-4 fill-current" />
                    </span>
                  </TooltipTrigger>
                  <TooltipContent side="top">Analyst comment</TooltipContent>
                </Tooltip>
              </TooltipProvider>
            )}
            <div>{formattedTime}</div>
            {queryLanguageMode === 'classic' ? (
              <TimeRangePopover
                timestamp={timestamp}
                timeInputMinutes={timeInputMinutes}
                onTimeInputMinutesChange={setTimeInputMinutes}
                onApply={({ timestamp: ts, minutes }) =>
                  handleTimeRangeChange({ timestamp: ts, minutes })
                }
                onClear={() => handleTimeRangeChange(null)}
                isActiveForThisTimestamp={timeRangeFilter?.timestamp === timestamp}
              />
            ) : null}
          </div>
        )
      },
      size: 200,
    },
    {
      accessorFn: (row) => {
        // Handle both formats
        return row._meta?.rawHit?._index || row._index || row.original?._meta?.rawHit?._index;
      },
      id: "artifact",
      header: () => {
        return (
          <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Artifact
          </span>
        )
      },
      cell: ({ row }) => {
        const indexName = row.original._meta?.rawHit?._index || row.original._index;
        if (!indexName) return <div>N/A</div>
        
        const artifactInfo = getArtifactInfo(indexName)
        const Icon = artifactInfo.icon
        
        // Map color classes to actual color values
        const colorMap = {
          'text-blue-500': '#3b82f6',    // blue
          'text-purple-500': '#a855f7',  // purple
          'text-green-500': '#22c55e',   // green
          'text-orange-500': '#f97316',  // orange
          'text-cyan-500': '#06b6d4',    // cyan
          'text-yellow-500': '#eab308',  // yellow
          'text-red-500': '#ef4444',     // red
          'text-indigo-500': '#6366f1',  // indigo
          'text-pink-500': '#ec4899',    // pink
          'text-gray-500': '#6b7280',    // gray
          'text-teal-500': '#14b8a6',    // teal - added for console history
          'text-amber-500': '#f59e0b',   // amber — SRUM
          'text-emerald-500': '#10b981', // emerald — ShellBags
          'text-sky-500': '#0ea5e9',     // sky — LNK / Browser activity
          'text-violet-500': '#8b5cf6',  // violet — Activities cache
        }
        
        const color = colorMap[artifactInfo.color as keyof typeof colorMap] || '#6b7280'
        
        return (
          <div className="flex items-center gap-2">
            <Icon 
              className="h-4 w-4"
              stroke={color}
              strokeWidth={1.5}
            />
            <span>{artifactInfo.name}</span>
          </div>
        )
      },
      size: 150,
    },
    {
      accessorFn: (row) => {
        return (
          row._source?.system_name ??
          getRawValue((row as SearchResult & { system_name?: unknown }).system_name)
        );
      },
      id: "hostname",
      header: () => {
        return (
          <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Host
          </span>
        )
      },
      cell: ({ row: { original } }) => {
        const raw =
          original._source?.system_name ??
          getRawValue((original as { system_name?: unknown }).system_name);
        const label = raw != null && String(raw).trim() ? String(raw).trim() : '';
        if (!label) {
          return <div className="text-muted-foreground">—</div>;
        }
        const compactLabel = label.replace(/^\d{14}-/, '') || label;
        return (
          <div className="flex w-full min-w-0 items-center justify-between gap-1.5">
            <span className="min-w-0 flex-1 truncate font-mono text-xs" title={label}>
              {compactLabel}
            </span>
            {queryLanguageMode === 'classic' ? (
              <HostnameFilterButton
                hostname={label}
                onAddHostnameFilter={addHostnameFilter}
              />
            ) : null}
          </div>
        );
      },
      size: 150,
    },
    {
      accessorFn: (row) =>
        [
          row._meta?.rawHit?._index || row._index || '',
          row._source?.key_path ?? '',
          row._source?.value_name ?? '',
          row._source?.filename ?? '',
        ].join('|'),
      id: "details",
      header: () => {
        return (
          <span className="text-xs font-medium uppercase tracking-wider text-muted-foreground">
            Details
          </span>
        )
      },
      cell: ({ row: { original } }) => renderDetailsColumnCell(original),
      size: 800,
    },
  ]

  // Initialize the table
  const table = useReactTable({
    data: searchResults,
    columns,
    onSortingChange: setSorting,
    onColumnFiltersChange: setColumnFilters,
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    onColumnVisibilityChange: setColumnVisibility,
    onRowSelectionChange: setRowSelection,
    state: {
      sorting,
      columnFilters,
      columnVisibility,
      rowSelection,
    },
    manualPagination: true,
    pageCount: paging.pageCount,
  });

  const markSearchUnavailable = () => {
    setSearchUnavailable(true);
    setSearchResults([]);
    setTotalDocuments(null);
    setTotalHitsRelation(undefined);
    setEsqlError(null);
  };

  // Create a manual search function that uses the active (or provided) search term
  const performSearch = async (overrideTerm?: string) => {
    const activeTerm = overrideTerm ?? searchTerm;
    // Cancel any existing request
    if (currentRequestRef.current) {
      currentRequestRef.current.abort();
    }

    // Create new abort controller for this request
    const abortController = new AbortController();
    currentRequestRef.current = abortController;

    if (queryLanguageMode === 'esql') {
      const trimmed = activeTerm.trim();
      if (!trimmed) {
        setEsqlError('Enter an ES|QL query.');
        setSearchResults([]);
        setTotalDocuments(0);
        setTotalHitsRelation(undefined);
        currentRequestRef.current = null;
        return;
      }

      try {
        setIsLoading(true);
        setSearchUnavailable(false);
        setEsqlError(null);

        const index =
          stableArtifactTypeFilter.includes('all') || stableArtifactTypeFilter.length === 0
            ? '*'
            : stableArtifactTypeFilter.join(',');

        const response = await apiFetch(SEARCH_ESQL_PATH, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            query: trimmed,
          }),
          signal: abortController.signal,
        });

        if (abortController.signal.aborted) {
          return;
        }

        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
          if (response.status >= 400 && response.status < 500) {
            const msg =
              data?.error?.root_cause?.[0]?.reason ||
              data?.error?.reason ||
              (typeof data?.error === 'string' ? data.error : null) ||
              'Invalid ES|QL query.';
            setEsqlError(msg);
            setSearchUnavailable(false);
            setSearchResults([]);
            setTotalDocuments(0);
            setTotalHitsRelation('eq');
            return;
          }
          markSearchUnavailable();
          return;
        }
        setSearchUnavailable(false);

        const fromIndices = extractEsqlFromIndices(trimmed);
        const fallbackIndex =
          fromIndices[0] && fromIndices[0] !== '*' ? fromIndices[0] : index;
        const rawRows = esqlResponseToSearchResults(data, fallbackIndex);
        const rows = await hydrateRowsWithPostgresTags(rawRows);
        if (abortController.signal.aborted) {
          return;
        }
        setSearchResults(rows);
        setTotalDocuments(rows.length);
        setTotalHitsRelation('eq');
      } catch (error) {
        if (error instanceof Error && error.name === 'AbortError') {
          return;
        }
        console.error('❌ ESQL error:', error);
        markSearchUnavailable();
      } finally {
        if (currentRequestRef.current === abortController) {
          setIsLoading(false);
          currentRequestRef.current = null;
        }
      }
      return;
    }

    try {
      setIsLoading(true);
      setSearchUnavailable(false);
      setEsqlError(null);

      const query = buildClassicElasticsearchBody({
        pageSize,
        pageIndex,
        systemName,
        caseName,
        searchTerm: activeTerm,
        stableTimeRangeFilter,
        stableDateRange,
        tagFilter,
        hostnameRules: [],
        fieldRules: fieldFilters,
        sourceFields: SEARCH_SOURCE_FIELDS,
        sortOrder,
        includeUndated,
      });

      // Use selected artifact types for the index
      const index = stableArtifactTypeFilter.includes('all') ? '*' : stableArtifactTypeFilter.join(',');

      const response = await apiFetch(SEARCH_DSL_PATH, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(buildDslProxyPayload(query, index)),
        signal: abortController.signal,
      });

      // Check if request was aborted
      if (abortController.signal.aborted) {
        return;
      }

      if (!response.ok) {
        markSearchUnavailable();
        return;
      }

      const data = await response.json();
      const hydratedHits = await hydrateRowsWithPostgresTags(data.hits.hits);
      if (abortController.signal.aborted) {
        return;
      }
      setSearchUnavailable(false);
      setSearchResults(hydratedHits);
      const total = data.hits?.total;
      setTotalDocuments(typeof total === 'object' ? total.value : total);
      setTotalHitsRelation(typeof total === 'object' ? total.relation : undefined);
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        console.log('🚫 Request was cancelled');
        return;
      }
      console.error('❌ Error fetching data:', error);
      markSearchUnavailable();
    } finally {
      // Only clear loading/ref for the active request; aborted requests were
      // superseded by a newer in-flight request that still owns loading state.
      if (currentRequestRef.current === abortController) {
        setIsLoading(false);
        currentRequestRef.current = null;
      }
    }
  };

  // Update the fetchData function to use ES directly
  const fetchData = useCallback(async () => {
    if (queryLanguageMode === 'esql') {
      return;
    }

    // Cancel any existing request
    if (currentRequestRef.current) {
      currentRequestRef.current.abort();
    }

    // Create new abort controller for this request
    const abortController = new AbortController();
    currentRequestRef.current = abortController;

    try {
      setIsLoading(true);
      setSearchUnavailable(false);
      setEsqlError(null);

      const query = buildClassicElasticsearchBody({
        pageSize,
        pageIndex,
        systemName,
        caseName,
        searchTerm,
        stableTimeRangeFilter,
        stableDateRange,
        tagFilter,
        hostnameRules: [],
        fieldRules: fieldFilters,
        sourceFields: SEARCH_SOURCE_FIELDS,
        sortOrder,
        includeUndated,
      });

      // Use selected artifact types for the index
      const index = stableArtifactTypeFilter.includes('all') ? '*' : stableArtifactTypeFilter.join(',');

      const response = await apiFetch(SEARCH_DSL_PATH, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(buildDslProxyPayload(query, index)),
        signal: abortController.signal,
      });

      // Check if request was aborted
      if (abortController.signal.aborted) {
        return;
      }

      if (!response.ok) {
        markSearchUnavailable();
        return;
      }

      const data = await response.json();
      const hydratedHits = await hydrateRowsWithPostgresTags(data.hits.hits);
      if (abortController.signal.aborted) {
        return;
      }
      setSearchUnavailable(false);
      setSearchResults(hydratedHits);
      const total = data.hits?.total;
      setTotalDocuments(typeof total === 'object' ? total.value : total);
      setTotalHitsRelation(typeof total === 'object' ? total.relation : undefined);
    } catch (error) {
      if (error instanceof Error && error.name === 'AbortError') {
        console.log('🚫 Request was cancelled');
        return;
      }
      console.error('❌ Error fetching data:', error);
      markSearchUnavailable();
    } finally {
      // Only clear loading/ref for the active request; aborted requests were
      // superseded by a newer in-flight request that still owns loading state.
      if (currentRequestRef.current === abortController) {
        setIsLoading(false);
        currentRequestRef.current = null;
      }
    }
  }, [
    queryLanguageMode,
    systemName,
    caseName,
    searchTerm,
    pageSize,
    pageIndex,
    tagFilter,
    stableTimeRangeFilter,
    stableArtifactTypeFilter,
    stableDateRange,
    fieldFilters,
    sortOrder,
    includeUndated,
    hydrateRowsWithPostgresTags,
  ]);

  // Add artifactType to the useEffect dependencies
  useEffect(() => {
    console.log('🔄 useEffect triggered, calling fetchData');
    if (queryLanguageMode === 'esql') {
      // Do not abort manually triggered ES|QL requests when searchTerm/pageIndex updates.
      return;
    }
    fetchData();

    // Cleanup function to cancel request on unmount
    return () => {
      if (currentRequestRef.current) {
        currentRequestRef.current.abort();
      }
    };
  }, [fetchData, queryLanguageMode]);

  // Open the cited document in the detail pane when deep-linked by id.
  useEffect(() => {
    if (!docIdParam || searchResults.length === 0) return;
    const matchIdx = searchResults.findIndex((r) => r._id === docIdParam);
    if (matchIdx < 0) return;
    setSelectedEvent(searchResults[matchIdx]);
    setSelectedRowIndex(matchIdx);
  }, [docIdParam, searchResults]);

  // Update the keyboard event handler in useEffect

  useEffect(() => {
    const handleKeyDown = async (e: KeyboardEvent) => {
      if (!searchResults.length) return;
      if (eventTargetIsEditableField(e.target)) return;

      if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
        e.preventDefault();
        
        const currentIndex = selectedRowIndex;
        let newIndex = currentIndex;
        let newPageIndex = pageIndex;

        if (e.key === 'ArrowUp') {
          if (currentIndex === 0 && pageIndex > 0) {
            // Move to previous page
            newPageIndex = pageIndex - 1;
            newIndex = pageSize - 1; // Last item of previous page
            setPageIndex(newPageIndex);
            // Wait for the new page to load
            await new Promise(resolve => setTimeout(resolve, 100));
            setSelectedRowIndex(newIndex);
            setSelectedRows(new Set([newIndex]));
            setLastSelectedIndex(newIndex);
            setSelectedEvent(searchResults[newIndex]);
            return;
          }
          newIndex = Math.max(0, currentIndex - 1);
        } else if (e.key === 'ArrowDown') {
          if (currentIndex === searchResults.length - 1 && 
              (pageIndex + 1) * pageSize < paging.pageableTotal) {
            // Move to next page
            newPageIndex = pageIndex + 1;
            newIndex = 0; // First item of next page
            setPageIndex(newPageIndex);
            // Wait for the new page to load
            await new Promise(resolve => setTimeout(resolve, 100));
            setSelectedRowIndex(newIndex);
            setSelectedRows(new Set([newIndex]));
            setLastSelectedIndex(newIndex);
            setSelectedEvent(searchResults[newIndex]);
            return;
          }
          newIndex = Math.min(searchResults.length - 1, currentIndex + 1);
        }

        if (e.shiftKey) {
          const newSelectedRows = new Set(selectedRows);
          if (lastSelectedIndex !== -1) {
            const start = Math.min(lastSelectedIndex, newIndex);
            const end = Math.max(lastSelectedIndex, newIndex);
            for (let i = start; i <= end; i++) {
              newSelectedRows.add(i);
            }
          } else {
            newSelectedRows.add(newIndex);
          }
          setSelectedRows(newSelectedRows);
        } else {
          setSelectedRows(new Set([newIndex]));
          setLastSelectedIndex(newIndex);
        }
        
        setSelectedRowIndex(newIndex);
        setSelectedEvent(searchResults[newIndex]);

        // Scrolling logic remains the same
        requestAnimationFrame(() => {
          const selectedRow = document.querySelector(`tr[data-index="${newIndex}"]`);
          if (!selectedRow) return;

          const rowRect = selectedRow.getBoundingClientRect();
          const windowHeight = window.innerHeight;
          const buffer = 100;

          if (rowRect.top < buffer || rowRect.bottom > windowHeight - buffer) {
            window.scrollTo({
              top: window.scrollY + rowRect.top - windowHeight/2 + rowRect.height/2,
              behavior: 'smooth'
            });
          }
        });
      }
    };

    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [selectedRowIndex, lastSelectedIndex, selectedRows, searchResults, pageIndex, pageSize, paging.pageableTotal]);

  // Update the handleRowClick function to handle shift+click:
  const handleRowClick = (index: number, e: React.MouseEvent) => {
    if (e.shiftKey && lastSelectedIndex !== -1) {
      const start = Math.min(lastSelectedIndex, index);
      const end = Math.max(lastSelectedIndex, index);
      const newSelectedRows = new Set(selectedRows);
      for (let i = start; i <= end; i++) {
        newSelectedRows.add(i);
      }
      setSelectedRows(newSelectedRows);
      setRowSelection(selectedRowsToRowSelection(newSelectedRows));
    } else if (e.ctrlKey || e.metaKey) {
      const newSelectedRows = new Set(selectedRows);
      if (newSelectedRows.has(index)) {
        newSelectedRows.delete(index);
      } else {
        newSelectedRows.add(index);
      }
      setSelectedRows(newSelectedRows);
      setRowSelection(selectedRowsToRowSelection(newSelectedRows));
      setLastSelectedIndex(index);
    } else {
      const newSelectedRows = new Set([index]);
      setSelectedRows(newSelectedRows);
      setRowSelection(selectedRowsToRowSelection(newSelectedRows));
      setLastSelectedIndex(index);
    }
    setSelectedRowIndex(index);
    setSelectedEvent(searchResults[index]);
    setIsSidebarVisible(true);  // Show sidebar when row is clicked
  };

  // Shared tag application for keyboard and context menu (m/s/g/u).
  // When rowIndex is in the current multi-selection, applies to all selected rows.
  const applyTagToRow = useCallback(async (
    row: SearchResult,
    key: 'm' | 's' | 'g' | 'u',
    rowIndex?: number
  ) => {
    const resolveIndices = (): number[] => {
      if (rowIndex !== undefined && selectedRows.has(rowIndex)) {
        return Array.from(selectedRows);
      }
      if (rowIndex !== undefined) {
        return [rowIndex];
      }
      const idx = searchResults.findIndex((r) => r._id === row._id);
      return idx >= 0 ? [idx] : [];
    };

    const indices = resolveIndices();
    if (indices.length === 0) return;

    const indexToNewTags = new Map<number, string[]>();
    for (const i of indices) {
      const result = searchResults[i];
      if (!result) continue;
      const currentTags = normalizeTagsToArray(result._source?.tags);
      let newTags: string[];
      if (key === 'u') {
        newTags = [];
      } else if (currentTags.includes(key)) {
        // m/s/g never toggle off; only "clear" (u) removes tags.
        continue;
      } else {
        newTags = [...currentTags.filter((t) => !['m', 's', 'g'].includes(t)), key];
      }
      indexToNewTags.set(i, newTags);
    }

    if (indexToNewTags.size === 0) return;

    setSearchResults((prevResults) =>
      prevResults.map((result, i) => {
        const newTags = indexToNewTags.get(i);
        if (newTags === undefined) return result;
        return {
          ...result,
          _source: {
            ...result._source,
            tags: newTags,
          },
        };
      })
    );

    try {
      if (caseId != null && Number.isFinite(caseId)) {
        const updates = Array.from(indexToNewTags.entries())
          .map(([i, newTags]) => {
            const result = searchResults[i];
            if (!result) return null;
            const tag =
              newTags.find((t): t is TriageTagLetter => ['m', 's', 'g'].includes(t)) ?? null;
            const rawTs = result._source?.['@timestamp'];
            return {
              es_index: result._index,
              es_doc_id: String(result._id),
              tag,
              event_timestamp: typeof rawTs === 'string' ? rawTs : null,
              system_name:
                typeof result._source?.system_name === 'string'
                  ? result._source.system_name
                  : null,
            };
          })
          .filter((u): u is NonNullable<typeof u> => u !== null);
        if (updates.length > 0) {
          await bulkSaveRecordTags(caseId, updates);
        }
      } else {
        const updates = Array.from(indexToNewTags.entries())
          .map(([i, newTags]) => {
            const result = searchResults[i];
            if (!result) return null;
            return {
              index: result._index,
              id: String(result._id),
              doc: { tags: newTags },
            };
          })
          .filter((u): u is { index: string; id: string; doc: { tags: string[] } } => u !== null);

        if (updates.length === 0) return;

        if (updates.length === 1) {
          const response = await apiFetch(SEARCH_UPDATE_PATH, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(updates[0]),
          });
          if (!response.ok) throw new Error('Failed to update tags');
        } else {
          const response = await apiFetch(SEARCH_BULK_UPDATE_PATH, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ updates }),
          });
          if (!response.ok) throw new Error('Failed to update tags');
        }
      }
    } catch (error) {
      console.error('Error updating tags:', error);
      fetchData();
    }
  }, [caseId, searchResults, selectedRows, fetchData]);

  // Update the keyboard handler for tags
  useEffect(() => {
    const handleKeyPress = async (e: KeyboardEvent) => {
      if (e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement) {
        return;
      }
      if (selectedRowIndex === -1 || !searchResults[selectedRowIndex]) return;
      const key = e.key.toLowerCase();
      if (!['m', 's', 'g', 'u'].includes(key)) return;
      const row = searchResults[selectedRowIndex];
      applyTagToRow(row, key as 'm' | 's' | 'g' | 'u', selectedRowIndex);
    };
    window.addEventListener('keypress', handleKeyPress);
    return () => window.removeEventListener('keypress', handleKeyPress);
  }, [selectedRowIndex, searchResults, selectedRows, applyTagToRow]);

  const pageParam = searchParams?.get('page') ?? null;

  // Clamp out-of-range pages and repair a stale address bar (e.g. ?page=6 while
  // UI is on page 1 of 1). Page 0 is omitted from the URL.
  useEffect(() => {
    if (totalDocuments == null || pageSize <= 0) return;
    const maxPage = paging.maxPageIndex;
    const nextPage = Math.min(pageIndex, maxPage);
    if (nextPage !== pageIndex) {
      setPageIndex(nextPage);
      updateUrl({ page: nextPage === 0 ? null : String(nextPage) });
      return;
    }
    const urlRaw = Number(pageParam ?? '0');
    const urlPage = Number.isFinite(urlRaw) && urlRaw >= 0 ? Math.floor(urlRaw) : 0;
    if (urlPage !== nextPage) {
      updateUrl({ page: nextPage === 0 ? null : String(nextPage) });
    }
  }, [totalDocuments, pageSize, pageIndex, pageParam, updateUrl, paging.maxPageIndex]);

  // Typing only updates draft input; Elasticsearch runs on Enter / Search button.
  const handleSearchChange = (value: string) => {
    setSearchInput(value);
  };

  const submitSearch = (nextTerm?: string) => {
    const committed = nextTerm ?? searchInput;
    if (nextTerm !== undefined) {
      setSearchInput(committed);
    }
    updateUrl({ q: committed || null, page: null });
    if (queryLanguageMode === 'esql') {
      setSearchTerm(committed);
      setPageIndex(0);
      void performSearch(committed);
      return;
    }
    if (committed !== searchTerm || pageIndex !== 0) {
      setSearchTerm(committed);
      setPageIndex(0);
      return;
    }
    void performSearch(committed);
  };

  const handleQueryLanguageChange = (mode: QueryLanguageMode) => {
    setQueryLanguageMode(mode);
    setEsqlError(null);
    setPageIndex(0);
    updateUrl({
      ql: mode === 'classic' ? null : 'esql',
      page: '0',
    });
  };

  const handleTagFilterChange = (value: string) => {
    const next = normalizeTagFilterParam(value);
    setTagFilter(next);
    setPageIndex(0);
    updateUrl({
      tag: next === 'all' ? null : next,
      page: '0',
    });
  };

  /** Toggle m/s/g in multi-select; clears "all" / "tagged" modes. */
  const toggleTagFilterLetter = (letter: TagFilterLetter) => {
    const current = tagFilterLetters(tagFilter);
    const next = current.includes(letter)
      ? current.filter((t) => t !== letter)
      : [...current, letter];
    if (next.length === 0) {
      handleTagFilterChange('all');
      return;
    }
    handleTagFilterChange(
      next
        .sort(
          (a, b) =>
            TAG_FILTER_LETTERS.indexOf(a) - TAG_FILTER_LETTERS.indexOf(b)
        )
        .join(',')
    );
  };

  const handlePageChange = (page: number) => {
    setPageIndex(page);
    updateUrl({ page: page === 0 ? null : page.toString() });
  };

  const handlePageSizeChange = (size: number) => {
    setPageSize(size);
    setPageIndex(0);
    updateUrl({
      size: size.toString(),
      page: null,
    });
  };

  const handleArtifactSelection = (index: string) => {
    setArtifactTypeFilter((prev) => {
      let next: string[];
      if (prev.includes('all')) {
        next = [index];
      } else if (prev.includes(index)) {
        const newSelection = prev.filter((i) => i !== index);
        next = newSelection.length === 0 ? ['all'] : newSelection;
      } else {
        next = [...prev, index];
      }
      queueMicrotask(() => {
        setPageIndex(0);
        updateUrl({
          index: serializeArtifactIndexParam(next),
          page: null,
        });
      });
      return next;
    });
  };

  const clearArtifactTypeFilter = () => {
    setArtifactTypeFilter(['all']);
    setPageIndex(0);
    updateUrl({ index: null, page: null });
  };

  return (
    <div className="w-full" ref={tableContainerRef}>
      {/* Full-width search bar */}
      <div className="w-full px-4 py-3">
        <div className="flex w-full rounded-lg border-2 border-primary/25 bg-primary/5 dark:bg-primary/10 shadow-sm">
          <div className="flex shrink-0 items-stretch rounded-l-[6px] border-r border-primary/20 bg-muted/30">
            <Select
              value={queryLanguageMode}
              onValueChange={(v) => handleQueryLanguageChange(v as QueryLanguageMode)}
            >
              <SelectTrigger
                className="h-auto min-h-12 w-[124px] rounded-none border-0 bg-transparent px-3 shadow-none focus:ring-0 focus:ring-offset-0 data-[placeholder]:text-muted-foreground"
                aria-label="Query language"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="classic">Classic</SelectItem>
                <SelectItem value="esql">ESQL</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <div className="flex min-w-0 flex-1 items-start gap-2">
            <div className="min-w-0 flex-1">
              {queryLanguageMode === 'esql' ? (
                <EsqlQueryInput
                  value={searchInput}
                  onChange={handleSearchChange}
                  onSubmit={() => submitSearch()}
                  availableArtifacts={availableArtifacts}
                  artifactCounts={artifactCounts}
                  availableHosts={availableHosts}
                  caseName={caseName}
                  pageSize={pageSize}
                />
              ) : (
                <div className="flex min-h-12 w-full flex-col justify-center gap-1 py-1 pl-2 pr-1">
                  <AppliedFieldFiltersBar
                    rules={fieldFilters}
                    onApplyNew={addFieldFilter}
                    onApplyEdit={updateFieldFilterById}
                    onRemove={removeFieldFilterById}
                    onClearAll={clearFieldFilters}
                  />
                  <Input
                    placeholder="Search artifacts (press Enter)..."
                    value={searchInput}
                    onChange={(e) => handleSearchChange(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') {
                        e.preventDefault();
                        submitSearch();
                      }
                    }}
                    className="h-10 min-h-10 w-full rounded-none border-0 bg-transparent px-1 text-base focus-visible:ring-2 focus-visible:ring-primary/30 placeholder:text-muted-foreground"
                  />
                </div>
              )}
            </div>
            <div className="flex shrink-0 items-center gap-1.5 pr-2 pt-2">
              {searchInput.length > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon"
                  className="h-8 w-8 text-muted-foreground hover:text-foreground"
                  aria-label="Clear search"
                  title="Clear search"
                  onClick={() => submitSearch('')}
                >
                  <X className="h-4 w-4" />
                </Button>
              )}
              <Button
                type="button"
                size="sm"
                className="h-8 px-3"
                onClick={() => submitSearch()}
              >
                {queryLanguageMode === 'esql' ? 'Run' : 'Search'}
              </Button>
            {(dateRange?.from || timeRangeFilter) && (
              <span className="inline-flex items-center text-xs text-muted-foreground bg-muted rounded-md">
                {timeRangeFilter ? (
                  <TimeRangePopover
                    timestamp={timeRangeFilter.timestamp}
                    timeInputMinutes={timeInputMinutes}
                    onTimeInputMinutesChange={setTimeInputMinutes}
                    onApply={({ timestamp: ts, minutes }) =>
                      handleTimeRangeChange({ timestamp: ts, minutes })
                    }
                    onClear={() => handleTimeRangeChange(null)}
                    isActiveForThisTimestamp
                    seedMinutesOnOpen={timeRangeFilter.minutes}
                    align="end"
                    heading={`Around ${formatUTCTimestamp(timeRangeFilter.timestamp)}`}
                    trigger={
                      <button
                        type="button"
                        className="px-2 py-1 rounded-md hover:bg-muted-foreground/10 hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary/30"
                        title="Edit time window"
                        aria-label={`Edit time window: plus or minus ${timeRangeFilter.minutes} minutes`}
                      >
                        ±{timeRangeFilter.minutes}m of{" "}
                        {formatUTCTimestamp(timeRangeFilter.timestamp)}
                      </button>
                    }
                  />
                ) : (
                  <span className="px-2 py-1">
                    {dateRange?.from && formatUTCTimestamp(dateRange.from.toISOString())}
                    {dateRange?.to ? ` - ${formatUTCTimestamp(dateRange.to.toISOString())}` : ""}
                  </span>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  className="mr-1 h-4 w-4 p-0 hover:bg-transparent"
                  onClick={(e) => {
                    e.stopPropagation();
                    if (timeRangeFilter) {
                      handleTimeRangeChange(null);
                    } else {
                      setDateRange(undefined);
                    }
                  }}
                  aria-label="Clear time filter"
                >
                  <X className="h-3 w-3" />
                </Button>
              </span>
            )}
            <Popover
              onOpenChange={(open) => {
                if (open && timeRangeFilter) {
                  setTimeInputMinutes(String(timeRangeFilter.minutes));
                }
              }}
            >
              <PopoverTrigger asChild>
                <Button 
                  variant="ghost" 
                  className={cn(
                    "h-8 w-8 p-0",
                    (dateRange || timeRangeFilter) &&
                      "text-blue-500 bg-blue-50 hover:bg-blue-100 hover:text-blue-600"
                  )}
                  aria-label={
                    timeRangeFilter
                      ? "Edit time window around event"
                      : "Pick date range"
                  }
                >
                  <CalendarIcon className="h-4 w-4" />
                </Button>
              </PopoverTrigger>
              <PopoverContent className="w-auto p-0" align="end">
                {timeRangeFilter ? (
                  <div className="p-3 w-56">
                    <TimeRangeEditor
                      timestamp={timeRangeFilter.timestamp}
                      timeInputMinutes={timeInputMinutes}
                      onTimeInputMinutesChange={setTimeInputMinutes}
                      onApply={({ timestamp: ts, minutes }) =>
                        handleTimeRangeChange({ timestamp: ts, minutes })
                      }
                      onClear={() => handleTimeRangeChange(null)}
                      showClear
                      heading={`Around ${formatUTCTimestamp(timeRangeFilter.timestamp)}`}
                    />
                  </div>
                ) : (
                  <>
                <div className="border-b p-3 space-y-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {([
                      ['All time', null],
                      ['Last 24h', 1],
                      ['Last 7d', 7],
                      ['Last 30d', 30],
                    ] as const).map(([label, days]) => (
                      <Button
                        key={label}
                        type="button"
                        variant="outline"
                        size="sm"
                        className="h-6 px-2 text-[11px]"
                        onClick={() => {
                          if (days == null) {
                            setDateRange(undefined);
                          } else {
                            const to = new Date();
                            const from = new Date(to.getTime() - days * 86400 * 1000);
                            setDateRange({ from, to });
                          }
                          setPageIndex(0);
                        }}
                      >
                        {label}
                      </Button>
                    ))}
                  </div>
                  <div className="flex flex-col space-y-2">
                    <div className="flex gap-2">
                      <div>
                        <Label className="text-xs">Hours</Label>
                        <Input
                          type="number"
                          min="0"
                          max="23"
                          className="w-16"
                          placeholder="HH"
                          value={dateRange?.from ? new Date(dateRange.from).getHours().toString().padStart(2, '0') : ''}
                          onChange={(e) => {
                            if (!dateRange?.from) return;
                            const newDate = new Date(dateRange.from);
                            newDate.setHours(parseInt(e.target.value) || 0);
                            setDateRange({
                              from: newDate,
                              to: dateRange.to
                            });
                          }}
                        />
                      </div>
                      <div>
                        <Label className="text-xs">Minutes</Label>
                        <Input
                          type="number"
                          min="0"
                          max="59"
                          className="w-16"
                          placeholder="MM"
                          value={dateRange?.from ? new Date(dateRange.from).getMinutes().toString().padStart(2, '0') : ''}
                          onChange={(e) => {
                            if (!dateRange?.from) return;
                            const newDate = new Date(dateRange.from);
                            newDate.setMinutes(parseInt(e.target.value) || 0);
                            setDateRange({
                              from: newDate,
                              to: dateRange.to
                            });
                          }}
                        />
                      </div>
                      <div>
                        <Label className="text-xs">Seconds</Label>
                        <Input
                          type="number"
                          min="0"
                          max="59"
                          className="w-16"
                          placeholder="SS"
                          value={dateRange?.from ? new Date(dateRange.from).getSeconds().toString().padStart(2, '0') : ''}
                          onChange={(e) => {
                            if (!dateRange?.from) return;
                            const newDate = new Date(dateRange.from);
                            newDate.setSeconds(parseInt(e.target.value) || 0);
                            setDateRange({
                              from: newDate,
                              to: dateRange.to
                            });
                          }}
                        />
                      </div>
                    </div>
                    {dateRange?.to != null && (
                      <>
                        <div className="text-xs text-muted-foreground">To:</div>
                        <div className="flex gap-2">
                          <div>
                            <Label className="text-xs">Hours</Label>
                            <Input
                              type="number"
                              min="0"
                              max="23"
                              className="w-16"
                              placeholder="HH"
                              value={new Date(dateRange.to!).getHours().toString().padStart(2, '0')}
                              onChange={(e) => {
                                const newDate = new Date(dateRange.to!);
                                newDate.setHours(parseInt(e.target.value) || 0);
                                setDateRange({
                                  from: dateRange.from,
                                  to: newDate
                                });
                              }}
                            />
                          </div>
                          <div>
                            <Label className="text-xs">Minutes</Label>
                            <Input
                              type="number"
                              min="0"
                              max="59"
                              className="w-16"
                              placeholder="MM"
                              value={new Date(dateRange.to!).getMinutes().toString().padStart(2, '0')}
                              onChange={(e) => {
                                const newDate = new Date(dateRange.to!);
                                newDate.setMinutes(parseInt(e.target.value) || 0);
                                setDateRange({
                                  from: dateRange.from,
                                  to: newDate
                                });
                              }}
                            />
                          </div>
                          <div>
                            <Label className="text-xs">Seconds</Label>
                            <Input
                              type="number"
                              min="0"
                              max="59"
                              className="w-16"
                              placeholder="SS"
                              value={new Date(dateRange.to!).getSeconds().toString().padStart(2, '0')}
                              onChange={(e) => {
                                const newDate = new Date(dateRange.to!);
                                newDate.setSeconds(parseInt(e.target.value) || 0);
                                setDateRange({
                                  from: dateRange.from,
                                  to: newDate
                                });
                              }}
                            />
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                </div>
                <Calendar
                  autoFocus
                  mode="range"
                  defaultMonth={dateRange?.from}
                  selected={dateRange}
                  onSelect={setDateRange}
                  numberOfMonths={2}
                />
                  </>
                )}
              </PopoverContent>
            </Popover>
          </div>
          </div>
        </div>
        {esqlError ? (
          <p className="mt-2 text-sm text-destructive" role="alert">
            {esqlError}
          </p>
        ) : null}
        {queryLanguageMode === 'esql' ? (
          <p className="mt-2 text-xs text-muted-foreground">
            Run the query with ⌘ Enter or Ctrl+Enter. Filters below do not modify ESQL; use WHERE / LIMIT in
            your query.
          </p>
        ) : null}
      </div>

      {/* Total results count, or a single sentence when search cannot load */}
      {searchUnavailable && !isLoading ? (
        <div className="mb-4 flex flex-wrap items-center gap-3 px-4" role="alert">
          <p className="text-sm text-foreground">{SEARCH_UNAVAILABLE_MESSAGE}</p>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              if (queryLanguageMode === 'esql') {
                void performSearch();
                return;
              }
              void fetchData();
            }}
          >
            Retry
          </Button>
        </div>
      ) : (
        <div className="mb-4 text-sm text-muted-foreground px-4 flex justify-between">
          <span>
            {queryLanguageMode === 'esql'
              ? `ES|QL rows returned: ${formatRecordCount(totalDocuments, totalHitsRelation)}`
              : classicTotalRecordsLabel(totalDocuments, totalHitsRelation)}
          </span>
        </div>
      )}

      {/* Clean Labeled Facet Toolbar */}
      <div className="flex flex-wrap items-center py-3 px-1 gap-2">
        {/* Artifacts Dropdown (labeled) */}
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button
              variant="outline"
              size="sm"
              className={cn(
                "h-8 gap-1.5 text-xs",
                artifactTypeFilter[0] !== 'all' && "border-violet-500/60 bg-violet-500/10 text-foreground"
              )}
            >
              <Database className="h-3.5 w-3.5" />
              <span>Artifacts</span>
              {artifactTypeFilter[0] !== 'all' ? (
                <span className="rounded-full bg-violet-500/25 px-1.5 text-[10px] font-semibold tabular-nums">
                  {artifactTypeFilter.length}
                </span>
              ) : null}
              <ChevronDown className="h-3 w-3 opacity-70" />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto w-60">
            <DropdownMenuLabel className="text-xs">Filter by Artifact</DropdownMenuLabel>
            <DropdownMenuItem onClick={() => clearArtifactTypeFilter()}>
              <div className="flex items-center gap-2">
                <div className="w-4 h-4 border rounded-sm flex items-center justify-center text-[10px]">
                  {artifactTypeFilter[0] === 'all' && "✓"}
                </div>
                <Database className="h-3.5 w-3.5 text-muted-foreground" />
                <span className="text-xs">All Artifacts</span>
              </div>
            </DropdownMenuItem>
            <DropdownMenuSeparator />
            {availableArtifacts.map((index) => {
              const artifactInfo = getArtifactInfo(index);
              const isSelected = artifactTypeFilter.includes(index);
              const count = artifactCounts[index];

              return (
                <DropdownMenuItem
                  key={index}
                  onSelect={(e) => {
                    e.preventDefault();
                    handleArtifactSelection(index);
                  }}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <div className="w-4 h-4 shrink-0 border rounded-sm flex items-center justify-center text-[10px]">
                        {isSelected && "✓"}
                      </div>
                      {artifactInfo.icon && (
                        <artifactInfo.icon className={cn("h-3.5 w-3.5 shrink-0", artifactInfo.color)} />
                      )}
                      <span className="truncate text-xs">{artifactInfo.name}</span>
                    </div>
                    {count != null ? (
                      <span className="text-[10px] text-muted-foreground tabular-nums">
                        {count.toLocaleString()}
                      </span>
                    ) : null}
                  </div>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuContent>
        </DropdownMenu>

        {/* Hosts Dropdown (wired to hs ES filter) */}
        {!systemName && availableHosts.length > 0 ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="outline"
                size="sm"
                className={cn(
                  "h-8 gap-1.5 text-xs",
                  fieldFilters.some((r) => r.field === HOSTNAME_ES_FIELD) &&
                    "border-violet-500/60 bg-violet-500/10 text-foreground"
                )}
              >
                <Server className="h-3.5 w-3.5" />
                <span>Hosts</span>
                {fieldFilters.filter((r) => r.field === HOSTNAME_ES_FIELD).length > 0 ? (
                  <span className="rounded-full bg-violet-500/25 px-1.5 text-[10px] font-semibold tabular-nums">
                    {fieldFilters.filter((r) => r.field === HOSTNAME_ES_FIELD).length}
                  </span>
                ) : null}
                <ChevronDown className="h-3 w-3 opacity-70" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="max-h-80 overflow-y-auto w-72">
              <DropdownMenuLabel className="text-xs">Filter by Host</DropdownMenuLabel>
              <DropdownMenuSeparator />
              {availableHosts.map((host) => {
                const isSelected = fieldFilters.some(
                  (r) => r.field === HOSTNAME_ES_FIELD && r.op === 'eq' && r.value === host.name
                );
                const shortName = host.name.replace(/^\d{14}-/, '') || host.name;
                return (
                  <DropdownMenuItem
                    key={host.name}
                    onSelect={(e) => {
                      e.preventDefault();
                      addHostnameFilter('eq', host.name);
                    }}
                  >
                    <div className="flex w-full items-center justify-between gap-2 min-w-0">
                      <div className="flex items-center gap-2 min-w-0">
                        <div className="w-4 h-4 shrink-0 border rounded-sm flex items-center justify-center text-[10px]">
                          {isSelected && "✓"}
                        </div>
                        <span className="truncate font-mono text-xs" title={host.name}>
                          {shortName}
                        </span>
                      </div>
                      <span className="text-[10px] text-muted-foreground tabular-nums shrink-0">
                        {host.count.toLocaleString()}
                      </span>
                    </div>
                  </DropdownMenuItem>
                );
              })}
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null}

        {/* Clickable Tag Verdict Pills */}
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => handleTagFilterChange('all')}
            className={cn(
              "h-8 rounded-md border px-2.5 text-xs font-medium transition-colors",
              tagFilter === 'all'
                ? "border-primary/60 bg-primary/15 text-foreground"
                : "border-border bg-card text-muted-foreground hover:text-foreground"
            )}
          >
            All
          </button>
          <button
            type="button"
            onClick={() => handleTagFilterChange('tagged')}
            className={cn(
              "h-8 rounded-md border px-2.5 text-xs font-medium transition-colors",
              tagFilter === 'tagged'
                ? "border-blue-500/60 bg-blue-500/15 text-blue-300"
                : "border-border bg-card text-muted-foreground hover:text-foreground"
            )}
          >
            Tagged
          </button>
          {(
            [
              {
                letter: 'm' as const,
                prefix: 'M',
                activeCls: 'border-rose-500/60 bg-rose-500/20 text-rose-200',
                idleCls: 'border-rose-500/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/15',
              },
              {
                letter: 's' as const,
                prefix: 'S',
                activeCls: 'border-amber-500/60 bg-amber-500/20 text-amber-200',
                idleCls: 'border-amber-500/30 bg-amber-500/10 text-amber-300 hover:bg-amber-500/15',
              },
              {
                letter: 'g' as const,
                prefix: 'G',
                activeCls: 'border-emerald-500/60 bg-emerald-500/20 text-emerald-200',
                idleCls: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/15',
              },
            ] as const
          ).map(({ letter, prefix, activeCls, idleCls }) => {
            const active = tagFilterLetters(tagFilter).includes(letter);
            const cnt = searchResults.filter((r) => sourceTagsHasTag(r._source?.tags, letter)).length;
            return (
              <button
                key={letter}
                type="button"
                onClick={() => toggleTagFilterLetter(letter)}
                className={cn(
                  "h-8 rounded-full border px-2.5 text-xs font-medium tabular-nums transition-colors",
                  active ? activeCls : idleCls
                )}
              >
                {prefix}: {cnt}
              </button>
            );
          })}
        </div>

        {/* Include Undated (1700-01-01 sentinels) toggle */}
        <button
          type="button"
          onClick={() => {
            setIncludeUndated((prev) => !prev);
            setPageIndex(0);
          }}
          className={cn(
            "h-8 rounded-md border px-2.5 text-xs transition-colors",
            includeUndated
              ? "border-amber-500/60 bg-amber-500/15 text-amber-200"
              : "border-border bg-card text-muted-foreground hover:text-foreground"
          )}
        >
          {includeUndated ? 'Showing undated' : 'Include undated'}
        </button>

        <div className="flex items-center gap-2 ml-auto">
          <Button
            variant="outline"
            size="sm"
            disabled={csvExporting || searchResults.length === 0}
            onClick={() => {
              void (async () => {
                if (csvExporting) return;
                setCsvExporting(true);
                try {
                  const commentsByKey = await commentsForSearchCsv(
                    caseId,
                    searchResults,
                    commentPresence
                  );
                  downloadCsvFile(
                    buildSearchCsv(searchResults, commentsByKey),
                    searchCsvFilename()
                  );
                } finally {
                  setCsvExporting(false);
                }
              })();
            }}
            className="h-8 gap-1.5 text-xs"
          >
            {csvExporting ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            Export CSV
          </Button>
          <div className="flex items-center gap-1.5">
            <span className="text-xs text-muted-foreground">Rows:</span>
            <select
              value={pageSize}
              onChange={e => handlePageSizeChange(Number(e.target.value))}
              className="h-8 w-[64px] rounded-md border border-input bg-background px-1.5 py-1 text-xs"
            >
              {[10, 20, 40, 60, 100].map(size => (
                <option key={size} value={size}>
                  {size}
                </option>
              ))}
            </select>
          </div>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="h-8 text-xs">
                Columns <ChevronDown className="ml-1.5 h-3.5 w-3.5" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {table
                .getAllColumns()
                .filter((column) => column.getCanHide())
                .map((column) => {
                  return (
                    <DropdownMenuCheckboxItem
                      key={column.id}
                      className="capitalize"
                      checked={column.getIsVisible()}
                      onCheckedChange={(value) =>
                        column.toggleVisibility(!!value)
                      }
                    >
                      {column.id}
                    </DropdownMenuCheckboxItem>
                  )
                })}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Table container (zero forced min-width overflow) */}
      <div className="rounded-lg border border-border bg-card relative w-full overflow-x-auto min-h-[420px]">
        <Table className="w-full">
            <TableHeader>
              {table.getHeaderGroups().map((headerGroup) => (
                <TableRow key={headerGroup.id}>
                  {headerGroup.headers.map((header) => (
                    <TableHead 
                      key={header.id}
                      style={{ width: header.column.getSize() }}
                    >
                      {header.isPlaceholder
                        ? null
                        : flexRender(
                            header.column.columnDef.header,
                            header.getContext()
                          )}
                    </TableHead>
                  ))}
                </TableRow>
              ))}
            </TableHeader>
            <TableBody>
              {searchResults.length ? (
                table.getRowModel().rows.map((tableRow) => {
                  const row = tableRow.original;
                  const index = tableRow.index;
                  return (
                  <ContextMenu key={tableRow.id}>
                    <ContextMenuTrigger asChild>
                      <TableRow
                        data-index={index}
                        {...{ [SHEET_SELECTABLE_ROW_ATTR]: 'true' }}
                        className={cn(
                          "cursor-pointer select-none",
                          getRowColorClass(row, selectedRows.has(index)),
                          caseId != null &&
                            commentPresence[recordCommentPresenceKey(row._index, row._id)] &&
                            "border-l-4 border-l-sky-500/80 bg-sky-500/[0.06]"
                        )}
                        onClick={(e) => {
                          handleRowClick(index, e)
                          setSelectedEvent(row)
                        }}
                      >
                        {tableRow.getVisibleCells().map((cell) => (
                          <TableCell key={cell.id}>
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </TableCell>
                        ))}
                      </TableRow>
                    </ContextMenuTrigger>
                    <ContextMenuContent className="w-48">
                      <ContextMenuItem onSelect={() => applyTagToRow(row, 'm', index)}>
                        Malicious
                      </ContextMenuItem>
                      <ContextMenuItem onSelect={() => applyTagToRow(row, 's', index)}>
                        Suspicious
                      </ContextMenuItem>
                      <ContextMenuItem onSelect={() => applyTagToRow(row, 'g', index)}>
                        Good
                      </ContextMenuItem>
                      <ContextMenuSeparator />
                      <ContextMenuItem onSelect={() => applyTagToRow(row, 'u', index)}>
                        Clear tags
                      </ContextMenuItem>
                    </ContextMenuContent>
                  </ContextMenu>
                  );
                })
              ) : (
                <TableRow>
                  <TableCell
                    colSpan={columns.length}
                    className="h-24 text-center"
                  >
                    {isLoading ? (
                      <div className="flex items-center justify-center gap-2 text-muted-foreground">
                        <Loader2 className="h-6 w-6 animate-spin" />
                        <span>Loading results...</span>
                      </div>
                    ) : searchUnavailable ? (
                      SEARCH_UNAVAILABLE_MESSAGE
                    ) : (
                      "No results."
                    )}
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>

        {isLoading && searchResults.length > 0 && (
          <div
            className="absolute inset-0 z-10 flex items-center justify-center rounded-md bg-background/80 backdrop-blur-sm pointer-events-auto"
            aria-label="Updating results"
          >
            <div className="flex flex-col items-center gap-2 text-muted-foreground">
              <Loader2 className="h-8 w-8 animate-spin" />
              <span className="text-sm font-medium">Updating results...</span>
            </div>
          </div>
        )}

        {/* Event detail drawer — standard ResizableDetailSheet */}
        <ResizableDetailSheet
          open={selectedEvent !== null && isSidebarVisible}
          onOpenChange={(open) => {
            if (!open) {
              setSelectedEvent(null);
              setIsSidebarVisible(true);
            }
          }}
          storageKey="search-event-detail-width"
          resizeLabel="Resize event detail panel"
          closeLabel="Close event detail panel"
        >
          {selectedEvent && (
            <div className="min-h-0 flex-1 overflow-hidden h-full">
              <SystemSidebar
                selectedEvent={selectedEvent}
                caseId={caseId ?? null}
                inSheet
                hideCloseButton
                currentTag={
                  sourceTagsHasTag(selectedEvent._source?.tags, 'm')
                    ? 'm'
                    : sourceTagsHasTag(selectedEvent._source?.tags, 's')
                      ? 's'
                      : sourceTagsHasTag(selectedEvent._source?.tags, 'g')
                        ? 'g'
                        : null
                }
                onApplyTag={(tag) => {
                  const idx = searchResults.findIndex((r) => r._id === selectedEvent._id && r._index === selectedEvent._index);
                  void applyTagToRow(selectedEvent, tag, idx >= 0 ? idx : 0);
                }}
                onRecordCommentChanged={refetchCommentPresence}
                queryLanguageMode={queryLanguageMode}
                onAddFieldFilter={addFieldFilter}
                onAddHostnameFilter={addHostnameFilter}
                onApplyTimeRange={({ timestamp, minutes }) =>
                  handleTimeRangeChange({ timestamp, minutes })
                }
                onClearTimeRange={() => handleTimeRangeChange(null)}
                activeTimeRange={timeRangeFilter}
                timeInputMinutes={timeInputMinutes}
                onTimeInputMinutesChange={setTimeInputMinutes}
                onOpenSession={
                  caseId != null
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
                        })
                        setSessionPanelOpen(true)
                      }
                    : undefined
                }
                onClose={() => {
                  setSelectedEvent(null);
                  setIsSidebarVisible(true);
                }}
              />
            </div>
          )}
        </ResizableDetailSheet>
      </div>

      {/* Pagination controls */}
      <div className="flex items-center justify-end space-x-2 py-4 px-4">
        <div className="flex-1 text-sm text-muted-foreground">
          {searchUnavailable
            ? null
            : `${table.getFilteredSelectedRowModel().rows.length} of ${formatRecordCount(totalDocuments, totalHitsRelation)} row(s) selected.`}
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {queryLanguageMode === 'esql' ? (
            <span className="text-sm text-muted-foreground">
              Pagination uses classic search only. In ESQL, use LIMIT / OFFSET in your query.
            </span>
          ) : (
            <>
              <span className="text-sm text-muted-foreground">
                Page {pageIndex + 1} of {Math.max(paging.pageCount, 1)} |{" "}
                {paging.rangeText}{" "}
              </span>
              <span className="text-sm text-muted-foreground">
                | Go to page:
              </span>
              <Input
                type="number"
                min={1}
                max={Math.max(1, paging.pageCount)}
                value={pageIndex + 1}
                onChange={(e) => {
                  const next = e.target.value ? Number(e.target.value) - 1 : 0;
                  if (!Number.isFinite(next) || next < 0) return;
                  handlePageChange(Math.min(next, paging.maxPageIndex));
                }}
                className="w-16"
              />
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange(pageIndex - 1)}
                disabled={pageIndex === 0}
              >
                Previous
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange(pageIndex + 1)}
                disabled={pageIndex >= paging.maxPageIndex}
              >
                Next
              </Button>
              <Button
                variant="outline"
                size="sm"
                onClick={() => handlePageChange(paging.maxPageIndex)}
                disabled={pageIndex >= paging.maxPageIndex}
              >
                Last
              </Button>
            </>
          )}
        </div>
      </div>
      {caseId != null ? (
        <SessionTimelinePanel
          orgId={caseId}
          target={sessionTarget}
          open={sessionPanelOpen}
          onOpenChange={(open) => {
            setSessionPanelOpen(open)
            if (!open) setSessionTarget(null)
          }}
        />
      ) : null}
    </div>
  )
}
