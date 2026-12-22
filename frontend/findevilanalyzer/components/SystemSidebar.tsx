import {
  Sidebar,
  SidebarContent,
  SidebarHeader,
  SidebarGroup,
  SidebarGroupContent,
  SidebarProvider,
} from "@/components/ui/sidebar"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Button } from "@/components/ui/button"
import { X, Copy, Check, Link2, User } from "lucide-react"
import type { SearchResult } from "./SearchResults"
import { FilterableSidebarField } from "@/components/FilterableSidebarField"
import { FilterableArtifactChipsRow } from "@/components/FilterableArtifactChipsRow"
import { EventDetailCommonFields } from "@/components/EventDetailCommonFields"
import { formatters } from "@/lib/formatters"
import type { ArtifactSource as FormatterArtifactSource } from "@/lib/formatters/types"
import {
  decodePercentEncodedPath,
  lnkShortcutBasename,
} from "@/lib/formatters/lnk"
import {
  PATH_AS_OF_MFT_LABEL,
  PATH_MAY_BE_STALE_LABEL,
  usnPathDisplayFromSource,
} from "@/lib/formatters/usnjrnl"
import {
  parseFirewallRuleDataFields,
  registryKeyPathDisplay,
  registryTypeFilterValue,
  registryValueNameDisplay,
  usnAttributesFromSource,
  usnFilenameFromSource,
  usnMftReferenceFromSource,
  usnReasonFromSource,
  logfileLsnFromSource,
  logfileParentFrsFromSource,
  logfileRedoFromSource,
  ntfsReferenceFromSource,
  type ArtifactSource,
} from "@/lib/artifact-filterable-fields"
import {
  buildNtfsTimelineQuery,
  NTFS_TIMELINE_INDICES,
  timelineIndexKind,
} from "@/lib/ntfs-timeline-kind"
import {
  fetchFileVaultResidentPresence,
  type FileVaultResidentPresenceHit,
} from "@/lib/filevault-resident-presence"
import { FileVaultResidentBadge } from "@/components/FileVaultResidentBadge"
import type { HostnameFilterOp } from "@/lib/field-filters"
import { resolveArtifactIndexForDetails } from "@/lib/artifacts"
import { formatUTCTimestamp } from "@/lib/formatUTCTimestamp"
import { RecordCommentsPanel } from "./RecordCommentsPanel"
import {
  ArtifactSidebarOverview,
  SIDEBAR_EXTENDED_ARTIFACTS,
} from "./ArtifactSidebarOverviews"
import { 
  Clock, 
  FileEdit, 
  FileSearch, 
  FilePlus2, 
  Calendar,
  CalendarCheck,
  CalendarDays,
  CalendarClock,
  Folder,
  FileText
} from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { useParams } from "next/navigation"
import { cn } from "@/lib/utils"
import { apiFetch } from "@/lib/api-client"
import { SEARCH_DSL_PATH, buildDslProxyPayload } from "@/lib/elasticsearch-public"
import { DecodeStagesPanel } from "@/components/DecodeStagesPanel"
import {
  formatEvtxEventDataForDisplay,
  getEvtxChannel,
  getEvtxComputer,
  getEvtxEventDataObject,
  getEvtxEventId,
  getEvtxLogonId,
  formatEvtxEndpointLabel,
  getRdpClientServerTarget,
  isDefenderOperationalChannel,
  isRdpClientOutboundEvent,
  isRdpInbound1149,
  isWindowsPowerShellChannel,
  parsePowerShellHostApplication,
  summarizeRdpClientEvtx,
  summarizeRdpInbound1149,
} from "@/lib/evtx-normalize"

interface SystemSidebarProps {
  selectedEvent: SearchResult | null
  onClose: () => void
  /** Django case id; required for loading/saving record comments. */
  caseId?: number | null
  /** Refresh comment presence badges after a new comment is posted. */
  onRecordCommentChanged?: () => void
  /** When set with `onAddFieldFilter`, registry overview shows filter chips (search table parity). */
  queryLanguageMode?: 'classic' | 'esql'
  onAddFieldFilter?: (field: string, op: HostnameFilterOp, value: string) => void
  /** Hostname rules `hs` — same as search table (optional; SearchResults passes when in classic mode). */
  onAddHostnameFilter?: (op: HostnameFilterOp, value: string) => void
  /** Time window `time` + `range` URL params */
  onApplyTimeRange?: (payload: { timestamp: string; minutes: number }) => void
  onClearTimeRange?: () => void
  activeTimeRange?: { timestamp: string; minutes: number } | null
  timeInputMinutes?: string
  onTimeInputMinutesChange?: (value: string) => void
  /** Open the shared Session timeline panel for a LogonId on this host. */
  onOpenSession?: (payload: {
    systemName: string;
    logonId: string;
    identityDisplayName?: string | null;
    identitySid?: string | null;
    identityDomain?: string | null;
  }) => void
  /** Hide the top-right X button when embedded inside ResizableDetailSheet (which has its own caret). */
  hideCloseButton?: boolean
  /** Render Sidebar in-flow (collapsible="none") when embedded inside ResizableDetailSheet. */
  inSheet?: boolean
  /** Current verdict tag on the selected event ('m' | 's' | 'g'). */
  currentTag?: 'm' | 's' | 'g' | null
  /** Quick-verdict action wired from SearchResults. */
  onApplyTag?: (tag: 'm' | 's' | 'g' | 'u') => void
}

// Add this type for timeline events
type TimelineEvent = {
  timestamp: string
  eventTypes: string[]
  index: string  // Add this to track the source index
  reason?: string  // For USN events
  attributes?: string  // For USN events
  filename?: string  // For USN events
  targetPath?: string  // LNK target path
  recoveredFromResident?: boolean
  isDeleted?: boolean
  // Shellbags fields
  shellType?: string
  navigationPath?: string
  mftReference?: string
  hasBeenExplored?: boolean
  mruPosition?: number
  username?: string
  redoOperation?: string
  lsn?: string
}

/** Best-effort Windows username from a path containing Users\\<name>. */
function usernameFromWindowsPath(path: unknown): string {
  if (path == null || String(path).trim() === '') return '';
  const parts = String(path).replace(/\//g, '\\').split('\\');
  for (let i = 0; i < parts.length - 1; i++) {
    if (parts[i].toLowerCase() !== 'users') continue;
    const user = parts[i + 1]?.trim();
    if (
      user &&
      !['public', 'default', 'default user', 'all users', 'unknown'].includes(
        user.toLowerCase()
      )
    ) {
      return user;
    }
  }
  return '';
}

function shellbagsUsernameFromSource(src: ESTimelineHitSource | undefined): string {
  if (!src) return '';
  const actor = src.actor?.user?.name?.trim();
  if (actor && actor.toLowerCase() !== 'unknown') return actor;
  return (
    usernameFromWindowsPath(src.file?.path) ||
    usernameFromWindowsPath(src.unmapped?.navigation_path) ||
    ''
  );
}

/** Convert LNK file.* / shell-item Unix-ms (or ISO) to an ISO string for timeline grouping. */
function timelineTimeToIso(value: unknown): string | null {
  if (value == null || value === '') return null;
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || value <= 0) return null;
    return new Date(value).toISOString();
  }
  const s = String(value).trim();
  if (!s) return null;
  if (/^\d+$/.test(s)) {
    const ms = Number(s);
    if (!Number.isFinite(ms) || ms <= 0) return null;
    return new Date(ms).toISOString();
  }
  const parsed = Date.parse(s);
  if (Number.isNaN(parsed)) return null;
  return new Date(parsed).toISOString();
}

/**
 * Expand one LNK ES hit into timeline rows (like MFT): one row per distinct timestamp,
 * with multiple badge labels when Created/Modified/Accessed (etc.) share a time.
 */
function expandLnkTimelineEvents(hit: ESTimelineHit): TimelineEvent[] {
  const src = hit._source || {};
  const file = src.file || {};
  const um = src.unmapped || {};
  const filename =
    lnkShortcutBasename(um.source_path) ||
    (file.name ? String(file.name) : '') ||
    'shortcut.lnk';
  const targetPath = file.path ? String(file.path) : '';
  const mftReference = um.mft_reference ? String(um.mft_reference) : '';

  const buckets = new Map<string, string[]>();
  const add = (raw: unknown, label: string) => {
    const iso = timelineTimeToIso(raw);
    if (!iso) return;
    const labels = buckets.get(iso) || [];
    if (!labels.includes(label)) labels.push(label);
    buckets.set(iso, labels);
  };

  // Header FILETIMEs (target MAC) — primary LNK forensic times
  add(file.created_time, 'LinkTargetCreated');
  add(file.modified_time, 'LinkTargetModified');
  add(file.accessed_time, 'LinkTargetAccessed');
  // Leaf shell-item DOS dates when present
  add(um.shell_item_created_time, 'ShellItemCreated');
  add(um.shell_item_modified_time, 'ShellItemModified');
  add(um.shell_item_accessed_time, 'ShellItemAccessed');

  if (buckets.size === 0 && src['@timestamp']) {
    buckets.set(String(src['@timestamp']), ['LNK']);
  }

  const recovered = Boolean(um.recovered_from_mft_resident);
  const deletedRaw = um.is_deleted ?? um.IsDeleted;
  const isDeleted =
    deletedRaw === true || String(deletedRaw ?? '').toLowerCase() === 'true';

  return [...buckets.entries()].map(([timestamp, eventTypes]) => ({
    timestamp,
    eventTypes,
    index: hit._index,
    filename,
    targetPath: targetPath || undefined,
    mftReference: mftReference || undefined,
    recoveredFromResident: recovered || undefined,
    isDeleted: isDeleted || undefined,
  }));
}

// Add this helper to get the icon for each event type
const getEventTypeIcon = (eventType: string) => {
  switch (eventType) {
    case 'StandardInfoCreated':
      return <FilePlus2 className="h-4 w-4 text-green-500" />
    case 'StandardInfoLastModified':
      return <FileEdit className="h-4 w-4 text-blue-500" />
    case 'StandardInfoLastAccess':
      return <FileSearch className="h-4 w-4 text-purple-500" />
    case 'FileNameCreated':
      return <Calendar className="h-4 w-4 text-emerald-500" />
    case 'FileNameLastModified':
      return <CalendarCheck className="h-4 w-4 text-indigo-500" />
    case 'FileNameLastAccess':
      return <CalendarDays className="h-4 w-4 text-pink-500" />
    case 'LinkTargetCreated':
      return <FilePlus2 className="h-4 w-4 text-green-500" />
    case 'LinkTargetModified':
      return <FileEdit className="h-4 w-4 text-amber-500" />
    case 'LinkTargetAccessed':
      return <FileSearch className="h-4 w-4 text-sky-500" />
    case 'ShellItemCreated':
      return <Calendar className="h-4 w-4 text-emerald-500" />
    case 'ShellItemModified':
      return <CalendarCheck className="h-4 w-4 text-indigo-500" />
    case 'ShellItemAccessed':
      return <CalendarDays className="h-4 w-4 text-pink-500" />
    default:
      return <Clock className="h-4 w-4 text-gray-500" />
  }
}

// Forensic timestamps: display as UTC (same as search table), not local browser time.
function formatTimestamp(timestamp: string) {
  const full = formatUTCTimestamp(timestamp) || timestamp
  const [datePart, timePart] = full.includes(' ')
    ? full.split(' ')
    : [full, '']
  return {
    date: datePart,
    time: timePart,
    full: timePart ? `${datePart} @ ${timePart}` : datePart,
  }
}

interface ESTimelineHitSource {
  '@timestamp'?: string;
  event_types?: string[];
  reference_number?: string;
  FullPath?: string;
  filename?: string;
  reason?: string;
  fileAttributes?: string;
  file?: {
    name?: string;
    path?: string;
    created_time?: number | string;
    modified_time?: number | string;
    accessed_time?: number | string;
  };
  actor?: {
    user?: {
      name?: string;
    };
  };
  unmapped?: {
    event_types?: string[];
    reference_number?: string;
    mft_reference?: string;
    source_path?: string;
    source_mft_reference?: string;
    shell_item_created_time?: number | string;
    shell_item_modified_time?: number | string;
    shell_item_accessed_time?: number | string;
    recovered_from_mft_resident?: boolean;
    is_deleted?: boolean;
    IsDeleted?: string | boolean;
    reason?: string;
    fileAttributes?: string;
    shell_type?: string;
    navigation_path?: string;
    has_been_explored?: boolean;
    mru_position?: number;
    execution_time_unknown?: boolean;
    redo_operation?: string;
    lsn?: number | string;
    pMftEntryNumber?: number;
    parent_reference_number?: string;
  };
}

interface ESTimelineHit {
  _index: string;
  _source: ESTimelineHitSource;
}

interface ESSearchResponse {
  hits: {
    hits: ESTimelineHit[];
  };
}

interface PrefetchFileMetric {
  filename?: string;
  flags?: string;
}

interface PrefetchVolume {
  serial_number?: string;
  device_path?: string;
  creation_time?: string;
  file_refs_count?: number;
  directory_refs_count?: number;
}

// MFT / USN / Shellbags related-events timeline (via Django ES proxy — never browser→:9200).
const MFTTimeline = ({
  referenceNumber,
  caseName,
  orgId,
  systemName,
  /** When viewing an LNK row, seed its MAC times even if ES join finds nothing. */
  seedLnkHit,
}: {
  referenceNumber: string;
  caseName?: string | null;
  orgId?: string | null;
  systemName?: string | null;
  seedLnkHit?: ESTimelineHit | null;
}) => {
  const [timelineEvents, setTimelineEvents] = useState<TimelineEvent[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [residentHit, setResidentHit] = useState<FileVaultResidentPresenceHit | null>(
    null
  );

  const seedLnkKey = seedLnkHit
    ? [
        seedLnkHit._index,
        seedLnkHit._source?.['@timestamp'] ?? '',
        seedLnkHit._source?.file?.created_time ?? '',
        seedLnkHit._source?.file?.modified_time ?? '',
        seedLnkHit._source?.file?.accessed_time ?? '',
        seedLnkHit._source?.unmapped?.shell_item_created_time ?? '',
        seedLnkHit._source?.unmapped?.shell_item_modified_time ?? '',
        seedLnkHit._source?.unmapped?.shell_item_accessed_time ?? '',
        seedLnkHit._source?.unmapped?.source_path ?? '',
        seedLnkHit._source?.file?.path ?? '',
        seedLnkHit._source?.unmapped?.mft_reference ?? '',
      ].join('|')
    : '';

  useEffect(() => {
    const sortEvents = (events: TimelineEvent[]) => {
      events.sort((a, b) => {
        const ta = Date.parse(a.timestamp) || 0;
        const tb = Date.parse(b.timestamp) || 0;
        return ta - tb;
      });
      return events;
    };

    const mapHits = (hits: ESTimelineHit[]): TimelineEvent[] =>
      hits.flatMap((hit): TimelineEvent[] => {
        const kind = timelineIndexKind(hit._index);
        if (kind === 'mft') {
          const src = hit._source;
          const eventTypes = src?.unmapped?.event_types ?? src?.event_types ?? [];
          const path = src?.file?.path ?? src?.file?.name ?? src?.FullPath ?? '';
          const filename = path ? path.split(/[/\\]/).pop() : 'Unknown';
          return [{
            timestamp: src?.['@timestamp'] ?? '',
            eventTypes,
            index: hit._index,
            filename,
            mftReference:
              src?.reference_number ??
              src?.unmapped?.reference_number ??
              src?.unmapped?.mft_reference ??
              '',
          }];
        }
        if (kind === 'shellbags') {
          return [{
            timestamp: hit._source['@timestamp'] ?? '',
            eventTypes: [],
            index: hit._index,
            filename: hit._source.file?.name || 'Unknown',
            shellType: hit._source.unmapped?.shell_type || 'Unknown',
            navigationPath: hit._source.unmapped?.navigation_path || '',
            mftReference: hit._source.unmapped?.mft_reference || '',
            hasBeenExplored: hit._source.unmapped?.has_been_explored || false,
            mruPosition: hit._source.unmapped?.mru_position || -1,
            username: shellbagsUsernameFromSource(hit._source),
          }];
        }
        if (kind === 'lnk') {
          return expandLnkTimelineEvents(hit);
        }
        if (kind === 'logfile') {
          const src = (hit._source || {}) as ArtifactSource;
          const um = (hit._source?.unmapped || {}) as Record<string, unknown>;
          return [{
            timestamp: hit._source['@timestamp'] ?? '',
            eventTypes: [],
            index: hit._index,
            filename: usnFilenameFromSource(src),
            redoOperation: logfileRedoFromSource(src),
            lsn: logfileLsnFromSource(src),
            mftReference: ntfsReferenceFromSource(src),
            reason: logfileRedoFromSource(src),
            attributes: um.target_attribute != null ? String(um.target_attribute) : '',
          }];
        }
        const src = (hit._source || {}) as ArtifactSource;
        return [{
          timestamp: hit._source['@timestamp'] ?? '',
          eventTypes: [],
          reason: usnReasonFromSource(src),
          index: hit._index,
          filename: usnFilenameFromSource(src),
          attributes: usnAttributesFromSource(src),
          mftReference: usnMftReferenceFromSource(src),
        }];
      });

    const fetchTimelineEvents = async () => {
      const seedEvents =
        seedLnkHit && timelineIndexKind(seedLnkHit._index) === 'lnk'
          ? expandLnkTimelineEvents(seedLnkHit)
          : [];

      if (!referenceNumber) {
        setTimelineEvents(sortEvents([...seedEvents]));
        setError(null);
        return;
      }
      try {
        const response = await apiFetch(SEARCH_DSL_PATH, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(
            buildDslProxyPayload(
              buildNtfsTimelineQuery(referenceNumber, caseName, systemName),
              NTFS_TIMELINE_INDICES
            )
          ),
        });

        if (!response.ok) {
          // 404 = no indices or index missing; show empty timeline instead of error
          if (response.status === 404) {
            setTimelineEvents(sortEvents([...seedEvents]));
            setError(null);
            return;
          }
          throw new Error(`Search request failed: ${response.statusText}`);
        }

        const data: ESSearchResponse = await response.json();
        const events = mapHits(data.hits.hits);

        // Ensure the selected LNK's MAC rows appear even if the join query missed it.
        if (seedEvents.length > 0) {
          const seen = new Set(
            events
              .filter((e) => timelineIndexKind(e.index) === 'lnk')
              .map(
                (e) =>
                  `${e.timestamp}|${e.filename}|${[...e.eventTypes].sort().join(',')}`
              )
          );
          for (const seeded of seedEvents) {
            const key = `${seeded.timestamp}|${seeded.filename}|${[...seeded.eventTypes].sort().join(',')}`;
            if (!seen.has(key)) {
              events.push(seeded);
              seen.add(key);
            }
          }
        }

        setTimelineEvents(sortEvents(events));
        setError(null);
      } catch (err) {
        console.error('Error fetching timeline events:', err);
        setError(err instanceof Error ? err.message : 'Failed to fetch timeline events');
      }
    };

    fetchTimelineEvents();
    // seedLnkKey is a stable content fingerprint for seedLnkHit
    // eslint-disable-next-line react-hooks/exhaustive-deps -- intentional: avoid refetch on new object identity
  }, [referenceNumber, caseName, systemName, seedLnkKey]);

  useEffect(() => {
    const orgNum = orgId != null && orgId !== '' ? Number(orgId) : NaN;
    const host = (systemName || '').trim();
    const ref = (referenceNumber || '').trim();
    if (!Number.isFinite(orgNum) || !host || !ref) {
      setResidentHit(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const presence = await fetchFileVaultResidentPresence(orgNum, [
          { host, reference_number: ref },
        ]);
        if (cancelled) return;
        const hit = Object.values(presence)[0];
        setResidentHit(hit?.available ? hit : null);
      } catch {
        if (!cancelled) setResidentHit(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [orgId, systemName, referenceNumber]);

  if (error) {
    return (
      <div className="p-4 text-red-500">
        Error: {error}
      </div>
    );
  }

  return (
    <div className="space-y-4 p-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="text-lg font-semibold">Timeline</h3>
        {residentHit && orgId ? (
          <FileVaultResidentBadge orgId={orgId} hit={residentHit} size="md" />
        ) : null}
      </div>
      <div className="relative">
        {/* Vertical line - adjust position */}
        <div className="absolute left-2 top-0 bottom-0 w-0.5 bg-border" />
        
        {/* Timeline events */}
        <div className="space-y-6">
          {timelineEvents.map((event, index) => {
            const time = formatTimestamp(event.timestamp)
            const kind = timelineIndexKind(event.index)
            return (
              <div key={index} className="relative pl-8">
                {/* Dot on the line - color based on index */}
                <div className={cn(
                  "absolute left-2 top-4 w-2 h-2 rounded-full -translate-x-1/2",
                  kind === 'mft' ? "bg-blue-500" :
                  kind === 'shellbags' ? "bg-emerald-500" :
                  kind === 'lnk' ? "bg-sky-500" :
                  kind === 'logfile' ? "bg-cyan-500" : "bg-purple-500"
                )} />
                
                {/* Event content */}
                <div className="bg-muted rounded-lg p-3 shadow-sm">
                  {/* Add badge to show source */}
                  <div className="flex justify-between items-center">
                    <div className="text-sm text-muted-foreground">
                      {time.full}
                    </div>
                    <span className={cn(
                      "text-xs px-2 py-0.5 rounded-full",
                      kind === 'mft'
                        ? "bg-blue-100 text-blue-800"
                        : kind === 'shellbags'
                        ? "bg-emerald-100 text-emerald-800"
                        : kind === 'lnk'
                        ? "bg-sky-100 text-sky-800"
                        : kind === 'logfile'
                        ? "bg-cyan-100 text-cyan-800"
                        : "bg-purple-100 text-purple-800"
                    )}>
                      {kind.toUpperCase()}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {/* Show MFT event types, USN reason, Shellbags, or LNK MAC badges */}
                    {kind === 'mft' ? (
                      <>
                        <div className="flex items-start gap-2">
                          <div className="flex-shrink-0">
                            <FileText className="h-4 w-4 text-blue-500" />
                          </div>
                          <span className="text-sm font-medium break-all">{event.filename}</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {event.eventTypes.map((type, i) => (
                            <div 
                              key={i} 
                              className="flex items-center gap-1.5 bg-white dark:bg-gray-700 px-2 py-1 rounded-md text-xs"
                            >
                              {getEventTypeIcon(type)}
                              <span>{type}</span>
                            </div>
                          ))}
                        </div>
                      </>
                    ) : kind === 'shellbags' ? (
                      // Shellbags display
                      <>
                        <div className="flex items-start gap-2">
                          <div className="flex-shrink-0">
                            <Folder className="h-4 w-4 text-emerald-500" />
                          </div>
                          <span className="text-sm font-medium break-all">{event.filename}</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {event.username ? (
                            <span className="inline-flex items-center gap-1 bg-sky-100 text-sky-800 px-2 py-0.5 rounded-full text-xs">
                              <User className="h-3 w-3" />
                              {event.hasBeenExplored
                                ? `Explored by ${event.username}`
                                : `Visited by ${event.username}`}
                            </span>
                          ) : event.hasBeenExplored ? (
                            <span className="bg-orange-100 text-orange-800 px-2 py-0.5 rounded-full text-xs">
                              Explored
                            </span>
                          ) : null}
                          <span className="bg-emerald-100 text-emerald-800 px-2 py-0.5 rounded-full text-xs">
                            {event.shellType}
                          </span>
                          {event.mftReference && event.mftReference !== '0-0' && (
                            <span className="bg-green-100 text-green-800 px-2 py-0.5 rounded-full text-xs">
                              MFT: {event.mftReference}
                            </span>
                          )}
                          {event.mruPosition !== undefined && event.mruPosition >= 0 && (
                            <span className="bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-xs">
                              MRU: {event.mruPosition}
                            </span>
                          )}
                        </div>
                        {event.navigationPath && (
                          <div className="text-xs text-gray-500 break-all">
                            Navigation: {event.navigationPath}
                          </div>
                        )}
                      </>
                    ) : kind === 'lnk' ? (
                      <>
                        <div className="flex items-start gap-2 w-full">
                          <div className="flex-shrink-0">
                            <Link2 className="h-4 w-4 text-sky-500" />
                          </div>
                          <div className="min-w-0 flex flex-col gap-0.5">
                            <span className="text-sm font-medium break-all">{event.filename}</span>
                            {event.targetPath ? (
                              <span className="text-xs text-muted-foreground font-mono break-all">
                                {event.targetPath}
                              </span>
                            ) : null}
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {event.recoveredFromResident ? (
                            <span className="bg-amber-100 text-amber-900 px-2 py-0.5 rounded-full text-xs">
                              Recovered
                            </span>
                          ) : null}
                          {event.isDeleted ? (
                            <span className="bg-red-100 text-red-800 px-2 py-0.5 rounded-full text-xs">
                              Deleted MFT
                            </span>
                          ) : null}
                          {event.eventTypes.map((type, i) => (
                            <div
                              key={i}
                              className="flex items-center gap-1.5 bg-white dark:bg-gray-700 px-2 py-1 rounded-md text-xs"
                            >
                              {getEventTypeIcon(type)}
                              <span>{type}</span>
                            </div>
                          ))}
                          {event.mftReference && event.mftReference !== '0-0' && (
                            <span className="bg-green-100 text-green-800 px-2 py-0.5 rounded-full text-xs">
                              MFT: {event.mftReference}
                            </span>
                          )}
                        </div>
                      </>
                    ) : kind === 'logfile' ? (
                      <>
                        <div className="flex items-start gap-2">
                          <div className="flex-shrink-0">
                            <FileText className="h-4 w-4 text-cyan-500" />
                          </div>
                          <span className="text-sm font-medium break-all">{event.filename}</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {event.redoOperation ? (
                            <span className="bg-cyan-100 text-cyan-800 px-2 py-0.5 rounded-full text-xs">
                              {event.redoOperation}
                            </span>
                          ) : null}
                          {event.lsn ? (
                            <span className="bg-slate-100 text-slate-800 px-2 py-0.5 rounded-full text-xs font-mono">
                              LSN {event.lsn}
                            </span>
                          ) : null}
                          {event.mftReference ? (
                            <span className="bg-green-100 text-green-800 px-2 py-0.5 rounded-full text-xs font-mono">
                              MFT: {event.mftReference}
                            </span>
                          ) : null}
                          {!event.timestamp ? (
                            <span className="text-xs text-muted-foreground">No wall-clock time</span>
                          ) : null}
                        </div>
                      </>
                    ) : (
                      // USN display - match the original format
                      <>
                        <div className="flex items-start gap-2">
                          <div className="flex-shrink-0">
                            <FileText className="h-4 w-4 text-purple-500" />
                          </div>
                          <span className="text-sm font-medium break-all">{event.filename}</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          <span className="bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-xs">
                            {event.reason}
                          </span>
                          {event.attributes && event.attributes !== 'No attributes' && (
                            <span className="bg-gray-100 text-gray-800 px-2 py-0.5 rounded-full text-xs">
                              {event.attributes}
                            </span>
                          )}
                          {event.mftReference && (
                            <span className="bg-green-100 text-green-800 px-2 py-0.5 rounded-full text-xs">
                              MFT: {event.mftReference}
                            </span>
                          )}
                        </div>
                      </>
                    )}
                  </div>
                </div>
              </div>
            )
          })}
        </div>
      </div>
    </div>
  )
}

// Add this helper function at the top of the file
function FileVaultResidentPresenceChip({
  orgId,
  host,
  referenceNumber,
}: {
  orgId?: string | null;
  host?: string | null;
  referenceNumber?: string | null;
}) {
  const [hit, setHit] = useState<FileVaultResidentPresenceHit | null>(null);
  useEffect(() => {
    const orgNum = orgId != null && orgId !== "" ? Number(orgId) : NaN;
    const h = (host || "").trim();
    const ref = (referenceNumber || "").trim();
    if (!Number.isFinite(orgNum) || !h || !ref) {
      setHit(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const presence = await fetchFileVaultResidentPresence(orgNum, [
          { host: h, reference_number: ref },
        ]);
        if (cancelled) return;
        const value = Object.values(presence)[0];
        setHit(value?.available ? value : null);
      } catch {
        if (!cancelled) setHit(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [orgId, host, referenceNumber]);
  if (!hit || !orgId) return null;
  return <FileVaultResidentBadge orgId={orgId} hit={hit} />;
}

const formatFileSize = (bytes: number | string): string => {
  const size = typeof bytes === 'string' ? parseInt(bytes) : bytes;
  if (isNaN(size)) return 'Unknown size';

  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let unitIndex = 0;
  let convertedSize = size;

  while (convertedSize >= 1024 && unitIndex < units.length - 1) {
    convertedSize /= 1024;
    unitIndex++;
  }

  // Return original bytes with converted size in parentheses
  if (unitIndex === 0) {
    return `${size} bytes`;
  }
  return `${size} bytes (${convertedSize.toFixed(2)} ${units[unitIndex]})`;
};

export function SystemSidebar({
  selectedEvent,
  onClose,
  caseId,
  onRecordCommentChanged,
  queryLanguageMode,
  onAddFieldFilter,
  onAddHostnameFilter,
  onApplyTimeRange,
  onClearTimeRange,
  activeTimeRange,
  timeInputMinutes,
  onTimeInputMinutesChange,
  onOpenSession,
  hideCloseButton = false,
  inSheet = false,
  currentTag = null,
  onApplyTag,
}: SystemSidebarProps) {
  const params = useParams();
  const organizationId =
    typeof params?.id === "string"
      ? params.id
      : Array.isArray(params?.id)
        ? params.id[0]
        : undefined;
  const [keyPathCopied, setKeyPathCopied] = useState(false);
  const [dataCopied, setDataCopied] = useState(false);
  /** Portion of the sidebar column height used for comments (14–68%) when caseId is set. */
  const [commentsPct, setCommentsPct] = useState(20);
  const dragResizeRef = useRef(false);
  const splitContainerRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!dragResizeRef.current || !splitContainerRef.current) return;
      const rect = splitContainerRef.current.getBoundingClientRect();
      const y = e.clientY - rect.top;
      const comments = 100 - (y / rect.height) * 100;
      setCommentsPct(Math.min(68, Math.max(14, comments)));
    };
    const onUp = () => {
      dragResizeRef.current = false;
    };
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, []);

  if (!selectedEvent) return null;

  /** Normalized index (e.g. data streams) for tab content and field blocks */
  const recordType = resolveArtifactIndexForDetails(selectedEvent._index);
  const hasStructuredOverview =
    recordType === 'mft' ||
    recordType === 'usnjrnl' ||
    recordType === 'shellbags' ||
    recordType === 'lnk' ||
    recordType === 'registry' ||
    recordType === 'powershell' ||
    recordType === 'evtx' ||
    recordType === 'prefetch' ||
    recordType === 'defender' ||
    recordType === 'useraccesslogging' ||
    recordType === 'logfile' ||
    SIDEBAR_EXTENDED_ARTIFACTS.has(recordType);
  const showFieldFilters =
    queryLanguageMode === 'classic' && typeof onAddFieldFilter === 'function';
  const addFieldFilter = showFieldFilters ? onAddFieldFilter : undefined;
  const regSrc = selectedEvent._source as ArtifactSource;

  const handleKeyPathCopy = async () => {
    await navigator.clipboard.writeText(selectedEvent._source?.key_path || '');
    setKeyPathCopied(true);
    setTimeout(() => setKeyPathCopied(false), 2000);
  };

  const handleDataCopy = async () => {
    await navigator.clipboard.writeText(selectedEvent._source?.data || '');
    setDataCopied(true);
    setTimeout(() => setDataCopied(false), 2000);
  };

  return (
    <div className="flex h-full min-h-0 w-full flex-col">
    <SidebarProvider defaultOpen={true}>
      <Sidebar
        side="right"
        collapsible={inSheet || hideCloseButton ? "none" : "offcanvas"}
        className={cn(
          "flex h-full min-h-0 w-full min-w-0 flex-1 flex-col",
          inSheet || hideCloseButton ? "bg-background" : "border-l border-border"
        )}
        variant="sidebar"
      >
        <SidebarHeader className="border-b px-3 py-2 shrink-0 bg-background z-10">
          <div className="flex flex-wrap justify-between items-center gap-2">
            <h2 className="text-base font-semibold">Event Details</h2>
            <div className="flex items-center gap-1.5">
              {onApplyTag ? (
                <div className="flex items-center gap-1">
                  {([
                    ['m', 'M', 'border-rose-500/40 bg-rose-500/15 text-rose-300', 'Mark Malicious'],
                    ['s', 'S', 'border-amber-500/40 bg-amber-500/15 text-amber-300', 'Mark Suspicious'],
                    ['g', 'G', 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300', 'Mark Good'],
                  ] as const).map(([val, label, activeCls, title]) => (
                    <button
                      key={val}
                      type="button"
                      title={title}
                      onClick={() => onApplyTag(currentTag === val ? 'u' : val)}
                      className={cn(
                        "h-6 min-w-6 rounded border px-1.5 text-[11px] font-semibold transition-colors",
                        currentTag === val
                          ? activeCls
                          : "border-border bg-card text-muted-foreground hover:text-foreground"
                      )}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              ) : null}
              {!hideCloseButton ? (
                <Button
                  variant="ghost"
                  size="icon"
                  onClick={onClose}
                >
                  <X className="h-4 w-4" />
                </Button>
              ) : null}
            </div>
          </div>
        </SidebarHeader>
        <SidebarContent
          className={
            caseId != null
              ? 'flex min-h-0 flex-1 flex-col overflow-hidden p-0'
              : 'min-h-0 flex-1 overflow-y-auto overflow-x-hidden'
          }
        >
          <div
            ref={splitContainerRef}
            className="flex min-h-0 flex-1 flex-col"
          >
            <div
              style={
                caseId != null
                  ? { flex: `1 1 ${100 - commentsPct}%`, minHeight: 0 }
                  : { flex: "1 1 auto", minHeight: 0 }
              }
              className="flex min-h-0 flex-col overflow-hidden"
            >
              <SidebarGroup className="flex min-h-0 min-w-0 flex-1 flex-col">
                <SidebarGroupContent className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden">
              <Tabs
                defaultValue={hasStructuredOverview ? 'overview' : 'raw'}
                className="h-full"
              >
                {organizationId && selectedEvent._id && selectedEvent._index ? (
                  <DecodeStagesPanel
                    organizationId={organizationId}
                    index={selectedEvent._index}
                    docId={selectedEvent._id}
                  />
                ) : null}
                <TabsList className="w-full sticky top-0 bg-background z-10">
                  <TabsTrigger
                    value="overview"
                    className="flex-1 rounded-none border-b-2 border-transparent data-[state=active]:border-primary"
                  >
                    Overview
                  </TabsTrigger>
                  <TabsTrigger
                    value="raw"
                    className="flex-1 rounded-none border-b-2 border-transparent data-[state=active]:border-primary"
                  >
                    Raw Data
                  </TabsTrigger>
                </TabsList>

                {/* Overview: MFT / USN / Shellbags (includes reference timeline below fields) */}
                {(recordType === 'mft' || recordType === 'usnjrnl' || recordType === 'shellbags') && (
                  <TabsContent value="overview">
                    <div className="space-y-6 p-4">
                      {/* Overview Section */}
                      <div className="space-y-4">
                        <h3 className="text-lg font-semibold">
                          {recordType === 'mft' ? 'MFT Details' : 
                           recordType === 'usnjrnl' ? 'USN Journal Details' : 
                           'ShellBags Details'}
                        </h3>
                        <dl className="grid gap-4">
                          <EventDetailCommonFields
                            variant={recordType === 'mft' ? 'mft' : 'default'}
                            timestamp={selectedEvent._source?.['@timestamp']}
                            systemName={selectedEvent._source?.system_name}
                            queryLanguageMode={queryLanguageMode}
                            onAddHostnameFilter={onAddHostnameFilter}
                            onApplyTimeRange={onApplyTimeRange}
                            onClearTimeRange={onClearTimeRange}
                            activeTimeRange={activeTimeRange}
                            timeInputMinutes={timeInputMinutes}
                            onTimeInputMinutesChange={onTimeInputMinutesChange}
                          />

                          {/* Conditional fields based on record type */}
                          {recordType === 'mft' ? (
                            // MFT specific fields (OCSF: file.*, unmapped.reference_number; legacy fallbacks)
                            (() => {
                              const src = selectedEvent._source as Record<string, unknown> | undefined;
                              const file = src?.file as { path?: string; name?: string; type_id?: number; size?: number } | undefined;
                              const unmapped = src?.unmapped as {
                                reference_number?: string;
                                mft_reference?: string;
                                is_ads?: boolean;
                                has_ads?: boolean;
                                stream_name?: string;
                                stream_resident?: boolean;
                                parent_path?: string;
                                ads_names?: string[];
                                zone_id?: string;
                                host_url?: string;
                                referrer_url?: string;
                              } | undefined;
                              const fileSizeRaw = file?.size ?? src?.FileSize;
                              const fileSize =
                                typeof fileSizeRaw === 'number' || typeof fileSizeRaw === 'string'
                                  ? fileSizeRaw
                                  : undefined;
                              const isAds = !!unmapped?.is_ads;
                              const isDir = !isAds && (file?.type_id === 2 || src?.IsADirectory === 'true');
                              const filePath = file?.path ?? src?.FullPath;
                              const refNum = src?.reference_number ?? unmapped?.reference_number ?? unmapped?.mft_reference;
                              const adsNames = Array.isArray(unmapped?.ads_names)
                                ? unmapped.ads_names.map(String).filter(Boolean)
                                : [];
                              const zoneId = unmapped?.zone_id != null ? String(unmapped.zone_id) : '';
                              const hostUrl = unmapped?.host_url ? String(unmapped.host_url) : '';
                              const referrerUrl = unmapped?.referrer_url
                                ? String(unmapped.referrer_url)
                                : '';
                              return (
                            <>
                              {/* File Size and Type in same row */}
                              <div className="grid grid-cols-2 gap-4">
                                {fileSize != null && (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">File Size</dt>
                                    <dd className="text-gray-800 dark:text-gray-200">
                                      {formatFileSize(fileSize)}
                                    </dd>
                                  </div>
                                )}
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">Type</dt>
                                  <dd className="text-gray-800 dark:text-gray-200 flex items-center gap-2">
                                    {isAds ? (
                                      <>
                                        <FileText className="h-4 w-4 text-amber-600" />
                                        <span>Alternate data stream</span>
                                      </>
                                    ) : isDir ? (
                                      <>
                                        <Folder className="h-4 w-4 text-blue-500" />
                                        <span>Directory</span>
                                      </>
                                    ) : (
                                      <>
                                        <FileText className="h-4 w-4 text-gray-500" />
                                        <span>File</span>
                                      </>
                                    )}
                                  </dd>
                                </div>
                              </div>

                              {/* File Path */}
                              {filePath && (
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">File Path</dt>
                                  <dd className="text-gray-800 dark:text-gray-200 break-all">
                                    {String(filePath)}
                                  </dd>
                                </div>
                              )}

                              {/* MFT Reference (OCSF: top-level or unmapped.reference_number) */}
                              {refNum && (
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">MFT Reference</dt>
                                  <dd className="flex flex-wrap items-center gap-2 text-gray-800 dark:text-gray-200">
                                    <span>{String(refNum)}</span>
                                    <FileVaultResidentPresenceChip
                                      orgId={organizationId}
                                      host={
                                        typeof selectedEvent._source?.system_name ===
                                        "string"
                                          ? selectedEvent._source.system_name
                                          : null
                                      }
                                      referenceNumber={String(refNum)}
                                    />
                                  </dd>
                                </div>
                              )}

                              {/* Parent ADS summary */}
                              {!isAds && unmapped?.has_ads && (
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">
                                    Alternate data streams
                                  </dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    {adsNames.length > 0 ? (
                                      <div className="flex flex-wrap gap-1.5 mt-1">
                                        {adsNames.map((name) => (
                                          <span
                                            key={name}
                                            className="inline-flex items-center rounded bg-amber-100 px-1.5 py-0.5 text-xs text-amber-900"
                                          >
                                            {name}
                                          </span>
                                        ))}
                                      </div>
                                    ) : (
                                      <span>Yes</span>
                                    )}
                                  </dd>
                                </div>
                              )}

                              {/* ADS / MotW details */}
                              {isAds && (
                                <>
                                  {unmapped?.stream_name && (
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">
                                        Stream name
                                      </dt>
                                      <dd className="text-gray-800 dark:text-gray-200 font-mono break-all">
                                        {String(unmapped.stream_name)}
                                        {unmapped.stream_resident === false
                                          ? ' (non-resident)'
                                          : unmapped.stream_resident
                                            ? ' (resident)'
                                            : ''}
                                      </dd>
                                    </div>
                                  )}
                                  {unmapped?.parent_path && (
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">
                                        Parent path
                                      </dt>
                                      <dd className="text-gray-800 dark:text-gray-200 break-all">
                                        {String(unmapped.parent_path)}
                                      </dd>
                                    </div>
                                  )}
                                  {(zoneId || hostUrl || referrerUrl) && (
                                    <div className="rounded-md border border-rose-200 bg-rose-50/60 p-3 dark:border-rose-900 dark:bg-rose-950/30">
                                      <dt className="font-medium text-rose-800 dark:text-rose-200 mb-2">
                                        Mark of the Web
                                      </dt>
                                      <dd className="flex flex-col gap-2 text-sm text-gray-800 dark:text-gray-200">
                                        {zoneId && (
                                          <div>
                                            <span className="text-muted-foreground">ZoneId </span>
                                            <span className="font-mono">{zoneId}</span>
                                          </div>
                                        )}
                                        {hostUrl && (
                                          <div>
                                            <span className="text-muted-foreground">HostUrl </span>
                                            <span className="font-mono break-all">{hostUrl}</span>
                                          </div>
                                        )}
                                        {referrerUrl && (
                                          <div>
                                            <span className="text-muted-foreground">ReferrerUrl </span>
                                            <span className="font-mono break-all">{referrerUrl}</span>
                                          </div>
                                        )}
                                      </dd>
                                    </div>
                                  )}
                                </>
                              )}
                            </>
                              );
                            })()
                          ) : recordType === 'shellbags' ? (
                            // Shellbags specific fields
                            <>
                              {(() => {
                                const sbUser = shellbagsUsernameFromSource(
                                  (selectedEvent._source || {}) as ESTimelineHitSource
                                );
                                return sbUser ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      User
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200">
                                      <span className="inline-flex items-center gap-1.5 bg-sky-100 text-sky-800 px-2 py-0.5 rounded-full text-sm">
                                        <User className="h-3.5 w-3.5" />
                                        {sbUser}
                                      </span>
                                    </dd>
                                  </div>
                                ) : null;
                              })()}

                              {/* File Info */}
                              <div>
                                <dt className="font-medium text-gray-600 dark:text-gray-400">File/Folder Name</dt>
                                <dd className="text-gray-800 dark:text-gray-200 break-all">
                                  {selectedEvent._source?.file?.name || 'Unknown'}
                                </dd>
                              </div>

                              {/* File Path */}
                              {selectedEvent._source?.file?.path && (
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">File Path</dt>
                                  <dd className="text-gray-800 dark:text-gray-200 break-all">
                                    {selectedEvent._source?.file?.path}
                                  </dd>
                                </div>
                              )}

                              {/* Navigation Path */}
                              {selectedEvent._source?.unmapped?.navigation_path && (
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">Navigation Path</dt>
                                  <dd className="text-gray-800 dark:text-gray-200 break-all">
                                    {selectedEvent._source?.unmapped?.navigation_path}
                                  </dd>
                                </div>
                              )}

                              {/* Shell Type and MFT Reference */}
                              <div className="grid grid-cols-2 gap-4">
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">Shell Type</dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    <span className="bg-emerald-100 text-emerald-800 px-2 py-0.5 rounded-full text-sm">
                                      {selectedEvent._source?.unmapped?.shell_type || 'Unknown'}
                                    </span>
                                  </dd>
                                </div>
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">MFT Reference</dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    {selectedEvent._source?.unmapped?.mft_reference || 'N/A'}
                                  </dd>
                                </div>
                              </div>

                              {/* Additional Metadata */}
                              <div className="grid grid-cols-2 gap-4">
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">Explored</dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    {selectedEvent._source?.unmapped?.has_been_explored ? (
                                      <span className="bg-orange-100 text-orange-800 px-2 py-0.5 rounded-full text-sm">
                                        Yes
                                      </span>
                                    ) : (
                                      <span className="bg-gray-100 text-gray-800 px-2 py-0.5 rounded-full text-sm">
                                        No
                                      </span>
                                    )}
                                  </dd>
                                </div>
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">MRU Position</dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    {selectedEvent._source?.unmapped?.mru_position !== undefined && selectedEvent._source?.unmapped?.mru_position >= 0 ? (
                                      <span className="bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-sm">
                                        {selectedEvent._source?.unmapped?.mru_position}
                                      </span>
                                    ) : (
                                      <span className="text-gray-500">N/A</span>
                                    )}
                                  </dd>
                                </div>
                              </div>
                            </>
                          ) : (
                            // USN specific fields (OCSF: file.name, unmapped.reason, unmapped.mft*; legacy fallbacks)
                            <>
                              {(() => {
                                const src = selectedEvent._source as Record<string, unknown> | undefined;
                                const um = src?.unmapped as Record<string, unknown> | undefined;
                                const pathDisplay = usnPathDisplayFromSource(
                                  (src || {}) as ArtifactSource
                                );
                                return (
                                  <>
                                    {/* File Info / enriched path */}
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">
                                        {pathDisplay.showAsOfMftLabel ? 'Path' : 'Filename'}
                                      </dt>
                                      <dd className="text-gray-800 dark:text-gray-200 break-all font-mono flex flex-wrap items-center gap-2">
                                        <span>{pathDisplay.displayPath}</span>
                                        {pathDisplay.showStaleMarker ? (
                                          <span
                                            className="bg-amber-100 text-amber-900 dark:bg-amber-950/50 dark:text-amber-200 px-2 py-0.5 rounded text-xs font-medium"
                                            title={PATH_MAY_BE_STALE_LABEL}
                                            data-testid="usn-path-stale-marker"
                                          >
                                            {PATH_MAY_BE_STALE_LABEL}
                                          </span>
                                        ) : null}
                                      </dd>
                                      {pathDisplay.showAsOfMftLabel ? (
                                        <p
                                          className="text-xs text-muted-foreground mt-1"
                                          data-testid="usn-path-as-of-mft"
                                        >
                                          {PATH_AS_OF_MFT_LABEL}
                                        </p>
                                      ) : null}
                                    </div>

                                    {/* Change Info */}
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">Change Type</dt>
                                      <dd className="text-gray-800 dark:text-gray-200">
                                        <span className="bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-sm">
                                          {(um?.reason as string) ?? (src?.reason as string) ?? '—'}
                                        </span>
                                      </dd>
                                    </div>

                                    {/* MFT References */}
                                    <div className="grid grid-cols-2 gap-4">
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">MFT Entry</dt>
                                        <dd className="text-gray-800 dark:text-gray-200">
                                          {(() => {
                                            const entry = (um?.mftEntryNumber ?? src?.mftEntryNumber) as number | undefined;
                                            const seq = (um?.mftSeqNumber ?? src?.mftSeqNumber) as number | undefined;
                                            return entry != null && seq != null ? `${entry}-${seq}` : '—';
                                          })()}
                                        </dd>
                                      </div>
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">Parent MFT</dt>
                                        <dd className="text-gray-800 dark:text-gray-200">
                                          {(() => {
                                            const pEntry = (um?.pMftEntryNumber ?? src?.pMftEntryNumber) as number | undefined;
                                            const pSeq = (um?.pMftSeqNumber ?? src?.pMftSeqNumber) as number | undefined;
                                            return pEntry != null && pSeq != null ? `${pEntry}-${pSeq}` : '—';
                                          })()}
                                        </dd>
                                      </div>
                                    </div>
                                  </>
                                );
                              })()}
                            </>
                          )}
                        </dl>
                      </div>

                      {/* Divider */}
                      <div className="border-t border-gray-200 dark:border-gray-700" />

                      {/* Timeline Section - use MFTTimeline for MFT, USN, and Shellbags */}
                      <MFTTimeline
                        referenceNumber={
                          recordType === 'shellbags'
                            ? selectedEvent._source?.unmapped?.mft_reference || ''
                            : recordType === 'usnjrnl'
                              ? usnMftReferenceFromSource(
                                  (selectedEvent._source || {}) as ArtifactSource
                                )
                              : (((selectedEvent._source as Record<string, unknown>)?.reference_number ??
                                  (selectedEvent._source?.unmapped as Record<string, unknown>)
                                    ?.reference_number ??
                                  '') as string)
                        }
                        caseName={
                          typeof selectedEvent._source?.case_name === "string"
                            ? selectedEvent._source.case_name
                            : null
                        }
                        orgId={organizationId}
                        systemName={
                          typeof selectedEvent._source?.system_name === "string"
                            ? selectedEvent._source.system_name
                            : null
                        }
                      />
                    </div>
                  </TabsContent>
                )}

                {/* Registry */}
                {recordType === 'registry' && (
                  <TabsContent value="overview">
                    <div className="space-y-4 p-4">
                      <h3 className="text-lg font-semibold">Registry Details</h3>
                      <dl className="grid gap-4">
                        <EventDetailCommonFields
                          timestamp={selectedEvent._source?.['@timestamp']}
                          systemName={selectedEvent._source?.system_name}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />

                        {/* Registry Type Info */}
                        <FilterableSidebarField
                          label="Type"
                          showFilter={showFieldFilters}
                          filter={
                            addFieldFilter && registryTypeFilterValue(regSrc)
                              ? {
                                  esField: 'type',
                                  filterValue: registryTypeFilterValue(regSrc),
                                  chipLabel: 'Type',
                                  pillClassName:
                                    'bg-slate-100 text-slate-800 dark:bg-slate-800/60 dark:text-slate-100 text-xs',
                                  ariaLabel: `Filter type; row value: ${registryTypeFilterValue(regSrc)}`,
                                  onAddFieldFilter: addFieldFilter,
                                }
                              : undefined
                          }
                        >
                          <div className="flex items-center gap-2">
                            {selectedEvent._source?.type === 'key' ? (
                              <Folder className="h-4 w-4 text-blue-500" />
                            ) : (
                              <FileText className="h-4 w-4 text-purple-500" />
                            )}
                            <span>
                              {selectedEvent._source?.type === 'key'
                                ? 'Registry Key'
                                : 'Registry Value'}
                            </span>
                          </div>
                        </FilterableSidebarField>

                        {/* Key Path */}
                        <FilterableSidebarField
                          label="Key Path"
                          showFilter={showFieldFilters}
                          filter={
                            addFieldFilter
                              ? {
                                  esField: 'key_path',
                                  filterValue: registryKeyPathDisplay(regSrc),
                                  chipLabel: 'Key Path',
                                  pillClassName:
                                    'bg-slate-100 text-slate-800 dark:bg-slate-800/60 dark:text-slate-100 text-xs',
                                  ariaLabel: `Filter key_path; row value: ${registryKeyPathDisplay(regSrc)}`,
                                  onAddFieldFilter: addFieldFilter,
                                }
                              : undefined
                          }
                          actions={
                            <Button
                              variant="ghost"
                              size="sm"
                              className="h-6 w-6 p-0 hover:bg-gray-100 dark:hover:bg-gray-800"
                              onClick={handleKeyPathCopy}
                            >
                              {keyPathCopied ? (
                                <>
                                  <Check className="h-3 w-3 text-green-500" />
                                  <span className="sr-only">Copied!</span>
                                </>
                              ) : (
                                <>
                                  <Copy className="h-3 w-3" />
                                  <span className="sr-only">Copy key path</span>
                                </>
                              )}
                            </Button>
                          }
                        >
                          <span className="font-mono text-sm break-all">
                            {registryKeyPathDisplay(regSrc)}
                          </span>
                        </FilterableSidebarField>

                        {/* Value Name (if it's a value) */}
                        {selectedEvent._source?.type === 'value' && (
                          <FilterableSidebarField
                            label="Value Name"
                            showFilter={showFieldFilters}
                            filter={
                              addFieldFilter
                                ? {
                                    esField: 'value_name',
                                    filterValue: registryValueNameDisplay(regSrc),
                                    chipLabel: 'Value Name',
                                    pillClassName: 'bg-purple-100 text-purple-800 text-xs',
                                    ariaLabel: `Filter value_name; row value: ${registryValueNameDisplay(regSrc)}`,
                                    onAddFieldFilter: addFieldFilter,
                                  }
                                : undefined
                            }
                          >
                            <span className="bg-purple-100 text-purple-800 px-2 py-0.5 rounded-full text-sm">
                              {registryValueNameDisplay(regSrc)}
                            </span>
                          </FilterableSidebarField>
                        )}

                        {/* Deleted Status */}
                        {selectedEvent._source?.is_deleted && (
                          <FilterableSidebarField
                            label="Status"
                            showFilter={showFieldFilters}
                            filter={
                              addFieldFilter
                                ? {
                                    esField: 'is_deleted',
                                    filterValue: 'true',
                                    chipLabel: 'Deleted',
                                    pillClassName: 'bg-red-100 text-red-800 text-xs',
                                    ariaLabel: 'Filter deleted registry records',
                                    onAddFieldFilter: addFieldFilter,
                                  }
                                : undefined
                            }
                          >
                            <span className="bg-red-100 text-red-800 px-2 py-0.5 rounded-full text-sm">
                              Deleted Record
                            </span>
                          </FilterableSidebarField>
                        )}

                        {(() => {
                          const kp = String(regSrc.key_path ?? '').replace(/\//g, '\\');
                          const isFw =
                            /Services\\SharedAccess\\(?:Parameters|Defaults)\\FirewallPolicy\\FirewallRules$/i.test(
                              kp
                            );
                          if (!isFw || selectedEvent._source?.type !== 'value') return null;
                          const parsed = parseFirewallRuleDataFields(regSrc);
                          const action =
                            (typeof regSrc.fw_action === 'string' && regSrc.fw_action) ||
                            parsed.action;
                          const dir =
                            (typeof regSrc.fw_dir === 'string' && regSrc.fw_dir) || parsed.dir;
                          const name =
                            (typeof regSrc.fw_name === 'string' && regSrc.fw_name) || parsed.name;
                          const app =
                            (typeof regSrc.fw_app === 'string' && regSrc.fw_app) || parsed.app;
                          const protocol =
                            (typeof regSrc.fw_protocol === 'string' && regSrc.fw_protocol) ||
                            parsed.protocol;
                          if (!action && !dir && !name && !app) return null;
                          return (
                            <div>
                              <dt className="font-medium text-gray-600 dark:text-gray-400">
                                Firewall Rule
                              </dt>
                              <dd className="mt-2 flex flex-wrap gap-1.5">
                                {name && (
                                  <span className="bg-indigo-100 text-indigo-900 px-2 py-0.5 rounded-full text-xs">
                                    {name}
                                  </span>
                                )}
                                {action && (
                                  <span className="bg-emerald-100 text-emerald-900 px-2 py-0.5 rounded-full text-xs">
                                    {action}
                                  </span>
                                )}
                                {dir && (
                                  <span className="bg-sky-100 text-sky-900 px-2 py-0.5 rounded-full text-xs">
                                    {dir}
                                  </span>
                                )}
                                {protocol && (
                                  <span className="bg-slate-100 text-slate-800 px-2 py-0.5 rounded-full text-xs">
                                    {protocol}
                                  </span>
                                )}
                                {app && (
                                  <span
                                    className="bg-violet-100 text-violet-900 px-2 py-0.5 rounded-full text-xs max-w-full truncate"
                                    title={app}
                                  >
                                    {app}
                                  </span>
                                )}
                              </dd>
                            </div>
                          );
                        })()}

                        {/* Data field if it exists */}
                        {selectedEvent._source?.data && (
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Data</dt>
                            <dd className="mt-2">
                              <div className="relative">
                                {/* Warning badge */}
                                <div className="absolute -top-3 right-0 z-10">
                                  <span className="bg-yellow-100 text-yellow-800 text-xs px-2 py-0.5 rounded-full">
                                    Contains raw data
                                  </span>
                                </div>
                                
                                {/* Code block with copy button */}
                                <div className="relative mt-2 rounded-md bg-gray-50 dark:bg-gray-800">
                                  {/* Data copy button */}
                                  <Button 
                                    variant="ghost" 
                                    size="sm"
                                    className="absolute top-3 right-3 h-8 w-8 p-0 hover:bg-gray-200 dark:hover:bg-gray-700"
                                    onClick={handleDataCopy}
                                  >
                                    {dataCopied ? (
                                      <>
                                        <Check className="h-4 w-4 text-green-500" />
                                        <span className="sr-only">Copied!</span>
                                      </>
                                    ) : (
                                      <>
                                        <Copy className="h-4 w-4" />
                                        <span className="sr-only">Copy data</span>
                                      </>
                                    )}
                                  </Button>
                                  
                                  <pre 
                                    className="p-6 pr-12 text-sm overflow-x-auto font-mono"
                                    style={{ 
                                      whiteSpace: 'pre-wrap', 
                                      wordBreak: 'break-all',
                                      maxHeight: '400px',
                                      overflowY: 'auto'
                                    }}
                                  >
                                    {selectedEvent._source?.data}
                                  </pre>
                                </div>

                                <p className="mt-2 text-xs text-gray-500">
                                  ⚠️ This data is displayed as plain text for security. Always be cautious when copying registry data.
                                </p>
                              </div>
                            </dd>
                          </div>
                        )}
                      </dl>
                    </div>
                  </TabsContent>
                )}

                {/* PowerShell Console History Overview Tab */}
                {recordType === 'powershell' && (
                  <TabsContent value="overview">
                    <div className="space-y-4 p-4">
                      <h3 className="text-lg font-semibold">PowerShell Console History</h3>
                      <dl className="grid gap-4">
                        <EventDetailCommonFields
                          timestamp={selectedEvent._source?.['@timestamp']}
                          executionTimeUnknown={
                            selectedEvent._source?.unmapped?.execution_time_unknown === true
                          }
                          systemName={selectedEvent._source?.system_name}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />

                        {/* User Information */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">User</dt>
                          <dd className="text-gray-800 dark:text-gray-200 flex items-center gap-2">
                            {selectedEvent._source?.user?.name || 'Unknown User'}
                          </dd>
                        </div>

                        {/* Command Details */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">Command</dt>
                          <dd className="text-gray-800 dark:text-gray-200 bg-muted p-3 rounded-md font-mono text-sm break-all">
                            {selectedEvent._source?.process?.command_line || 'No command line'}
                          </dd>
                        </div>

                        {/* File Information */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">Source File</dt>
                          <dd className="text-gray-800 dark:text-gray-200 text-sm">
                            <div className="flex flex-col gap-1">
                              <span className="font-medium">{selectedEvent._source?.file?.name}</span>
                              <span className="text-muted-foreground break-all">
                                {selectedEvent._source?.file?.path}
                              </span>
                            </div>
                          </dd>
                        </div>
                      </dl>
                    </div>
                  </TabsContent>
                )}

                {/* EVTX Overview Tab (OCSF: unmapped + raw_evtx_event; legacy: top-level Event) */}
                {recordType === 'evtx' && (
                  <TabsContent value="overview">
                    {(() => {
                      const src = selectedEvent._source as Record<string, unknown> | undefined;
                      if (!src) {
                        return (
                          <div className="p-4 text-sm text-muted-foreground">No source data.</div>
                        );
                      }
                      const evId = getEvtxEventId(src);
                      const channel = getEvtxChannel(src);
                      const computer = getEvtxComputer(src);
                      const logonId = getEvtxLogonId(src);
                      const sessionSystemName =
                        typeof src.system_name === 'string' && src.system_name.trim()
                          ? src.system_name.trim()
                          : '';
                      const actorUser = (src.actor as {
                        user?: { name?: unknown; uid?: unknown; domain?: unknown };
                      } | undefined)?.user;
                      const sessionIdentityName =
                        typeof actorUser?.name === 'string' && actorUser.name.trim()
                          ? actorUser.name.trim()
                          : null;
                      const sessionIdentitySid =
                        typeof actorUser?.uid === 'string' && actorUser.uid.trim()
                          ? actorUser.uid.trim()
                          : null;
                      const sessionIdentityDomain =
                        typeof actorUser?.domain === 'string' && actorUser.domain.trim()
                          ? actorUser.domain.trim()
                          : null;
                      const eventDataObj = getEvtxEventDataObject(src);
                      const dataBlock = formatEvtxEventDataForDisplay(eventDataObj);
                      const rdpClientOutbound = isRdpClientOutboundEvent(src);
                      const rdpInbound1149 = isRdpInbound1149(src);
                      const rdpClientSummary = rdpClientOutbound
                        ? summarizeRdpClientEvtx(src)
                        : null;
                      const rdpInboundSummary = rdpInbound1149
                        ? summarizeRdpInbound1149(src)
                        : null;
                      const rdpFrom = rdpClientOutbound
                        ? formatEvtxEndpointLabel(
                            src.src_endpoint as
                              | { ip?: string; hostname?: string; name?: string }
                              | undefined
                          ) || computer
                        : rdpInbound1149
                          ? formatEvtxEndpointLabel(
                              src.src_endpoint as
                                | { ip?: string; hostname?: string; name?: string }
                                | undefined
                            )
                          : null;
                      const rdpTo = rdpClientOutbound
                        ? getRdpClientServerTarget(src)
                        : rdpInbound1149
                          ? formatEvtxEndpointLabel(
                              src.dst_endpoint as
                                | { ip?: string; hostname?: string; name?: string }
                                | undefined
                            ) || computer
                          : null;
                      const rdpUser =
                        rdpInbound1149 && actorUser
                          ? (() => {
                              const un =
                                typeof actorUser.name === 'string'
                                  ? actorUser.name.trim()
                                  : '';
                              const dn =
                                typeof actorUser.domain === 'string'
                                  ? actorUser.domain.trim()
                                  : '';
                              if (un && dn) return `${dn}\\${un}`;
                              return un || null;
                            })()
                          : null;
                      const psHostApplication =
                        isWindowsPowerShellChannel(channel) &&
                        evId != null &&
                        (evId === 400 || evId === 403 || evId === 600)
                          ? parsePowerShellHostApplication(eventDataObj)
                          : '';
                      const defEd = eventDataObj as Record<string, string | undefined> | undefined;
                      const showDefender =
                        isDefenderOperationalChannel(channel) &&
                        evId != null &&
                        (evId === 1116 || evId === 1117);

                      return (
                        <div className="space-y-4 p-4">
                          <h3 className="text-lg font-semibold">EVTX Details</h3>
                          <dl className="grid gap-4">
                            <EventDetailCommonFields
                              timestamp={String(src['@timestamp'] ?? '') || undefined}
                              systemName={src.system_name as string | undefined}
                              queryLanguageMode={queryLanguageMode}
                              onAddHostnameFilter={onAddHostnameFilter}
                              onApplyTimeRange={onApplyTimeRange}
                              onClearTimeRange={onClearTimeRange}
                              activeTimeRange={activeTimeRange}
                              timeInputMinutes={timeInputMinutes}
                              onTimeInputMinutesChange={onTimeInputMinutesChange}
                            />

                            <div className="grid grid-cols-2 gap-4">
                              <FilterableSidebarField
                                label="Event ID"
                                showFilter={showFieldFilters}
                                filter={
                                  addFieldFilter && evId != null
                                    ? {
                                        esField: 'metadata.event_code',
                                        filterValue: String(evId),
                                        chipLabel: 'Event ID',
                                        pillClassName:
                                          'bg-purple-100 text-purple-900 dark:bg-purple-900/50 dark:text-purple-100 text-xs',
                                        ariaLabel: `Filter Event ID; row value: ${String(evId)}`,
                                        onAddFieldFilter: addFieldFilter,
                                      }
                                    : undefined
                                }
                              >
                                <span className="font-mono text-sm">
                                  {evId != null ? String(evId) : 'Unknown'}
                                </span>
                              </FilterableSidebarField>

                              <FilterableSidebarField
                                label="Channel"
                                showFilter={showFieldFilters}
                                filter={
                                  addFieldFilter &&
                                  channel != null &&
                                  channel.trim() !== ''
                                    ? {
                                        esField: 'metadata.log_name',
                                        filterValue: channel.trim(),
                                        chipLabel: 'Channel',
                                        pillClassName:
                                          'bg-violet-100 text-violet-900 dark:bg-violet-900/45 dark:text-violet-100 text-xs',
                                        ariaLabel: `Filter channel; row value: ${channel.trim()}`,
                                        onAddFieldFilter: addFieldFilter,
                                      }
                                    : undefined
                                }
                              >
                                <span className="text-sm break-all">
                                  {channel ?? 'Unknown Channel'}
                                </span>
                              </FilterableSidebarField>

                              {((src.unmapped as Record<string, unknown> | undefined)
                                ?.evtx_recovered === true) && (
                                <div className="col-span-2">
                                  <FilterableSidebarField
                                    label="Status"
                                    showFilter={showFieldFilters}
                                    filter={
                                      addFieldFilter
                                        ? {
                                            esField: 'unmapped.evtx_recovered',
                                            filterValue: 'true',
                                            chipLabel: 'Recovered (Slack)',
                                            pillClassName:
                                              'bg-amber-100 text-amber-900 dark:bg-amber-900/45 dark:text-amber-100 text-xs',
                                            ariaLabel:
                                              'Filter EVTX events recovered from chunk slack space',
                                            onAddFieldFilter: addFieldFilter,
                                          }
                                        : undefined
                                    }
                                  >
                                    <span className="bg-amber-100 text-amber-900 dark:bg-amber-900/45 dark:text-amber-100 px-2 py-0.5 rounded-full text-sm">
                                      Recovered (Slack)
                                    </span>
                                  </FilterableSidebarField>
                                </div>
                              )}

                              <div className="col-span-2">
                                <dt className="font-medium text-gray-600 dark:text-gray-400">
                                  Computer
                                </dt>
                                <dd className="text-gray-800 dark:text-gray-200 break-all">
                                  {computer ?? 'Unknown Computer'}
                                </dd>
                              </div>

                              {logonId && !rdpClientOutbound && !rdpInbound1149 ? (
                                <div className="col-span-2">
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">
                                    Session
                                  </dt>
                                  <dd className="text-gray-800 dark:text-gray-200">
                                    {onOpenSession && sessionSystemName ? (
                                      <button
                                        type="button"
                                        className="font-mono text-sm text-primary underline-offset-2 hover:underline"
                                        onClick={() =>
                                          onOpenSession({
                                            systemName: sessionSystemName,
                                            logonId,
                                            identityDisplayName: sessionIdentityName,
                                            identitySid: sessionIdentitySid,
                                            identityDomain: sessionIdentityDomain,
                                          })
                                        }
                                      >
                                        {logonId}
                                      </button>
                                    ) : (
                                      <span className="font-mono text-sm">{logonId}</span>
                                    )}
                                  </dd>
                                </div>
                              ) : null}
                            </div>

                            {rdpClientOutbound ? (
                              <div className="space-y-3 border-t border-border pt-3">
                                <p className="text-sm font-medium text-foreground">
                                  Outbound RDP
                                </p>
                                <dl className="grid gap-3 text-sm">
                                  {rdpClientSummary ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        Summary
                                      </dt>
                                      <dd className="mt-1 text-gray-800 dark:text-gray-200 break-all">
                                        {rdpClientSummary}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {rdpFrom ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        From (this host)
                                      </dt>
                                      <dd className="mt-1 font-mono text-gray-800 dark:text-gray-200 break-all">
                                        {rdpFrom}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {rdpTo ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        To (RDP server)
                                      </dt>
                                      <dd className="mt-1 font-mono text-gray-800 dark:text-gray-200 break-all">
                                        {rdpTo}
                                      </dd>
                                    </div>
                                  ) : null}
                                </dl>
                              </div>
                            ) : null}

                            {rdpInbound1149 ? (
                              <div className="space-y-3 border-t border-border pt-3">
                                <p className="text-sm font-medium text-foreground">
                                  Inbound RDP
                                </p>
                                <dl className="grid gap-3 text-sm">
                                  {rdpInboundSummary ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        Summary
                                      </dt>
                                      <dd className="mt-1 text-gray-800 dark:text-gray-200 break-all">
                                        {rdpInboundSummary}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {rdpFrom ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        From (client)
                                      </dt>
                                      <dd className="mt-1 font-mono text-gray-800 dark:text-gray-200 break-all">
                                        {rdpFrom}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {rdpTo ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        To (this host)
                                      </dt>
                                      <dd className="mt-1 font-mono text-gray-800 dark:text-gray-200 break-all">
                                        {rdpTo}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {rdpUser ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">
                                        User
                                      </dt>
                                      <dd className="mt-1 font-mono text-gray-800 dark:text-gray-200 break-all">
                                        {rdpUser}
                                      </dd>
                                    </div>
                                  ) : null}
                                </dl>
                              </div>
                            ) : null}

                            {psHostApplication ? (
                              <div>
                                <dt className="font-medium text-gray-600 dark:text-gray-400">Host application</dt>
                                <dd className="mt-1 rounded-md bg-muted p-3 font-mono text-sm text-gray-800 dark:text-gray-200 break-all whitespace-pre-wrap">
                                  {psHostApplication}
                                </dd>
                              </div>
                            ) : null}

                            {showDefender && defEd ? (
                              <div className="space-y-3 border-t border-border pt-3">
                                <p className="text-sm font-medium text-foreground">Windows Defender</p>
                                <dl className="grid gap-2 text-sm">
                                  {defEd['Threat Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Threat</dt>
                                      <dd className="break-all">{defEd['Threat Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Category Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Category</dt>
                                      <dd>{defEd['Category Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Severity Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Severity</dt>
                                      <dd>{defEd['Severity Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Process Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Process</dt>
                                      <dd className="break-all">{defEd['Process Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Detection User'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Detection user</dt>
                                      <dd>{defEd['Detection User']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Path'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Path</dt>
                                      <dd className="break-all">
                                        {String(defEd['Path']).replace(/^file:_/i, '')}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {defEd['Source Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Source</dt>
                                      <dd>{defEd['Source Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Action Name'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Action</dt>
                                      <dd>{defEd['Action Name']}</dd>
                                    </div>
                                  ) : null}
                                  {defEd['Status Code'] ? (
                                    <div>
                                      <dt className="text-gray-600 dark:text-gray-400">Status</dt>
                                      <dd>{defEd['Status Code']}</dd>
                                    </div>
                                  ) : null}
                                </dl>
                              </div>
                            ) : null}

                            {(() => {
                              const rec = (selectedEvent._source || {}) as Record<string, unknown>;
                              const proc = (rec.process as Record<string, unknown> | undefined) ?? {};
                              const procFile = (proc.file as Record<string, unknown> | undefined) ?? {};
                              const parentProc = (proc.parent_process as Record<string, unknown> | undefined) ?? {};
                              const cmdLine = String(proc.cmd_line ?? proc.command_line ?? '').trim();
                              const fileObj = (rec.file as Record<string, unknown> | undefined) ?? {};
                              const regKey = (rec.reg_key as Record<string, unknown> | undefined) ?? {};
                              const regVal = (rec.reg_value as Record<string, unknown> | undefined) ?? {};
                              const queryObj = (rec.query as Record<string, unknown> | undefined) ?? {};
                              const dstEp = (rec.dst_endpoint as Record<string, unknown> | undefined) ?? {};
                              const hasProc = Boolean(proc.name || procFile.path || cmdLine || proc.pid);
                              const hasNet = Boolean(dstEp.ip || dstEp.hostname);
                              const hasReg = Boolean(regKey.path || regVal.path);
                              const hasDns = Boolean(queryObj.hostname);
                              const hasFile = Boolean(fileObj.path || fileObj.name);
                              if (!hasProc && !hasNet && !hasReg && !hasDns && !hasFile) return null;
                              return (
                                <div className="rounded-md border border-border bg-muted/20 p-3 space-y-2 text-xs">
                                  <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                                    OCSF Activity Details
                                  </div>
                                  {hasProc ? (
                                    <dl className="space-y-1.5">
                                      {proc.name ? <div><dt className="text-muted-foreground">Process</dt><dd className="font-mono text-foreground">{String(proc.name)}{proc.pid != null ? ` (PID ${String(proc.pid)})` : ''}</dd></div> : null}
                                      {procFile.path ? <div><dt className="text-muted-foreground">Image Path</dt><dd className="font-mono break-all text-foreground">{String(procFile.path)}</dd></div> : null}
                                      {parentProc.name || parentProc.pid ? <div><dt className="text-muted-foreground">Parent Process</dt><dd className="font-mono text-foreground">{String(parentProc.name || '—')}{parentProc.pid != null ? ` (PID ${String(parentProc.pid)})` : ''}</dd></div> : null}
                                      {cmdLine ? <div><dt className="text-muted-foreground">Command Line</dt><dd className="font-mono break-all rounded bg-muted/40 p-1.5 text-[11px] text-foreground">{cmdLine}</dd></div> : null}
                                    </dl>
                                  ) : null}
                                  {hasNet ? (
                                    <div className="font-mono text-foreground">
                                      <span className="text-muted-foreground">Destination: </span>
                                      {String(dstEp.ip || dstEp.hostname)}{dstEp.port != null ? `:${String(dstEp.port)}` : ''}
                                    </div>
                                  ) : null}
                                  {hasDns ? (
                                    <div className="font-mono text-foreground break-all">
                                      <span className="text-muted-foreground">DNS Query: </span>
                                      {String(queryObj.hostname)}
                                    </div>
                                  ) : null}
                                  {hasFile ? (
                                    <div className="font-mono text-foreground break-all">
                                      <span className="text-muted-foreground">File: </span>
                                      {String(fileObj.path || fileObj.name)}
                                    </div>
                                  ) : null}
                                  {hasReg ? (
                                    <div className="space-y-1 font-mono text-foreground break-all">
                                      <div><span className="text-muted-foreground">Registry: </span>{String(regVal.path || regKey.path)}</div>
                                      {regVal.data ? <div className="text-[11px] text-muted-foreground">Data: {String(regVal.data)}</div> : null}
                                    </div>
                                  ) : null}
                                </div>
                              );
                            })()}

                            {dataBlock && !rdpClientOutbound && !rdpInbound1149 ? (
                              <div>
                                <dt className="font-medium text-gray-600 dark:text-gray-400">Event data</dt>
                                <dd className="mt-2">
                                  <div className="relative rounded-md bg-gray-50 dark:bg-gray-800">
                                    <pre
                                      className="p-6 text-sm overflow-x-auto font-mono text-gray-800 dark:text-gray-200"
                                      style={{
                                        whiteSpace: 'pre-wrap',
                                        wordBreak: 'break-all',
                                        maxHeight: '400px',
                                        overflowY: 'auto',
                                      }}
                                    >
                                      {dataBlock}
                                    </pre>
                                  </div>
                                </dd>
                              </div>
                            ) : null}
                          </dl>
                        </div>
                      );
                    })()}
                  </TabsContent>
                )}

                {/* Extended DFIR Overviews: amcache, shimcache, srum, jumplist, browser_activity, activities_cache, mpenginedb, memory, iis, useraccesslogging */}
                {SIDEBAR_EXTENDED_ARTIFACTS.has(recordType) && (
                  <TabsContent value="overview" className="mt-0">
                    <div className="space-y-3">
                      <div className="px-3 pt-3">
                        <EventDetailCommonFields
                          timestamp={selectedEvent._source?.['@timestamp']}
                          systemName={selectedEvent._source?.system_name}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />
                      </div>
                      <ArtifactSidebarOverview
                        recordType={recordType}
                        source={(selectedEvent._source || {}) as Record<string, unknown>}
                      />
                    </div>
                  </TabsContent>
                )}

                {/* Windows Defender (MP log) Overview Tab */}
                {recordType === 'defender' && (
                  <TabsContent value="overview">
                    <div className="space-y-4 p-4">
                      <h3 className="text-lg font-semibold">Windows Defender</h3>
                      <dl className="grid gap-4">
                        <EventDetailCommonFields
                          timestamp={selectedEvent._source?.['@timestamp']}
                          systemName={selectedEvent._source?.system_name}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">
                            Event details
                          </dt>
                          <dd className="mt-2 space-y-3">
                            <FilterableArtifactChipsRow
                              index="defender"
                              source={regSrc}
                              showFilter={showFieldFilters}
                              onAddFilter={(field, op, value) =>
                                addFieldFilter?.(field, op, value)
                              }
                            />
                            <div className="text-sm text-gray-800 dark:text-gray-200 [&_svg]:shrink-0">
                              {formatters
                                .getFormatter('defender')
                                .format(regSrc as FormatterArtifactSource)}
                            </div>
                          </dd>
                        </div>
                      </dl>
                    </div>
                  </TabsContent>
                )}

                {/* User Access Logging (UAL) Overview Tab */}
                {recordType === 'useraccesslogging' && (
                  <TabsContent value="overview">
                    <div className="space-y-4 p-4">
                      <h3 className="text-lg font-semibold">User Access Logging</h3>
                      <dl className="grid gap-4">
                        <EventDetailCommonFields
                          timestamp={selectedEvent._source?.['@timestamp']}
                          systemName={selectedEvent._source?.system_name}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">
                            Event details
                          </dt>
                          <dd className="mt-2 text-sm text-gray-800 dark:text-gray-200 [&_svg]:shrink-0">
                            {formatters
                              .getFormatter('useraccesslogging')
                              .format(regSrc as FormatterArtifactSource)}
                          </dd>
                        </div>
                      </dl>
                    </div>
                  </TabsContent>
                )}

                {/* LNK Overview */}
                {recordType === 'lnk' && (
                  <TabsContent value="overview">
                    <div className="space-y-6 p-4">
                      <div className="space-y-4">
                        <h3 className="text-lg font-semibold">LNK Details</h3>
                        <dl className="grid gap-4">
                          {(() => {
                            const src = selectedEvent._source as Record<string, unknown> | undefined;
                            const file = src?.file as
                              | {
                                  name?: string;
                                  path?: string;
                                  size?: number;
                                  created_time?: number | string;
                                  modified_time?: number | string;
                                  accessed_time?: number | string;
                                }
                              | undefined;
                            const um = src?.unmapped as Record<string, unknown> | undefined;
                            const lnkName =
                              lnkShortcutBasename(um?.source_path) ||
                              String(file?.name || 'shortcut.lnk');
                            const sourcePath =
                              um?.source_path != null
                                ? decodePercentEncodedPath(String(um.source_path))
                                : '';
                            const targetPath = file?.path != null ? String(file.path) : '';
                            const targetName = file?.name != null ? String(file.name) : '';
                            const arguments_ =
                              um?.arguments != null ? String(um.arguments) : '';
                            const workingDir =
                              um?.working_directory != null
                                ? String(um.working_directory)
                                : '';
                            const relativePath =
                              um?.relative_path != null ? String(um.relative_path) : '';
                            const mftRef =
                              um?.mft_reference != null ? String(um.mft_reference) : '';
                            const sourceMftRef =
                              um?.source_mft_reference != null
                                ? String(um.source_mft_reference)
                                : '';
                            const volumeLabel =
                              um?.volume_label != null ? String(um.volume_label) : '';
                            const volumeSerial =
                              um?.volume_serial != null ? String(um.volume_serial) : '';
                            const networkShare =
                              um?.network_share_name != null
                                ? String(um.network_share_name)
                                : '';
                            const navigationPath =
                              um?.navigation_path != null
                                ? String(um.navigation_path)
                                : '';
                            const shellType =
                              um?.shell_type != null ? String(um.shell_type) : '';
                            const trackerHost =
                              um?.tracker_machine_id != null
                                ? String(um.tracker_machine_id)
                                : '';
                            const formatLnkTime = (v: unknown): string => {
                              if (v == null || v === '') return '';
                              if (typeof v === 'number') {
                                return formatUTCTimestamp(new Date(v).toISOString()) || String(v);
                              }
                              return formatUTCTimestamp(String(v)) || String(v);
                            };
                            return (
                              <>
                                <EventDetailCommonFields
                                  timestamp={src?.['@timestamp'] as string | undefined}
                                  systemName={src?.system_name as string | undefined}
                                  queryLanguageMode={queryLanguageMode}
                                  onAddHostnameFilter={onAddHostnameFilter}
                                  onApplyTimeRange={onApplyTimeRange}
                                  onClearTimeRange={onClearTimeRange}
                                  activeTimeRange={activeTimeRange}
                                  timeInputMinutes={timeInputMinutes}
                                  onTimeInputMinutesChange={onTimeInputMinutesChange}
                                />

                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">
                                    Shortcut
                                  </dt>
                                  <dd className="text-gray-800 dark:text-gray-200 flex flex-wrap items-center gap-2">
                                    <Link2 className="h-4 w-4 shrink-0 text-sky-500" />
                                    <span className="font-medium break-all">{lnkName}</span>
                                    {um?.recovered_from_mft_resident ? (
                                      <span className="bg-amber-100 text-amber-900 px-2 py-0.5 rounded-full text-xs">
                                        Recovered
                                      </span>
                                    ) : null}
                                    {um?.is_deleted === true ||
                                    String(um?.IsDeleted ?? '').toLowerCase() ===
                                      'true' ? (
                                      <span className="bg-red-100 text-red-800 px-2 py-0.5 rounded-full text-xs">
                                        Deleted MFT
                                      </span>
                                    ) : null}
                                  </dd>
                                </div>

                                {sourcePath ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      LNK path
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm break-all">
                                      {sourcePath}
                                    </dd>
                                  </div>
                                ) : null}

                                {targetPath || targetName ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Target
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm break-all">
                                      {targetPath || targetName}
                                    </dd>
                                  </div>
                                ) : null}

                                {workingDir ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Working directory
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm break-all">
                                      {workingDir}
                                    </dd>
                                  </div>
                                ) : null}

                                {arguments_ ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Arguments
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm break-all">
                                      {arguments_}
                                    </dd>
                                  </div>
                                ) : null}

                                {relativePath ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Relative path
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm break-all">
                                      {relativePath}
                                    </dd>
                                  </div>
                                ) : null}

                                <div className="grid grid-cols-2 gap-4">
                                  {file?.size != null ? (
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">
                                        Target size
                                      </dt>
                                      <dd className="text-gray-800 dark:text-gray-200">
                                        {formatFileSize(file.size)}
                                      </dd>
                                    </div>
                                  ) : null}
                                  {shellType ? (
                                    <div>
                                      <dt className="font-medium text-gray-600 dark:text-gray-400">
                                        Shell type
                                      </dt>
                                      <dd>
                                        <span className="bg-sky-100 text-sky-800 px-2 py-0.5 rounded-full text-sm">
                                          {shellType}
                                        </span>
                                      </dd>
                                    </div>
                                  ) : null}
                                </div>

                                {(mftRef && mftRef !== '0-0') ||
                                (sourceMftRef && sourceMftRef !== '0-0') ? (
                                  <div className="grid grid-cols-2 gap-4">
                                    {mftRef && mftRef !== '0-0' ? (
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">
                                          Target MFT
                                        </dt>
                                        <dd className="text-gray-800 dark:text-gray-200">
                                          {mftRef}
                                        </dd>
                                      </div>
                                    ) : null}
                                    {sourceMftRef && sourceMftRef !== '0-0' ? (
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">
                                          LNK MFT
                                        </dt>
                                        <dd className="text-gray-800 dark:text-gray-200">
                                          {sourceMftRef}
                                        </dd>
                                      </div>
                                    ) : null}
                                  </div>
                                ) : null}

                                {volumeLabel || volumeSerial || networkShare ? (
                                  <div className="grid grid-cols-2 gap-4">
                                    {volumeLabel || volumeSerial ? (
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">
                                          Volume
                                        </dt>
                                        <dd className="text-gray-800 dark:text-gray-200 text-sm">
                                          {[volumeLabel, volumeSerial]
                                            .filter(Boolean)
                                            .join(' · ')}
                                        </dd>
                                      </div>
                                    ) : null}
                                    {networkShare ? (
                                      <div>
                                        <dt className="font-medium text-gray-600 dark:text-gray-400">
                                          Network share
                                        </dt>
                                        <dd className="text-gray-800 dark:text-gray-200 text-sm break-all">
                                          {networkShare}
                                        </dd>
                                      </div>
                                    ) : null}
                                  </div>
                                ) : null}

                                {navigationPath ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Navigation path
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 text-sm break-all">
                                      {navigationPath}
                                    </dd>
                                  </div>
                                ) : null}

                                {trackerHost ? (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Tracker machine
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200">
                                      <span className="bg-slate-100 text-slate-800 px-2 py-0.5 rounded-full text-sm">
                                        {trackerHost}
                                      </span>
                                    </dd>
                                  </div>
                                ) : null}

                                {(file?.created_time != null ||
                                  file?.modified_time != null ||
                                  file?.accessed_time != null) && (
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400 mb-2">
                                      Target MAC (header)
                                    </dt>
                                    <dd className="grid gap-2 text-sm">
                                      {file?.created_time != null ? (
                                        <div className="flex items-center gap-2">
                                          <FilePlus2 className="h-4 w-4 text-green-500" />
                                          <span>{formatLnkTime(file.created_time)}</span>
                                        </div>
                                      ) : null}
                                      {file?.modified_time != null ? (
                                        <div className="flex items-center gap-2">
                                          <FileEdit className="h-4 w-4 text-amber-500" />
                                          <span>{formatLnkTime(file.modified_time)}</span>
                                        </div>
                                      ) : null}
                                      {file?.accessed_time != null ? (
                                        <div className="flex items-center gap-2">
                                          <FileSearch className="h-4 w-4 text-blue-500" />
                                          <span>{formatLnkTime(file.accessed_time)}</span>
                                        </div>
                                      ) : null}
                                    </dd>
                                  </div>
                                )}

                                <FilterableArtifactChipsRow
                                  index="lnk"
                                  source={(src || {}) as ArtifactSource}
                                  showFilter={showFieldFilters}
                                  onAddFilter={(field, op, value) =>
                                    addFieldFilter?.(field, op, value)
                                  }
                                />
                              </>
                            );
                          })()}
                        </dl>
                      </div>

                      {(() => {
                        const um = (selectedEvent._source as Record<string, unknown> | undefined)
                          ?.unmapped as Record<string, unknown> | undefined;
                        const targetMft =
                          um?.mft_reference != null ? String(um.mft_reference) : '';
                        const sourceMft =
                          um?.source_mft_reference != null
                            ? String(um.source_mft_reference)
                            : '';
                        const mftRef =
                          targetMft && targetMft !== '0-0'
                            ? targetMft
                            : sourceMft && sourceMft !== '0-0'
                              ? sourceMft
                              : '';
                        const seedLnkHit: ESTimelineHit = {
                          _index: String(selectedEvent._index || 'lnk'),
                          _source: (selectedEvent._source || {}) as ESTimelineHitSource,
                        };
                        return (
                          <>
                            <div className="border-t border-gray-200 dark:border-gray-700" />
                            <MFTTimeline
                              referenceNumber={mftRef}
                              caseName={
                                typeof selectedEvent._source?.case_name === 'string'
                                  ? selectedEvent._source.case_name
                                  : null
                              }
                              orgId={organizationId}
                              systemName={
                                typeof selectedEvent._source?.system_name === 'string'
                                  ? selectedEvent._source.system_name
                                  : null
                              }
                              seedLnkHit={seedLnkHit}
                            />
                          </>
                        );
                      })()}
                    </div>
                  </TabsContent>
                )}

                {recordType === 'logfile' && (
                  <TabsContent value="overview">
                    <div className="space-y-6 p-4">
                      <div className="space-y-4">
                        <h3 className="text-lg font-semibold">LogFile Details</h3>
                        <dl className="grid gap-4">
                          {(() => {
                            const src = (selectedEvent._source || {}) as ArtifactSource;
                            const file = src.file as { name?: string } | undefined;
                            const um = (src.unmapped || {}) as Record<string, unknown>;
                            const name = file?.name || '—';
                            const redo = logfileRedoFromSource(src) || '—';
                            const undo =
                              um.undo_operation != null ? String(um.undo_operation) : '—';
                            const lsn = logfileLsnFromSource(src) || '—';
                            const ref = ntfsReferenceFromSource(src) || '—';
                            const parent = logfileParentFrsFromSource(src) || '—';
                            const ts =
                              typeof src['@timestamp'] === 'string' ? src['@timestamp'] : '';
                            return (
                              <>
                                <EventDetailCommonFields
                                  variant="default"
                                  timestamp={ts || undefined}
                                  systemName={
                                    typeof src.system_name === 'string' ? src.system_name : undefined
                                  }
                                  queryLanguageMode={queryLanguageMode}
                                  onAddHostnameFilter={onAddHostnameFilter}
                                  onApplyTimeRange={onApplyTimeRange}
                                  onClearTimeRange={onClearTimeRange}
                                  activeTimeRange={activeTimeRange}
                                  timeInputMinutes={timeInputMinutes}
                                  onTimeInputMinutesChange={onTimeInputMinutesChange}
                                />
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">
                                    Filename
                                  </dt>
                                  <dd className="text-gray-800 dark:text-gray-200 break-all">
                                    {name}
                                  </dd>
                                </div>
                                <div className="grid grid-cols-2 gap-4">
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Redo
                                    </dt>
                                    <dd>
                                      <span className="bg-cyan-100 text-cyan-800 px-2 py-0.5 rounded-full text-sm">
                                        {redo}
                                      </span>
                                    </dd>
                                  </div>
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      Undo
                                    </dt>
                                    <dd className="text-gray-800 dark:text-gray-200 break-all">
                                      {undo}
                                    </dd>
                                  </div>
                                </div>
                                <div className="grid grid-cols-2 gap-4">
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      LSN
                                    </dt>
                                    <dd className="font-mono text-gray-800 dark:text-gray-200">
                                      {lsn}
                                    </dd>
                                  </div>
                                  <div>
                                    <dt className="font-medium text-gray-600 dark:text-gray-400">
                                      MFT ref
                                    </dt>
                                    <dd className="font-mono text-gray-800 dark:text-gray-200">
                                      {ref}
                                    </dd>
                                  </div>
                                </div>
                                <div>
                                  <dt className="font-medium text-gray-600 dark:text-gray-400">
                                    Parent FRS
                                  </dt>
                                  <dd className="font-mono text-gray-800 dark:text-gray-200">
                                    {parent}
                                  </dd>
                                </div>
                                <FilterableArtifactChipsRow
                                  index="logfile"
                                  source={src}
                                  showFilter={showFieldFilters}
                                  onAddFilter={(field, op, value) =>
                                    addFieldFilter?.(field, op, value)
                                  }
                                />
                              </>
                            );
                          })()}
                        </dl>
                      </div>
                      <div className="border-t border-gray-200 dark:border-gray-700" />
                      <MFTTimeline
                        referenceNumber={ntfsReferenceFromSource(
                          (selectedEvent._source || {}) as ArtifactSource
                        )}
                        caseName={
                          typeof selectedEvent._source?.case_name === 'string'
                            ? selectedEvent._source.case_name
                            : null
                        }
                        orgId={organizationId}
                        systemName={
                          typeof selectedEvent._source?.system_name === 'string'
                            ? selectedEvent._source.system_name
                            : null
                        }
                      />
                    </div>
                  </TabsContent>
                )}

                {!hasStructuredOverview && (
                  <TabsContent value="overview" className="p-4">
                    <p className="text-sm text-muted-foreground">
                      No structured overview is available for this artifact type yet. Use{' '}
                      <span className="font-medium text-foreground">Raw Data</span> for the full
                      Elasticsearch document.
                    </p>
                  </TabsContent>
                )}

                {/* Raw Data */}
                <TabsContent value="raw" className="p-4">
                  <pre className="bg-gray-100 dark:bg-gray-700 p-4 rounded-md overflow-x-auto text-xs font-mono text-gray-800 dark:text-gray-200">
                    {JSON.stringify(selectedEvent, null, 2)}
                  </pre>
                </TabsContent>

                {/* Prefetch Overview Tab */}
                {recordType === 'prefetch' && (
                  <TabsContent value="overview">
                    <div className="space-y-4 p-4">
                      <h3 className="text-lg font-semibold">Prefetch Details</h3>
                      <dl className="grid gap-4">
                        {/* OCSF + legacy; src cast for prefetch unmapped/process/legacy keys */}
                        {(() => {
                          const src = selectedEvent._source as Record<string, unknown> & {
                            process?: { name?: string };
                            unmapped?: {
                              run_count?: string | number;
                              prefetch_hash?: string;
                              version?: string;
                              file_metrics_count?: number;
                              file_metrics?: Array<{ filename?: string; file_reference?: string; flags?: string }>;
                              loaded_dll_count?: number;
                              loaded_dlls?: string[];
                              directories?: { count?: number; paths?: string[] };
                              volumes?: Array<{ serial_number?: string; device_path?: string; creation_time?: string; file_refs_count?: number; directories_count?: number }>;
                            };
                            last_run_times?: string[];
                            'Executable Name'?: string;
                            'Run Count'?: string;
                            'Prefetch Hash'?: string;
                            'Version'?: string;
                            'Files Referenced'?: { Count?: number; Files?: Array<{ filename?: string; flags?: string }> };
                            loaded_dll_count?: number;
                            loaded_dlls?: string[];
                            directories?: { count?: number; paths?: string[] };
                            volumes?: Array<{ serial_number?: string; device_path?: string; creation_time?: string; file_refs_count?: number; directories_count?: number }>;
                          } | undefined;
                          return (
                          <>
                        <EventDetailCommonFields
                          timestamp={src?.['@timestamp'] as string | undefined}
                          systemName={src?.system_name as string | undefined}
                          queryLanguageMode={queryLanguageMode}
                          onAddHostnameFilter={onAddHostnameFilter}
                          onApplyTimeRange={onApplyTimeRange}
                          onClearTimeRange={onClearTimeRange}
                          activeTimeRange={activeTimeRange}
                          timeInputMinutes={timeInputMinutes}
                          onTimeInputMinutesChange={onTimeInputMinutesChange}
                        />

                        {/* Executable Information */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">Executable</dt>
                          <dd className="text-gray-800 dark:text-gray-200 flex items-center gap-2">
                            <Clock className="h-4 w-4 text-yellow-500" />
                            <span className="font-medium break-all">
                              {src?.process?.name ?? src?.['Executable Name']}
                            </span>
                          </dd>
                        </div>

                        {/* Run Count and Hash */}
                        <div className="grid grid-cols-2 gap-4">
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Run Count</dt>
                            <dd className="text-gray-800 dark:text-gray-200">
                              <span className="rounded-full border border-amber-500/30 bg-amber-500/15 px-2 py-0.5 text-sm text-amber-700 dark:text-amber-300 tabular-nums">
                                {String(src?.unmapped?.run_count ?? src?.['Run Count'] ?? '')}
                              </span>
                            </dd>
                          </div>
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Prefetch Hash</dt>
                            <dd className="text-gray-800 dark:text-gray-200 font-mono text-sm">
                              {String(src?.unmapped?.prefetch_hash ?? src?.['Prefetch Hash'] ?? '')}
                            </dd>
                          </div>
                        </div>

                        {/* Version */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">Windows Version</dt>
                          <dd className="text-gray-800 dark:text-gray-200">
                            <span className="rounded-full border border-blue-500/30 bg-blue-500/15 px-2 py-0.5 text-sm text-blue-700 dark:text-blue-300">
                              {String(src?.unmapped?.version ?? src?.['Version'] ?? '')}
                            </span>
                          </dd>
                        </div>

                        {/* This execution (OCSF: one record per execution; legacy had Last Run Times list) */}
                        <div>
                          <dt className="font-medium text-gray-600 dark:text-gray-400">This execution</dt>
                          <dd className="mt-2 flex items-center gap-2">
                            <CalendarClock className="h-4 w-4 text-gray-500" />
                            <span className="text-sm font-mono tabular-nums">
                              {src?.['@timestamp']
                                ? `${formatUTCTimestamp(String(src['@timestamp']))} UTC`
                                : (src?.last_run_times?.[0] !== 'N/A' && src?.last_run_times?.[0])
                                  ? `${formatUTCTimestamp(String(src.last_run_times[0]))} UTC`
                                  : '—'}
                            </span>
                          </dd>
                        </div>

                        {/* File Metrics - OCSF: unmapped.file_metrics; legacy: Files Referenced */}
                        {((src?.unmapped?.file_metrics_count ?? 0) > 0 ||
                          (src?.['Files Referenced']?.Count ?? 0) > 0) && (
                          <>
                            {/* Interesting References */}
                            <div>
                              <dt className="font-medium text-gray-600 dark:text-gray-400">Interesting References</dt>
                              <dd className="mt-2">
                                <div className="bg-yellow-50 dark:bg-yellow-900/20 rounded-lg p-3 border border-yellow-200 dark:border-yellow-900/30">
                                  <div className="space-y-2 max-h-60 overflow-y-auto">
                                    {(src?.unmapped?.file_metrics ?? src?.['Files Referenced']?.Files ?? [])
                                      ?.filter((file: PrefetchFileMetric) => {
                                        const filename = (file?.filename ?? '').toLowerCase();
                                        return filename.endsWith('.exe') ||
                                               filename.endsWith('.ps1') ||
                                               filename.endsWith('.py') ||
                                               filename.endsWith('.bat') ||
                                               filename.endsWith('.cmd') ||
                                               filename.endsWith('.vbs') ||
                                               filename.endsWith('.js') ||
                                               filename.endsWith('.sys') ||
                                               filename.endsWith('.key') ||
                                               filename.endsWith('.txt');
                                      })
                                      .map((file: PrefetchFileMetric, index: number) => {
                                        const filename = file?.filename ?? '';
                                        const extension = filename.split('.').pop()?.toLowerCase();
                                        let iconColor = 'text-gray-500';
                                        
                                        // Color-code by extension type
                                        switch(extension) {
                                          case 'exe':
                                            iconColor = 'text-red-500';
                                            break;
                                          case 'ps1':
                                            iconColor = 'text-blue-500';
                                            break;
                                          case 'py':
                                            iconColor = 'text-green-500';
                                            break;
                                          case 'bat':
                                          case 'cmd':
                                            iconColor = 'text-orange-500';
                                            break;
                                          case 'vbs':
                                          case 'js':
                                            iconColor = 'text-purple-500';
                                            break;
                                          case 'sys':
                                            iconColor = 'text-blue-400';
                                            break;
                                          case 'key':
                                            iconColor = 'text-yellow-500';
                                            break;
                                          case 'txt':
                                            iconColor = 'text-gray-600';
                                            break;
                                        }

                                        return (
                                          <div key={index} className="text-sm flex items-start gap-2">
                                            <FileText className={`h-4 w-4 mt-0.5 ${iconColor}`} />
                                            <div className="flex flex-col">
                                              <span className="break-all">{filename}</span>
                                              {file?.flags && file.flags !== 'N/A' && (
                                                <span className="text-xs text-gray-500 dark:text-gray-400">
                                                  Flags: {file.flags}
                                                </span>
                                              )}
                                            </div>
                                          </div>
                                        );
                                      })}
                                  </div>
                                </div>
                              </dd>
                            </div>

                            {/* All Referenced Files */}
                            <div>
                              <dt className="font-medium text-gray-600 dark:text-gray-400">All Referenced Files</dt>
                              <dd className="mt-2">
                                <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                                  <div className="flex items-center justify-between mb-2">
                                    <span className="text-sm text-gray-600 dark:text-gray-400">
                                      Total Files: {src?.unmapped?.file_metrics_count ?? src?.['Files Referenced']?.Count ?? 0}
                                    </span>
                                  </div>
                                  <div className="space-y-2 max-h-60 overflow-y-auto">
                                    {(src?.unmapped?.file_metrics ?? src?.['Files Referenced']?.Files ?? []).map((file: PrefetchFileMetric, index: number) => (
                                      <div key={index} className="text-sm flex items-start gap-2">
                                        <FileText className="h-4 w-4 text-gray-500 mt-0.5" />
                                        <span className="break-all">{file?.filename ?? ''}</span>
                                      </div>
                                    ))}
                                  </div>
                                </div>
                              </dd>
                            </div>
                          </>
                        )}

                        {/* Loaded DLLs - OCSF: unmapped; legacy: top-level */}
                        {(src?.unmapped?.loaded_dll_count ?? src?.loaded_dll_count ?? 0) > 0 && (
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Loaded DLLs</dt>
                            <dd className="mt-2">
                              <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                                <div className="flex items-center justify-between mb-2">
                                  <span className="text-sm text-gray-600 dark:text-gray-400">
                                    Total DLLs: {String(src?.unmapped?.loaded_dll_count ?? src?.loaded_dll_count ?? '')}
                                  </span>
                                </div>
                                <div className="space-y-2 max-h-60 overflow-y-auto">
                                  {(src?.unmapped?.loaded_dlls ?? src?.loaded_dlls ?? []).map((dll: string, index: number) => (
                                    <div key={index} className="text-sm flex items-start gap-2">
                                      <FileText className="h-4 w-4 text-blue-500 mt-0.5" />
                                      <span className="break-all">{dll}</span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            </dd>
                          </div>
                        )}

                        {/* Directories - OCSF: unmapped.directories; legacy: top-level directories */}
                        {(src?.unmapped?.directories?.count ?? src?.directories?.count ?? 0) > 0 && (
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Referenced Directories</dt>
                            <dd className="mt-2">
                              <div className="bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                                <div className="flex items-center justify-between mb-2">
                                  <span className="text-sm text-gray-600 dark:text-gray-400">
                                    Total Directories: {String(src?.unmapped?.directories?.count ?? src?.directories?.count ?? '')}
                                  </span>
                                </div>
                                <div className="space-y-2 max-h-60 overflow-y-auto">
                                  {(src?.unmapped?.directories?.paths ?? src?.directories?.paths ?? []).map((path: string, index: number) => (
                                    <div key={index} className="text-sm flex items-start gap-2">
                                      <Folder className="h-4 w-4 text-blue-500 mt-0.5" />
                                      <span className="break-all">{path}</span>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            </dd>
                          </div>
                        )}

                        {/* Volume Information - OCSF: unmapped.volumes; legacy: top-level volumes */}
                        {((src?.unmapped?.volumes?.length ?? 0) > 0 || (src?.volumes?.length ?? 0) > 0) && (
                          <div>
                            <dt className="font-medium text-gray-600 dark:text-gray-400">Volume Information</dt>
                            <dd className="mt-2 space-y-4">
                              {(src?.unmapped?.volumes ?? src?.volumes ?? []).map((volume: PrefetchVolume, index: number) => (
                                <div key={index} className="bg-gray-50 dark:bg-gray-800 rounded-lg p-3">
                                  <div className="flex items-center justify-between mb-2">
                                    <span className="text-sm font-medium">Volume {index + 1}</span>
                                    <span className="text-xs bg-gray-200 dark:bg-gray-700 px-2 py-0.5 rounded-full">
                                      SN: {volume.serial_number}
                                    </span>
                                  </div>
                                  <div className="space-y-2 text-sm">
                                    <div>
                                      <span className="text-gray-600 dark:text-gray-400">Path: </span>
                                      <span className="break-all">{volume.device_path}</span>
                                    </div>
                                    <div>
                                      <span className="text-gray-600 dark:text-gray-400">Created: </span>
                                      <span>{volume.creation_time ? new Date(volume.creation_time).toLocaleString() : '—'}</span>
                                    </div>
                                    <div className="flex gap-4">
                                      <span>
                                        <span className="text-gray-600 dark:text-gray-400">Files: </span>
                                        {volume.file_refs_count}
                                      </span>
                                      <span>
                                        <span className="text-gray-600 dark:text-gray-400">Directories: </span>
                                        {volume.directory_refs_count}
                                      </span>
                                    </div>
                                  </div>
                                </div>
                              ))}
                            </dd>
                          </div>
                        )}
                          </>
                          );
                        })()}
                      </dl>
                    </div>
                  </TabsContent>
                )}
              </Tabs>
            </SidebarGroupContent>
          </SidebarGroup>
            </div>
            {caseId != null && (
              <>
                <div
                  role="separator"
                  aria-orientation="horizontal"
                  aria-label="Drag to resize comments"
                  onMouseDown={(e) => {
                    e.preventDefault();
                    dragResizeRef.current = true;
                  }}
                  className={cn(
                    "flex w-full shrink-0 cursor-row-resize items-center justify-between gap-2",
                    "border-t border-b border-border bg-background px-3 py-1",
                    "hover:bg-muted/30 transition-colors",
                    "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1"
                  )}
                  title="Drag to resize comments"
                >
                  <h3 className="text-sm font-semibold text-foreground">Comments</h3>
                  <span
                    className="inline-flex shrink-0 items-center gap-0.5 rounded-full border border-border/70 bg-muted/30 px-1.5 py-0.5 shadow-sm"
                    aria-hidden
                  >
                    <span className="h-1 w-1 rounded-full bg-muted-foreground/55" />
                    <span className="h-1 w-1 rounded-full bg-muted-foreground/55" />
                    <span className="h-1 w-1 rounded-full bg-muted-foreground/55" />
                  </span>
                </div>
                <div
                  style={{ flex: `1 1 ${commentsPct}%`, minHeight: 0 }}
                  className="flex min-h-0 flex-col overflow-hidden bg-muted/15"
                >
                  <div className="min-h-0 flex-1 overflow-y-auto overflow-x-hidden p-2 sm:p-3">
                    <RecordCommentsPanel
                      caseId={caseId}
                      esIndex={selectedEvent._index}
                      esDocId={selectedEvent._id}
                      caseName={selectedEvent._source?.case_name}
                      onCommentCreated={onRecordCommentChanged}
                      showHeading={false}
                      className="min-h-0"
                    />
                  </div>
                </div>
              </>
            )}
          </div>
        </SidebarContent>
      </Sidebar>
    </SidebarProvider>
    </div>
  )
}
