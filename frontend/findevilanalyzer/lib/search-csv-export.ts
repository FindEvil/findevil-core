/**
 * Classic Search CSV export. Headers and cell mapping are the contract;
 * keep this module free of DOM so rows can be unit-tested.
 */

import {
  evtxEventSummary,
  evtxMessageFallback,
  evtxProviderLabel,
  hasActionDescription,
} from '@/lib/action-description';
import { getArtifactInfo, resolveArtifactIndexForDetails } from '@/lib/artifacts';
import { getEvtxEventId, getEvtxLogonId, getEvtxChannel } from '@/lib/evtx-normalize';
import { browserActivitySummary } from '@/lib/formatters/browser_activity';
import { activitiesCacheSummary } from '@/lib/formatters/activities_cache';
import type { ArtifactSource } from '@/lib/formatters/types';
import { lnkShortcutBasename } from '@/lib/formatters/lnk';
import { formatUTCTimestamp } from '@/lib/formatUTCTimestamp';
import { recordCommentPresenceKey } from '@/lib/record-comment-keys';
import {
  eventSummary,
  parseDomainUser,
  shellbagsActivityDescription,
  ualEventSummary,
} from '@/lib/user-activity';

export const SEARCH_CSV_HEADERS = [
  'Status/Tag',
  'System Name',
  'Date/Time (UTC)',
  'Evidence Source',
  'Activity Description',
  'Details/Comments',
  'User',
] as const;

export type SearchCsvRowInput = {
  _id?: string;
  _index?: string;
  _source?: Record<string, unknown>;
  _meta?: { rawHit?: { _index?: string } };
};

export type SearchCsvCommentMap = Record<string, string>;

const STATUS_TAG_LABELS: Record<string, string> = {
  m: 'Malicious',
  s: 'Suspicious',
  g: 'Good',
};

const MFT_ACTIVITY_VERB: Record<number, string> = {
  1: 'Created',
  2: 'Accessed',
  3: 'Modified',
};

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : undefined;
}

function stringField(...values: unknown[]): string | null {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return null;
}

function titleCaseTag(tag: string): string {
  return tag
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

export function csvCell(value: string): string {
  if (/[",\n\r]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }
  return value;
}

/** Keep YYYY-MM-DD HH:MM:SS as text when Excel opens the CSV (avoids M/D/YY). */
export function csvDateTimeCell(value: string): string {
  if (!value || value === 'Unknown') return csvCell(value);
  return csvCell(`="${value}"`);
}

export function normalizeExportTags(tags: unknown): string[] {
  if (tags == null) return [];
  if (Array.isArray(tags)) {
    return tags.filter((t): t is string => typeof t === 'string' && t.trim() !== '');
  }
  if (typeof tags === 'string') {
    if (tags.trim() === '') return [];
    return tags
      .split(/[,|]/)
      .map((t) => t.trim())
      .filter(Boolean);
  }
  return [];
}

export function searchCsvIndexName(row: SearchCsvRowInput): string {
  const fromMeta = row._meta?.rawHit?._index;
  if (typeof fromMeta === 'string' && fromMeta.trim()) return fromMeta;
  if (typeof row._index === 'string' && row._index.trim()) return row._index;
  const source = asRecord(row._source);
  const type = source?.type;
  return typeof type === 'string' ? type : '';
}

export function searchCsvSource(row: SearchCsvRowInput): Record<string, unknown> {
  return asRecord(row._source) ?? {};
}

export function formatStatusTag(tags: unknown): string {
  return normalizeExportTags(tags)
    .map((tag) => STATUS_TAG_LABELS[tag.toLowerCase()] || titleCaseTag(tag))
    .join(', ');
}

export function formatEvidenceSource(
  indexName: string,
  source?: Record<string, unknown>
): string {
  if (!indexName.trim()) return '';
  const artifactName = getArtifactInfo(indexName).name;
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  if (artifactKey !== 'evtx') return artifactName;
  if (!source) return artifactName;
  const eventId = getEvtxEventId(source);
  const channel = csvEvtxChannelLabel(getEvtxChannel(source));
  if (eventId != null && channel) return `${channel} EID ${eventId}`;
  if (eventId != null) return `EVTX EID ${eventId}`;
  return artifactName;
}

function csvEvtxChannelLabel(channel: string | undefined | null): string {
  if (!channel || !channel.trim()) return '';
  const raw = channel.trim();
  const lower = raw.toLowerCase();
  if (lower === 'security') return 'Security';
  if (lower === 'system') return 'System';
  if (lower === 'application') return 'Application';
  if (lower === 'setup') return 'Setup';
  let label = raw.replace(/^Microsoft-Windows-/i, '');
  label = label.replace(
    /TerminalServices-RemoteConnectionManager/i,
    'RCM'
  );
  label = label.replace(/TerminalServices-LocalSessionManager/i, 'LSM');
  label = label.replace(/TerminalServices-RDPClient/i, 'RDPClient');
  label = label.replace(/Windows Defender\//i, 'Defender/');
  return label;
}

export function formatCsvUtcDateTime(source: Record<string, unknown>): string {
  const unmapped = asRecord(source.unmapped);
  if (unmapped?.execution_time_unknown === true) return 'Unknown';
  const raw = source['@timestamp'];
  if (typeof raw !== 'string' || !raw.trim()) return '';
  return formatUTCTimestamp(raw).replace(/Z$/i, '');
}

function processName(source: Record<string, unknown>): string | null {
  const process = asRecord(source.process);
  const file = asRecord(source.file);
  const unmapped = asRecord(source.unmapped);
  return stringField(
    process?.name,
    file?.name,
    file?.path,
    source['Executable Name'],
    unmapped?.filename,
    source.filename
  );
}

function typeForArtifact(
  artifactKey: string,
  source: Record<string, unknown>
): string {
  const existing = typeof source.type === 'string' ? source.type : '';
  if (existing) return existing;
  if (artifactKey === 'useraccesslogging') return 'ual';
  if (artifactKey === 'powershell') return 'powershell';
  return artifactKey;
}

function alreadyHasIdSuffix(line: string): boolean {
  return /\|\s*(Logon ID|Session ID):/i.test(line);
}

function sessionIdSuffix(source: Record<string, unknown>): string {
  const logonId = getEvtxLogonId(source);
  if (logonId) return ` | Logon ID: ${logonId}`;
  const actor = asRecord(source.actor);
  const session = asRecord(actor?.session);
  const sessionId = stringField(session?.uid, session?.session_id, source.session_id);
  if (sessionId) return ` | Session ID: ${sessionId}`;
  return '';
}

function csvEvtxDescription(hit: Record<string, unknown>): string {
  const catalogued = evtxEventSummary(hit);
  if (hasActionDescription(hit)) return catalogued;

  const message = evtxMessageFallback(hit);
  if (message) return message;
  const provider = evtxProviderLabel(hit);
  if (provider) return provider;
  return catalogued;
}

function registryActivityDescription(source: Record<string, unknown>): string {
  const keyPath = stringField(source.key_path) || '';
  const valueName = stringField(source.value_name);
  const serviceMatch = keyPath.match(/\\Services\\([^\\]+)$/i);
  if (serviceMatch?.[1]) {
    const svc = serviceMatch[1];
    if (valueName && /^ImagePath$/i.test(valueName)) {
      return `Service ImagePath set for "${svc}"`;
    }
    if (valueName && /^Type$/i.test(valueName)) {
      return `Service Type set for "${svc}"`;
    }
    if (valueName && /^Start$/i.test(valueName)) {
      return `Service Start set for "${svc}"`;
    }
    if (valueName && /^ObjectName$/i.test(valueName)) {
      return `Service account set for "${svc}"`;
    }
    if (valueName) return `Service ${valueName} set for "${svc}"`;
    return `Service key "${svc}"`;
  }
  if (keyPath && valueName) return `${valueName} - ${keyPath}`;
  return valueName || keyPath || 'Registry value';
}

function mftActivityVerb(source: Record<string, unknown>): string | null {
  const activityId =
    typeof source.activity_id === 'number' ? source.activity_id : null;
  if (activityId != null && MFT_ACTIVITY_VERB[activityId]) {
    return MFT_ACTIVITY_VERB[activityId];
  }
  const unmapped = asRecord(source.unmapped);
  const types = [
    ...(Array.isArray(source.event_types) ? source.event_types : []),
    ...(Array.isArray(unmapped?.event_types) ? unmapped.event_types : []),
  ].map((t) => String(t));
  if (types.some((t) => /Created/i.test(t))) return 'Created';
  if (types.some((t) => /Modified/i.test(t))) return 'Modified';
  if (types.some((t) => /Access/i.test(t))) return 'Accessed';
  return null;
}

function mftActivityDescription(source: Record<string, unknown>): string {
  const file = asRecord(source.file);
  const path =
    stringField(file?.path, file?.name, source.FullPath) || 'file';
  const verb = mftActivityVerb(source);
  return verb ? `${verb} ${path}` : path;
}

function coreActivityDescription(
  indexName: string,
  source: Record<string, unknown>
): string {
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  const hit = {
    ...source,
    type: typeForArtifact(artifactKey, source),
  };

  if (artifactKey === 'evtx') {
    return csvEvtxDescription(hit);
  }
  if (artifactKey === 'useraccesslogging') {
    return ualEventSummary(hit);
  }
  if (artifactKey === 'activities_cache') {
    return activitiesCacheSummary(hit as unknown as ArtifactSource);
  }
  if (artifactKey === 'browser_activity') {
    return browserActivitySummary(hit as unknown as ArtifactSource);
  }
  if (artifactKey === 'prefetch') {
    const name = processName(source) || 'Unknown Executable';
    return `Execution of "${name}"`;
  }
  if (artifactKey === 'shimcache' || artifactKey === 'amcache') {
    return processName(source) || getArtifactInfo(artifactKey).name;
  }
  if (artifactKey === 'registry') {
    return registryActivityDescription(source);
  }
  if (artifactKey === 'mft') {
    return mftActivityDescription(source);
  }
  if (artifactKey === 'usnjrnl') {
    const file = asRecord(source.file);
    const unmapped = asRecord(source.unmapped);
    const name = stringField(file?.name, unmapped?.filename, source.filename) || 'file';
    const reason = stringField(unmapped?.reason, source.reason);
    return reason ? `${name} (${reason})` : name;
  }
  if (artifactKey === 'powershell') {
    const process = asRecord(source.process);
    const cmd = stringField(process?.command_line, source.cmdline);
    if (cmd) return cmd.length > 120 ? `${cmd.slice(0, 120)}…` : cmd;
    return 'PowerShell command';
  }
  if (artifactKey === 'defender') {
    const finding = asRecord(source.finding_info) || asRecord(source.finding);
    const unmapped = asRecord(source.unmapped);
    return (
      stringField(
        finding?.title,
        source.detection_name,
        unmapped?.threat_name,
        source.av_signature
      ) || 'Defender event'
    );
  }
  if (artifactKey === 'lnk') {
    const file = asRecord(source.file);
    const unmapped = asRecord(source.unmapped);
    const label =
      lnkShortcutBasename(unmapped?.source_path) ||
      stringField(file?.name) ||
      'shortcut.lnk';
    const target = stringField(file?.path);
    const line = target ? `${label} -> ${target}` : label;
    return line.length > 120 ? `${line.slice(0, 120)}…` : line;
  }
  if (artifactKey === 'shellbags') {
    return shellbagsActivityDescription(source);
  }

  const fallback = eventSummary(hit);
  if (fallback && fallback !== 'Activity' && fallback !== artifactKey) {
    return fallback;
  }
  return getArtifactInfo(artifactKey).name;
}

export function searchActivityDescription(
  indexName: string,
  source: Record<string, unknown>
): string {
  const line = coreActivityDescription(indexName, source);
  if (alreadyHasIdSuffix(line)) return line;
  return `${line}${sessionIdSuffix(source)}`;
}

export function attributedUsername(source: Record<string, unknown>): string {
  const actor = asRecord(source.actor);
  const actorUser = asRecord(actor?.user);
  const user = asRecord(source.user);
  const unmapped = asRecord(source.unmapped);
  const ed = asRecord(unmapped?.evtx_event_data);
  const raw = stringField(
    user?.name,
    ed?.TargetUserName,
    actorUser?.name,
    unmapped?.username,
    source.authenticated_user,
    ed?.SubjectUserName
  );
  if (!raw) return '';
  const parsed = parseDomainUser(raw);
  const sam = parsed.displayName === '—' ? '' : parsed.displayName;
  if (!sam) return '';
  const domain = stringField(
    parsed.domain,
    user?.domain,
    actorUser?.domain,
    ed?.TargetDomainName,
    ed?.SubjectDomainName
  );
  if (domain && !sam.includes('\\')) return `${domain}\\${sam}`;
  return parsed.domain ? `${parsed.domain}\\${sam}` : sam;
}

export function searchCsvRow(
  row: SearchCsvRowInput,
  commentsByKey: SearchCsvCommentMap = {}
): string[] {
  const source = searchCsvSource(row);
  const indexName = searchCsvIndexName(row);
  const commentKey =
    typeof row._index === 'string' && typeof row._id === 'string'
      ? recordCommentPresenceKey(row._index, row._id)
      : '';
  const comments = commentKey ? (commentsByKey[commentKey] ?? '') : '';

  return [
    formatStatusTag(source.tags),
    stringField(source.system_name) || '',
    formatCsvUtcDateTime(source),
    formatEvidenceSource(indexName, source),
    searchActivityDescription(indexName, source),
    comments,
    attributedUsername(source),
  ];
}

export function buildSearchCsv(
  rows: SearchCsvRowInput[],
  commentsByKey: SearchCsvCommentMap = {}
): string {
  const lines = [
    SEARCH_CSV_HEADERS.join(','),
    ...rows.map((row) => {
      const cells = searchCsvRow(row, commentsByKey);
      return cells
        .map((cell, index) =>
          index === 2 ? csvDateTimeCell(cell) : csvCell(cell)
        )
        .join(',');
    }),
  ];
  return `\uFEFF${lines.join('\n')}\n`;
}

export function searchCsvFilename(now: Date = new Date()): string {
  const stamp = formatUTCTimestamp(now.toISOString()).replace(/Z$/i, '').replace(/ /g, '_');
  return `search_results_${stamp}.csv`;
}

export function downloadCsvFile(csv: string, filename: string): void {
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
  const link = document.createElement('a');
  const url = URL.createObjectURL(blob);
  link.setAttribute('href', url);
  link.setAttribute('download', filename);
  link.style.visibility = 'hidden';
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
