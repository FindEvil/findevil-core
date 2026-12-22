/**
 * Shared types and helpers for user activity (UserActivityPanel and user profile page).
 */

import { UAL_CLASS_TO_ACCESS_TYPE } from '@/lib/formatters/ual';
import { lnkShortcutBasename } from '@/lib/formatters/lnk';
import { activitiesCacheSummary } from '@/lib/formatters/activities_cache';
import { getEvtxEventId } from '@/lib/evtx-normalize';
import type { ArtifactSource } from '@/lib/formatters/types';
import { evtxEventSummary } from '@/lib/action-description';

export {
  clearedLogDisplayName,
  evtxEventSummary,
  hasActionDescription,
  summarize4798,
  summarize5379,
  summarizeLogCleared,
  windowsAuditOutcome,
} from '@/lib/action-description';

export interface CaseUserRow {
  id: number;
  username: string;
  first_seen: string | null;
  last_seen: string | null;
  system_names: string[];
  artifact_sources: string[];
  is_machine_account?: boolean;
}

export function formatTimestamp(iso: string | null): string {
  if (!iso) return '—';
  try {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime()) || d.getUTCFullYear() <= 1970) return '—';
    return d.toLocaleString(undefined, { dateStyle: 'short', timeStyle: 'short' });
  } catch {
    return iso;
  }
}

/** Middle-truncate long Windows/AD SIDs while preserving the domain prefix and RID. */
export function truncateSidMiddle(sid: string | null | undefined): string {
  const s = (sid ?? '').trim();
  if (!s) return '—';
  if (s.length <= 24) return s;
  const lastDash = s.lastIndexOf('-');
  if (lastDash > 14 && s.length - lastDash <= 10) {
    return `${s.slice(0, 13)}…${s.slice(lastDash)}`;
  }
  return `${s.slice(0, 13)}…${s.slice(-7)}`;
}

/** Strip leading YYYYMMDDHHMMSS- capture prefixes from host labels for readable display. */
export function compactSystemLabel(name: string | null | undefined): string {
  const s = (name ?? '').trim();
  if (!s) return '—';
  const stripped = s.replace(/^\d{14}-/, '');
  return stripped || s;
}

const ARTIFACT_SOURCE_LABELS: Record<string, string> = {
  evtx: 'Windows Event Logs',
  'evtx-v2': 'Windows Event Logs',
  powershell: 'PowerShell History',
  console_history: 'PowerShell History',
  activities_cache: 'Windows Timeline',
  useraccesslogging: 'User Access Logging',
  ual: 'User Access Logging',
  shellbags: 'ShellBags',
  registry_profilelist: 'User Profiles (Registry)',
  registry_sam: 'Local Accounts (SAM)',
  registry_tsc: 'RDP History (NTUSER)',
  registry_ntuser: 'Registry',
  registry: 'Registry',
  lnk: 'Shortcuts (LNK)',
  browser_activity: 'Browser Activity',
};

/** Map internal parser / ES index slugs to plain-English analyst labels. */
export function formatArtifactSourceLabel(source: string | null | undefined): string {
  const raw = (source ?? '').trim();
  if (!raw) return '—';
  const key = raw.toLowerCase();
  if (ARTIFACT_SOURCE_LABELS[key]) return ARTIFACT_SOURCE_LABELS[key];
  const base = key.split(/[-_]/)[0];
  if (base && ARTIFACT_SOURCE_LABELS[base]) return ARTIFACT_SOURCE_LABELS[base];
  return raw
    .replace(/[-_]+/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

/** Parse "domain\username" into domain and display name; if no backslash, domain is null. */
export function parseDomainUser(full: string): { domain: string | null; displayName: string } {
  const s = (full || '').trim();
  const i = s.indexOf('\\');
  if (i === -1) return { domain: null, displayName: s || '—' };
  return { domain: s.slice(0, i), displayName: s.slice(i + 1) || s };
}

/** Best-effort Windows username from a path containing Users\\<name>. */
export function usernameFromWindowsPath(path: unknown): string {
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

function shellbagsSam(hit: Record<string, unknown>): string | null {
  const actor = hit.actor as Record<string, unknown> | undefined;
  const actorUser = actor?.user as Record<string, unknown> | undefined;
  const user = hit.user as Record<string, unknown> | undefined;
  const named =
    (typeof user?.name === 'string' && user.name.trim()) ||
    (typeof actorUser?.name === 'string' && actorUser.name.trim()) ||
    '';
  if (named && named.toLowerCase() !== 'unknown') {
    const parsed = parseDomainUser(named);
    if (parsed.displayName && parsed.displayName !== '—') return parsed.displayName;
  }
  const file = hit.file as { path?: string } | undefined;
  const unmapped = hit.unmapped as { navigation_path?: string } | undefined;
  return (
    usernameFromWindowsPath(file?.path) ||
    usernameFromWindowsPath(unmapped?.navigation_path) ||
    null
  );
}

/** `"alice" explored folder "Desktop"`; omits the user when none is attributable. */
export function shellbagsActivityDescription(hit: Record<string, unknown>): string {
  const file = hit.file as { path?: string; name?: string } | undefined;
  const unmapped = hit.unmapped as { navigation_path?: string } | undefined;
  const name = file?.name || file?.path || unmapped?.navigation_path;
  const who = shellbagsSam(hit);
  if (!name || !String(name).trim()) {
    return who ? `"${who}" explored a folder` : 'explored a folder';
  }
  const raw = String(name).trim();
  const leaf = raw.split(/[/\\]/).filter(Boolean).pop() || raw;
  return who
    ? `"${who}" explored folder "${leaf}"`
    : `explored folder "${leaf}"`;
}

export function isMachineAccount(user: CaseUserRow): boolean {
  return user.is_machine_account === true || (user.username || '').trim().endsWith('$');
}

export function eventSummary(hit: Record<string, unknown>): string {
  const process = hit.process as Record<string, unknown> | undefined;
  const rawCmd = process?.cmd_line ?? process?.command_line;
  if (rawCmd && typeof rawCmd === 'string') {
    const cmd = rawCmd.trim();
    if (cmd) {
      return cmd.length > 120 ? cmd.slice(0, 120) + '…' : cmd;
    }
  }
  const type = (hit.type as string) || '';
  if (type === 'ual') {
    return ualEventSummary(hit);
  }
  if (type === 'evtx') {
    return evtxEventSummary(hit, { includeEventId: true });
  }
  if (type === 'activities_cache') {
    return activitiesCacheEventSummary(hit);
  }
  if (type === 'shellbags') {
    return shellbagsActivityDescription(hit);
  }
  if (type === 'lnk') {
    const file = hit.file as { path?: string; name?: string } | undefined;
    const unmapped = hit.unmapped as { source_path?: string } | undefined;
    const label =
      lnkShortcutBasename(unmapped?.source_path) ||
      file?.name ||
      'shortcut.lnk';
    const target = file?.path ? ` → ${file.path}` : '';
    const line = `${label}${target}`;
    return line.length > 120 ? line.slice(0, 120) + '…' : line;
  }
  return type || 'Activity';
}

function activitiesCacheEventSummary(hit: Record<string, unknown>): string {
  return activitiesCacheSummary(hit as ArtifactSource);
}

/** One-liner for UAL events: RDP/SMB/etc + role + count (and optionally IP). */
export function ualEventSummary(hit: Record<string, unknown>): string {
  const classUid = hit.class_uid as number | undefined;
  const unmapped = (hit.unmapped || {}) as Record<string, unknown>;
  const roleDesc = (unmapped.role_description as string) || '';
  const count = hit.count as number | undefined;
  const srcIp = (hit.src_endpoint as Record<string, unknown> | undefined)?.ip as
    | string
    | undefined;

  if (classUid === 5001) {
    return 'UAL – Device inventory / DNS';
  }

  const accessType = classUid != null ? UAL_CLASS_TO_ACCESS_TYPE[classUid] : null;
  if (accessType) {
    const normalizedRole = roleDesc.replace(/ServerRemote/g, 'Server Remote').trim() || null;
    const rolePart = normalizedRole ? ` – ${normalizedRole}` : '';
    const countPart = count != null ? ` (${count} session${count !== 1 ? 's' : ''})` : '';
    const ipPart = srcIp ? ` from ${srcIp}` : '';
    return `${accessType}${rolePart}${countPart}${ipPart}`.trim();
  }

  if (roleDesc || count != null) {
    const normalizedRole = roleDesc.replace(/ServerRemote/g, 'Server Remote').trim();
    const countPart = count != null ? ` (${count} session${count !== 1 ? 's' : ''})` : '';
    return `UAL – ${normalizedRole || 'Access'}${countPart}`.trim();
  }

  return 'UAL access';
}

export function artifactTypeFromHit(hit: Record<string, unknown>): string {
  const t = (hit.type as string) || '';
  if (t === 'console_history') return 'powershell';
  return t || 'unknown';
}

/** EVTX event IDs considered logon/session related for the Login / session activity section.
 * Includes wipe-remnant codes that share LogonId without 4624/4634 (REQ-ID-023a).
 */
const LOGON_EVENT_IDS = new Set([
  4624, 4625, 4634, 4647, 4648, 4672, 4627, 1102, 104, 4798, 5379,
]);

export function isLogonEvtxHit(hit: Record<string, unknown>): boolean {
  if ((hit.type as string) !== 'evtx') return false;
  const eventId = getEvtxEventId(hit);
  return eventId != null && LOGON_EVENT_IDS.has(eventId);
}

export function isLoginOrSessionHit(hit: Record<string, unknown>): boolean {
  const type = (hit.type as string) || '';
  if (type === 'ual') return true;
  return isLogonEvtxHit(hit);
}

export type ActivityCategory =
  | 'all'
  | 'logins'
  | 'credentials'
  | 'powershell'
  | 'other';

const DIRECT_LOGON_EVENT_IDS = new Set([4624, 4625, 4634, 4647, 4648, 4672, 4627]);
const CREDENTIAL_AUDIT_EVENT_IDS = new Set([5379, 4798, 4799, 1102, 104, 5061]);

/** Classify an identity activity hit into clean analyst-facing triage buckets. */
export function classifyActivityHit(
  hit: Record<string, unknown>
): Exclude<ActivityCategory, 'all'> {
  const type = String(hit.type ?? '').toLowerCase();
  if (type === 'powershell' || type === 'console_history') return 'powershell';
  if (type === 'ual' || type === 'useraccesslogging') return 'logins';
  if (type === 'evtx') {
    const eventId = getEvtxEventId(hit);
    if (eventId != null && DIRECT_LOGON_EVENT_IDS.has(eventId)) return 'logins';
    if (eventId != null && CREDENTIAL_AUDIT_EVENT_IDS.has(eventId)) {
      return 'credentials';
    }
  }
  return 'other';
}

function asNonEmptyString(value: unknown): string | null {
  if (value == null) return null;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    return trimmed && trimmed !== '-' ? trimmed : null;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  return null;
}

/** Extract deduplicated, human-readable key-value facts from an activity event. */
export function extractEventKeyFields(
  hit: Record<string, unknown>,
  options?: { systemDisplayName?: string }
): Array<{ label: string; value: string }> {
  const meta = (hit.metadata as Record<string, unknown> | undefined) ?? {};
  const unmapped = (hit.unmapped as Record<string, unknown> | undefined) ?? {};
  const evtxData =
    (unmapped.evtx_event_data as Record<string, unknown> | undefined) ?? {};
  const actor = (hit.actor as Record<string, unknown> | undefined) ?? {};
  const actorUser = (actor.user as Record<string, unknown> | undefined) ?? {};
  const actorSession = (actor.session as Record<string, unknown> | undefined) ?? {};
  const targetUser = (hit.user as Record<string, unknown> | undefined) ?? {};
  const process = (hit.process as Record<string, unknown> | undefined) ?? {};
  const procFile = (process.file as Record<string, unknown> | undefined) ?? {};
  const srcEp = (hit.src_endpoint as Record<string, unknown> | undefined) ?? {};
  const file = (hit.file as Record<string, unknown> | undefined) ?? {};

  const fields: Array<{ label: string; value: string }> = [];
  const push = (label: string, raw: unknown) => {
    const val = asNonEmptyString(raw);
    if (!val) return;
    if (fields.some((f) => f.label === label)) return;
    fields.push({ label, value: val });
  };

  const eventId = getEvtxEventId(hit) ?? asNonEmptyString(meta.event_code);
  push('Event ID', eventId);
  push('Channel', unmapped.channel ?? meta.log_name);

  const actorName =
    asNonEmptyString(actorUser.name) ?? asNonEmptyString(evtxData.SubjectUserName);
  const actorDomain =
    asNonEmptyString(actorUser.domain) ?? asNonEmptyString(evtxData.SubjectDomainName);
  if (actorName) {
    push(
      'Actor',
      actorDomain && !actorName.includes('\\')
        ? `${actorDomain}\\${actorName}`
        : actorName
    );
  }
  push('Actor SID', actorUser.uid ?? evtxData.SubjectUserSid);
  push(
    'Logon ID',
    actorSession.uid ?? unmapped.logon_id ?? evtxData.SubjectLogonId ?? evtxData.TargetLogonId
  );

  const targetName =
    asNonEmptyString(targetUser.name) ?? asNonEmptyString(evtxData.TargetUserName);
  const targetDomain =
    asNonEmptyString(targetUser.domain) ?? asNonEmptyString(evtxData.TargetDomainName);
  if (
    targetName &&
    (!actorName || targetName.toLowerCase() !== actorName.toLowerCase())
  ) {
    push(
      'Target Account',
      targetDomain && !targetName.includes('\\')
        ? `${targetDomain}\\${targetName}`
        : targetName
    );
  }

  push(
    'Credential Target',
    unmapped.credential_target ?? evtxData.TargetName
  );
  push(
    'Credentials Read',
    unmapped.count_of_credentials_returned ?? evtxData.CountOfCredentialsReturned
  );
  push('Return Code', unmapped.return_code ?? evtxData.ReturnCode);

  push(
    'Process',
    procFile.path ?? process.name ?? evtxData.CallerProcessName
  );
  push('Command Line', process.cmd_line ?? process.command_line);
  push('Source IP', srcEp.ip);
  push('File / Path', file.path ?? unmapped.navigation_path);
  push('Host', options?.systemDisplayName ?? hit.system_name);

  // Only include message if it adds new context beyond structured fields.
  const msg = asNonEmptyString(hit.message);
  if (msg && !fields.some((f) => f.label === 'Command Line' && f.value === msg)) {
    push('Message', msg.length > 360 ? `${msg.slice(0, 360)}…` : msg);
  }

  return fields;
}

/** Strip redundant search_blob (and optionally evtx_raw) for compact raw JSON inspection. */
export function sanitizeEventForRawJson(
  hit: Record<string, unknown>,
  options?: { omitRawEvtx?: boolean }
): Record<string, unknown> {
  const cleaned: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(hit)) {
    if (key === 'search_blob') continue;
    if (options?.omitRawEvtx && key === 'evtx_raw') continue;
    if (key === 'unmapped' && value && typeof value === 'object' && !Array.isArray(value)) {
      const umCopy: Record<string, unknown> = {};
      for (const [uKey, uVal] of Object.entries(value as Record<string, unknown>)) {
        if (uKey === 'search_blob') continue;
        if (options?.omitRawEvtx && uKey === 'raw_evtx_event') continue;
        umCopy[uKey] = uVal;
      }
      cleaned[key] = umCopy;
      continue;
    }
    cleaned[key] = value;
  }
  return cleaned;
}
