/**
 * Declarative filterable fields per Elasticsearch index for the search table details
 * column (and optionally SystemSidebar). Single source of truth for esField + kind
 * used with URL `df` and classic Elasticsearch queries.
 *
 * Cross-index note: a term on a field only matches documents that index that field;
 * other indices are excluded from hits when that filter is active.
 */

import {
  getEvtxChannel,
  getEvtxEventId,
  type EvtxHitSource,
} from '@/lib/evtx-normalize';

export type EsFieldKind = 'string' | 'boolean' | 'number';

/** Loose document shape from _source for extractors */
export type ArtifactSource = Record<string, unknown>;

export interface FilterableFieldDef<S extends ArtifactSource = ArtifactSource> {
  id: string;
  esField: string;
  esKind: EsFieldKind;
  chipLabel: string;
  /** When set, used as the pill text instead of `chipLabel` (e.g. Defender detection subtype). */
  chipLabelText?: (source: S) => string;
  filterValue: (source: S) => string;
  displayValue?: (source: S) => string;
  when?: (source: S) => boolean;
  /** When false, only the chip is shown (no monospace value beside). Default true. */
  showDisplayBeside?: boolean;
  pillClassName: string;
  ariaLabel: (source: S) => string;
}

export function registryValueNameDisplay(s: ArtifactSource): string {
  const vn = s.value_name;
  return vn != null && String(vn).trim() !== '' ? String(vn) : '(Default)';
}

export function registryKeyPathDisplay(s: ArtifactSource): string {
  const kp = s.key_path;
  return kp != null && String(kp).trim() !== '' ? String(kp) : '(Orphaned)';
}

/** Indexed `type` field: `key` | `value` */
export function registryTypeFilterValue(s: ArtifactSource): string {
  const t = s.type;
  return t != null && String(t).trim() !== '' ? String(t) : '';
}

export function registryTypeDisplay(s: ArtifactSource): string {
  return s.type === 'key' ? 'Registry Key' : 'Registry Value';
}

/** Parse Action/Dir/Name/App from raw FirewallRules REG_SZ when fw_* not indexed yet. */
export function parseFirewallRuleDataFields(s: ArtifactSource): {
  action?: string;
  dir?: string;
  name?: string;
  app?: string;
  protocol?: string;
} {
  const raw = String(s.data ?? '').replace(/\x00/g, '');
  const out: Record<string, string> = {};
  for (const part of raw.split('|')) {
    if (!part.includes('=')) continue;
    const [k, ...rest] = part.split('=');
    const key = k.trim();
    const val = rest.join('=').trim();
    if (key && val) out[key] = val;
  }
  const proto = out.Protocol;
  let protocolName = proto;
  if (proto === '6') protocolName = 'TCP';
  else if (proto === '17') protocolName = 'UDP';
  else if (proto === '1') protocolName = 'ICMP';
  return {
    action: out.Action,
    dir: out.Dir,
    name: out.Name,
    app: out.App,
    protocol: protocolName,
  };
}

export const REGISTRY_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'registry-type',
    esField: 'type',
    esKind: 'string',
    chipLabel: 'Type',
    filterValue: registryTypeFilterValue,
    displayValue: registryTypeDisplay,
    when: (s) => registryTypeFilterValue(s) !== '',
    pillClassName:
      'bg-slate-100 text-slate-800 dark:bg-slate-800/60 dark:text-slate-100 text-xs',
    ariaLabel: (s) => `Filter type; row value: ${registryTypeFilterValue(s)}`,
  },
  {
    id: 'registry-value_name',
    esField: 'value_name',
    esKind: 'string',
    chipLabel: 'Value Name',
    filterValue: registryValueNameDisplay,
    displayValue: registryValueNameDisplay,
    pillClassName: 'bg-purple-100 text-purple-800 dark:bg-purple-500/15 dark:text-purple-300 dark:border dark:border-purple-500/30 text-xs',
    ariaLabel: (s) => `Filter value_name; row value: ${registryValueNameDisplay(s)}`,
  },
  {
    id: 'registry-is_deleted',
    esField: 'is_deleted',
    esKind: 'boolean',
    chipLabel: 'Deleted',
    filterValue: () => 'true',
    when: (s) => !!s.is_deleted,
    showDisplayBeside: false,
    pillClassName: 'bg-red-100 text-red-800 dark:bg-rose-500/15 dark:text-rose-300 dark:border dark:border-rose-500/30 text-xs',
    ariaLabel: () => 'Filter deleted registry records',
  },
    {
    id: 'registry-key_path',
    esField: 'key_path',
    esKind: 'string',
    chipLabel: 'Key Path',
    filterValue: registryKeyPathDisplay,
    displayValue: registryKeyPathDisplay,
    pillClassName:
      'bg-slate-100 text-slate-800 dark:bg-slate-800/60 dark:text-slate-100 text-xs',
    ariaLabel: (s) => `Filter key_path; row value: ${registryKeyPathDisplay(s)}`,
  },
  {
    id: 'registry-hive_source',
    esField: 'hive_source',
    esKind: 'string',
    chipLabel: 'Hive source',
    filterValue: (s) => String(s.hive_source ?? ''),
    displayValue: (s) => String(s.hive_source ?? ''),
    when: (s) => !!s.hive_source,
    pillClassName: 'bg-amber-100 text-amber-900 dark:bg-amber-500/15 dark:text-amber-300 dark:border dark:border-amber-500/30 text-xs',
    ariaLabel: (s) => `Filter hive_source; row value: ${String(s.hive_source ?? '')}`,
  },
  {
    id: 'registry-recovered_from_logs',
    esField: 'recovered_from_logs',
    esKind: 'boolean',
    chipLabel: 'Log replay',
    filterValue: () => 'true',
    when: (s) => s.recovered_from_logs === true,
    showDisplayBeside: false,
    pillClassName: 'bg-cyan-100 text-cyan-900 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border dark:border-cyan-500/30 text-xs',
    ariaLabel: () => 'Filter registry records recovered from transaction logs',
  },
  {
    id: 'registry-truncated_scan',
    esField: 'truncated_scan',
    esKind: 'boolean',
    chipLabel: 'Truncated scan',
    filterValue: () => 'true',
    when: (s) => s.truncated_scan === true,
    showDisplayBeside: false,
    pillClassName: 'bg-orange-100 text-orange-900 dark:bg-orange-500/15 dark:text-orange-300 dark:border dark:border-orange-500/30 text-xs',
    ariaLabel: () => 'Filter registry records from truncated cell scan',
  },
];

export const USNJRNL_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'usnjrnl-reason',
    esField: 'unmapped.reason.keyword',
    esKind: 'string',
    chipLabel: 'Reason',
    filterValue: (s) => usnReasonFromSource(s),
    displayValue: (s) => usnReasonFromSource(s),
    pillClassName: 'bg-purple-100 text-purple-800 dark:bg-purple-500/15 dark:text-purple-300 dark:border dark:border-purple-500/30 text-xs',
    ariaLabel: (s) => `Filter reason; row value: ${usnReasonFromSource(s)}`,
  },
];

/** OCSF File System Activity USN fields with legacy fallbacks. */
export function usnFilenameFromSource(s: ArtifactSource): string {
  const file = s.file as { name?: string } | undefined;
  if (file?.name && String(file.name).trim()) return String(file.name);
  if (s.filename != null && String(s.filename).trim()) return String(s.filename);
  return 'Unknown file';
}

export function usnReasonFromSource(s: ArtifactSource): string {
  const um = s.unmapped as Record<string, unknown> | undefined;
  const r = um?.reason ?? s.reason;
  if (r != null && String(r).trim() !== '') return String(r);
  return 'Unknown reason';
}

export function usnAttributesFromSource(s: ArtifactSource): string {
  const um = s.unmapped as Record<string, unknown> | undefined;
  const a = um?.fileAttributes ?? s.fileAttributes;
  if (a != null && String(a).trim() !== '') return String(a);
  return 'No attributes';
}

export function usnMftReferenceFromSource(s: ArtifactSource): string {
  const um = (s.unmapped as Record<string, unknown> | undefined) || {};
  const top = s.reference_number;
  if (top != null && String(top).trim() !== '') return String(top);
  if (um.reference_number != null && String(um.reference_number).trim() !== '') {
    return String(um.reference_number);
  }
  if (um.mft_reference != null && String(um.mft_reference).trim() !== '') {
    return String(um.mft_reference);
  }
  const entry = um.mftEntryNumber ?? s.mftEntryNumber;
  const seq = um.mftSeqNumber ?? s.mftSeqNumber;
  if (entry != null && seq != null) return `${entry}-${seq}`;
  return '';
}

/** Alias: same MFT entry-sequence resolution for MFT / USN / shellbags / logfile sources. */
export function ntfsReferenceFromSource(s: ArtifactSource): string {
  return usnMftReferenceFromSource(s);
}

export function logfileRedoFromSource(s: ArtifactSource): string {
  const um = s.unmapped as Record<string, unknown> | undefined;
  const r = um?.redo_operation;
  if (r != null && String(r).trim() !== '') return String(r);
  return '';
}

export function logfileLsnFromSource(s: ArtifactSource): string {
  const um = s.unmapped as Record<string, unknown> | undefined;
  if (um?.lsn == null) return '';
  return String(um.lsn);
}

export function logfileParentFrsFromSource(s: ArtifactSource): string {
  const um = (s.unmapped as Record<string, unknown> | undefined) || {};
  if (um.parent_reference_number != null && String(um.parent_reference_number).trim() !== '') {
    return String(um.parent_reference_number);
  }
  if (um.pMftEntryNumber != null && String(um.pMftEntryNumber).trim() !== '') {
    return String(um.pMftEntryNumber);
  }
  return '';
}

export const LOGFILE_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'logfile-reference_number',
    esField: 'reference_number',
    esKind: 'string',
    chipLabel: 'MFT ref',
    filterValue: (s) => ntfsReferenceFromSource(s),
    displayValue: (s) => {
      const ref = ntfsReferenceFromSource(s);
      return ref ? `MFT: ${ref}` : '';
    },
    when: (s) => {
      const ref = ntfsReferenceFromSource(s);
      return ref !== '' && ref !== '0-0';
    },
    pillClassName: 'bg-green-100 text-green-800 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border dark:border-emerald-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter reference_number; row value: ${ntfsReferenceFromSource(s)}`,
  },
  {
    id: 'logfile-redo',
    esField: 'unmapped.redo_operation',
    esKind: 'string',
    chipLabel: 'Redo',
    filterValue: (s) => logfileRedoFromSource(s),
    displayValue: (s) => logfileRedoFromSource(s),
    when: (s) => logfileRedoFromSource(s) !== '',
    pillClassName: 'bg-cyan-100 text-cyan-800 dark:bg-cyan-500/15 dark:text-cyan-300 dark:border dark:border-cyan-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter unmapped.redo_operation; row value: ${logfileRedoFromSource(s)}`,
  },
  {
    id: 'logfile-lsn',
    esField: 'unmapped.lsn',
    esKind: 'number',
    chipLabel: 'LSN',
    filterValue: (s) => logfileLsnFromSource(s),
    displayValue: (s) => {
      const lsn = logfileLsnFromSource(s);
      return lsn ? `LSN ${lsn}` : '';
    },
    when: (s) => logfileLsnFromSource(s) !== '',
    pillClassName: 'bg-slate-100 text-slate-800 dark:bg-slate-700/40 dark:text-slate-200 dark:border dark:border-slate-500/30 text-xs',
    ariaLabel: (s) => `Filter unmapped.lsn; row value: ${logfileLsnFromSource(s)}`,
  },
  {
    id: 'logfile-parent-frs',
    esField: 'unmapped.pMftEntryNumber',
    esKind: 'number',
    chipLabel: 'Parent FRS',
    filterValue: (s) => logfileParentFrsFromSource(s),
    displayValue: (s) => {
      const parent = logfileParentFrsFromSource(s);
      return parent ? `parent ${parent}` : '';
    },
    when: (s) => logfileParentFrsFromSource(s) !== '',
    pillClassName: 'bg-teal-100 text-teal-800 dark:bg-teal-500/15 dark:text-teal-300 dark:border dark:border-teal-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter unmapped.pMftEntryNumber; row value: ${logfileParentFrsFromSource(s)}`,
  },
];

export const SHELLBAGS_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'shellbags-shell_type',
    esField: 'unmapped.shell_type',
    esKind: 'string',
    chipLabel: 'Shell type',
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const st = u?.shell_type;
      return st != null && String(st).trim() !== '' ? String(st) : 'Unknown';
    },
    displayValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const st = u?.shell_type;
      return st != null && String(st).trim() !== '' ? String(st) : 'Unknown';
    },
    pillClassName: 'bg-blue-100 text-blue-800 dark:bg-blue-500/15 dark:text-blue-300 dark:border dark:border-blue-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const st = u?.shell_type;
      const d =
        st != null && String(st).trim() !== '' ? String(st) : 'Unknown';
      return `Filter unmapped.shell_type; row value: ${d}`;
    },
  },
  {
    id: 'shellbags-mft_reference',
    esField: 'unmapped.mft_reference',
    esKind: 'string',
    chipLabel: 'MFT ref',
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return String(u?.mft_reference ?? '');
    },
    displayValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const ref = String(u?.mft_reference ?? '');
      return ref ? `MFT: ${ref}` : '';
    },
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const ref = String(u?.mft_reference ?? '');
      return ref !== '' && ref !== '0-0';
    },
    pillClassName: 'bg-green-100 text-green-800 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border dark:border-emerald-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return `Filter unmapped.mft_reference; row value: ${String(u?.mft_reference ?? '')}`;
    },
  },
  {
    id: 'shellbags-has_been_explored',
    esField: 'unmapped.has_been_explored',
    esKind: 'boolean',
    chipLabel: 'Explored',
    filterValue: () => 'true',
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return !!u?.has_been_explored;
    },
    showDisplayBeside: false,
    pillClassName: 'bg-orange-100 text-orange-800 dark:bg-orange-500/15 dark:text-orange-300 dark:border dark:border-orange-500/30 text-xs',
    ariaLabel: () => 'Filter explored shellbag paths',
  },
  {
    id: 'shellbags-mru_position',
    esField: 'unmapped.mru_position',
    esKind: 'number',
    chipLabel: 'MRU',
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const n = u?.mru_position;
      return n != null && typeof n === 'number' ? String(n) : String(n ?? '');
    },
    displayValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const n = u?.mru_position;
      const v = typeof n === 'number' ? n : -1;
      return v >= 0 ? `MRU: ${v}` : '';
    },
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const n = u?.mru_position;
      return typeof n === 'number' && n >= 0;
    },
    pillClassName: 'bg-purple-100 text-purple-800 dark:bg-purple-500/15 dark:text-purple-300 dark:border dark:border-purple-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return `Filter unmapped.mru_position; row value: ${String(u?.mru_position ?? '')}`;
    },
  },
];

/**
 * EVTX: primary ES paths are `metadata.event_code` / `metadata.log_name` (OCSF).
 * `field-filters.ts` also matches legacy `unmapped.event_id` / `unmapped.channel`
 * in the same clause (bool.should). Old `df` URLs using unmapped.* still work.
 */
export const EVTX_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'evtx-event_id',
    esField: 'metadata.event_code',
    esKind: 'string',
    chipLabel: 'Event ID',
    filterValue: (s) => {
      const id = getEvtxEventId(s as EvtxHitSource);
      return id != null ? String(id) : '';
    },
    displayValue: (s) => {
      const id = getEvtxEventId(s as EvtxHitSource);
      return id != null ? String(id) : 'N/A';
    },
    when: (s) => getEvtxEventId(s as EvtxHitSource) != null,
    pillClassName:
      'bg-purple-100 text-purple-900 dark:bg-purple-900/50 dark:text-purple-100 text-xs',
    ariaLabel: (s) => {
      const id = getEvtxEventId(s as EvtxHitSource);
      return `Filter Event ID; row value: ${id != null ? String(id) : 'N/A'}`;
    },
  },
  {
    id: 'evtx-channel',
    esField: 'metadata.log_name',
    esKind: 'string',
    chipLabel: 'Channel',
    filterValue: (s) => {
      const ch = getEvtxChannel(s as EvtxHitSource);
      return ch != null && ch.trim() !== '' ? ch.trim() : '';
    },
    displayValue: (s) => {
      const ch = getEvtxChannel(s as EvtxHitSource);
      return ch != null && ch.trim() !== '' ? ch.trim() : '—';
    },
    when: (s) => {
      const ch = getEvtxChannel(s as EvtxHitSource);
      return ch != null && ch.trim() !== '';
    },
    pillClassName:
      'bg-violet-100 text-violet-900 dark:bg-violet-900/45 dark:text-violet-100 text-xs',
    ariaLabel: (s) => {
      const ch = getEvtxChannel(s as EvtxHitSource) ?? '';
      return `Filter channel; row value: ${ch}`;
    },
  },
  {
    id: 'evtx-recovered',
    esField: 'unmapped.evtx_recovered',
    esKind: 'boolean',
    chipLabel: 'Recovered (Slack)',
    filterValue: () => 'true',
    showDisplayBeside: false,
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return u?.evtx_recovered === true;
    },
    pillClassName:
      'bg-amber-100 text-amber-900 dark:bg-amber-900/45 dark:text-amber-100 text-xs',
    ariaLabel: () => 'Filter EVTX events recovered from chunk slack space',
  },
];

function defenderUnmappedEventType(s: ArtifactSource): string | undefined {
  const u = s.unmapped as Record<string, unknown> | undefined;
  return (u?.event_type ?? s.event_type) as string | undefined;
}

function defenderDetectionTypeLabel(s: ArtifactSource): string {
  const u = s.unmapped as Record<string, unknown> | undefined;
  const detType = (u?.detection_type ?? s.detection_type) as string | undefined;
  return detType === 'process'
    ? 'Process'
    : detType === 'cmdline'
      ? 'CmdLine'
      : 'File';
}

function mftUnmapped(s: ArtifactSource): Record<string, unknown> {
  return (s.unmapped as Record<string, unknown> | undefined) || {};
}

function mftUnmappedString(s: ArtifactSource, key: string): string {
  const v = mftUnmapped(s)[key];
  return v != null && String(v).trim() !== '' ? String(v).trim() : '';
}

export const MFT_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'mft-is_ads',
    esField: 'unmapped.is_ads',
    esKind: 'boolean',
    chipLabel: 'ADS',
    filterValue: () => 'true',
    when: (s) => !!mftUnmapped(s).is_ads,
    showDisplayBeside: false,
    pillClassName: 'bg-amber-100 text-amber-900 dark:bg-amber-500/15 dark:text-amber-300 dark:border dark:border-amber-500/30 text-xs',
    ariaLabel: () => 'Filter alternate data stream documents',
  },
  {
    id: 'mft-has_ads',
    esField: 'unmapped.has_ads',
    esKind: 'boolean',
    chipLabel: 'Has ADS',
    filterValue: () => 'true',
    when: (s) => !!mftUnmapped(s).has_ads && !mftUnmapped(s).is_ads,
    showDisplayBeside: false,
    pillClassName: 'bg-amber-100 text-amber-900 dark:bg-amber-500/15 dark:text-amber-300 dark:border dark:border-amber-500/30 text-xs',
    ariaLabel: () => 'Filter parent files that have alternate data streams',
  },
  {
    id: 'mft-stream_name',
    esField: 'unmapped.stream_name',
    esKind: 'string',
    chipLabel: 'Stream',
    filterValue: (s) => mftUnmappedString(s, 'stream_name'),
    displayValue: (s) => mftUnmappedString(s, 'stream_name'),
    when: (s) => mftUnmappedString(s, 'stream_name') !== '',
    pillClassName: 'bg-orange-100 text-orange-900 dark:bg-orange-500/15 dark:text-orange-300 dark:border dark:border-orange-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter unmapped.stream_name; row value: ${mftUnmappedString(s, 'stream_name')}`,
  },
  {
    id: 'mft-zone_id',
    esField: 'unmapped.zone_id',
    esKind: 'string',
    chipLabel: 'ZoneId',
    filterValue: (s) => mftUnmappedString(s, 'zone_id'),
    displayValue: (s) => mftUnmappedString(s, 'zone_id'),
    when: (s) => mftUnmappedString(s, 'zone_id') !== '',
    pillClassName: 'bg-rose-100 text-rose-900 dark:bg-rose-500/15 dark:text-rose-300 dark:border dark:border-rose-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter unmapped.zone_id; row value: ${mftUnmappedString(s, 'zone_id')}`,
  },
  {
    id: 'mft-host_url',
    esField: 'unmapped.host_url',
    esKind: 'string',
    chipLabel: 'HostUrl',
    filterValue: (s) => mftUnmappedString(s, 'host_url'),
    displayValue: (s) => mftUnmappedString(s, 'host_url'),
    when: (s) => mftUnmappedString(s, 'host_url') !== '',
    pillClassName: 'bg-sky-100 text-sky-900 dark:bg-sky-500/15 dark:text-sky-300 dark:border dark:border-sky-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter unmapped.host_url; row value: ${mftUnmappedString(s, 'host_url')}`,
  },
  {
    id: 'mft-reference_number',
    esField: 'reference_number',
    esKind: 'string',
    chipLabel: 'MFT ref',
    filterValue: (s) => ntfsReferenceFromSource(s),
    displayValue: (s) => {
      const ref = ntfsReferenceFromSource(s);
      return ref ? `MFT: ${ref}` : '';
    },
    when: (s) => {
      const ref = ntfsReferenceFromSource(s);
      return ref !== '' && ref !== '0-0';
    },
    pillClassName: 'bg-green-100 text-green-800 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border dark:border-emerald-500/30 text-xs',
    ariaLabel: (s) =>
      `Filter reference_number; row value: ${ntfsReferenceFromSource(s)}`,
  },
];

export const DEFENDER_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'defender-detection_type',
    esField: 'detection_type',
    esKind: 'string',
    chipLabel: 'Detection',
    chipLabelText: defenderDetectionTypeLabel,
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return String(u?.detection_type ?? s.detection_type ?? '');
    },
    displayValue: defenderDetectionTypeLabel,
    when: (s) => {
      const ev = defenderUnmappedEventType(s);
      return ev === 'Detection' || ev === 'Detection_add';
    },
    showDisplayBeside: false,
    pillClassName: 'bg-blue-100 text-blue-800 dark:bg-blue-500/15 dark:text-blue-300 dark:border dark:border-blue-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const detType = String(u?.detection_type ?? s.detection_type ?? '');
      return `Filter by detection type ${detType}`;
    },
  },
  {
    id: 'defender-service_name',
    esField: 'service_name',
    esKind: 'string',
    chipLabel: 'Service',
    chipLabelText: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return String(u?.service_name ?? s.service_name ?? '');
    },
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return String(u?.service_name ?? s.service_name ?? '');
    },
    when: (s) => {
      if (defenderUnmappedEventType(s) !== 'Service') return false;
      const u = s.unmapped as Record<string, unknown> | undefined;
      const name = String(u?.service_name ?? s.service_name ?? '').trim();
      return name.length > 0;
    },
    showDisplayBeside: false,
    pillClassName: 'bg-blue-100 text-blue-800 dark:bg-blue-500/15 dark:text-blue-300 dark:border dark:border-blue-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const name = String(u?.service_name ?? s.service_name ?? '');
      return `Filter by service name ${name}`;
    },
  },
];

export const LNK_FILTERABLE_FIELDS: FilterableFieldDef[] = [
  {
    id: 'lnk-file-path',
    esField: 'file.path.keyword',
    esKind: 'string',
    chipLabel: 'Target path',
    filterValue: (s) => {
      const file = s.file as Record<string, unknown> | undefined;
      return file?.path != null ? String(file.path) : '';
    },
    displayValue: (s) => {
      const file = s.file as Record<string, unknown> | undefined;
      return file?.path != null ? String(file.path) : '';
    },
    when: (s) => {
      const file = s.file as Record<string, unknown> | undefined;
      return file?.path != null && String(file.path).trim() !== '';
    },
    pillClassName: 'bg-sky-100 text-sky-800 dark:bg-sky-500/15 dark:text-sky-300 dark:border dark:border-sky-500/30 text-xs',
    ariaLabel: (s) => {
      const file = s.file as Record<string, unknown> | undefined;
      return `Filter file.path; row value: ${String(file?.path ?? '')}`;
    },
  },
  {
    id: 'lnk-mft_reference',
    esField: 'unmapped.mft_reference',
    esKind: 'string',
    chipLabel: 'MFT ref',
    filterValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return String(u?.mft_reference ?? '');
    },
    displayValue: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const ref = String(u?.mft_reference ?? '');
      return ref ? `MFT: ${ref}` : '';
    },
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const ref = String(u?.mft_reference ?? '');
      return ref !== '' && ref !== '0-0';
    },
    pillClassName: 'bg-green-100 text-green-800 dark:bg-emerald-500/15 dark:text-emerald-300 dark:border dark:border-emerald-500/30 text-xs',
    ariaLabel: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return `Filter unmapped.mft_reference; row value: ${String(u?.mft_reference ?? '')}`;
    },
  },
  {
    id: 'lnk-recovered',
    esField: 'unmapped.recovered_from_mft_resident',
    esKind: 'boolean',
    chipLabel: 'Recovered',
    filterValue: () => 'true',
    displayValue: () => 'Recovered',
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      return u?.recovered_from_mft_resident === true;
    },
    pillClassName: 'bg-amber-100 text-amber-900 dark:bg-amber-500/15 dark:text-amber-300 dark:border dark:border-amber-500/30 text-xs',
    ariaLabel: () => 'Filter recovered_from_mft_resident; row value: true',
  },
  {
    id: 'lnk-is_deleted',
    esField: 'unmapped.is_deleted',
    esKind: 'boolean',
    chipLabel: 'Deleted MFT',
    filterValue: () => 'true',
    displayValue: () => 'Deleted MFT',
    when: (s) => {
      const u = s.unmapped as Record<string, unknown> | undefined;
      const raw = u?.is_deleted ?? u?.IsDeleted;
      return raw === true || String(raw ?? '').toLowerCase() === 'true';
    },
    pillClassName: 'bg-red-100 text-red-800 dark:bg-rose-500/15 dark:text-rose-300 dark:border dark:border-rose-500/30 text-xs',
    ariaLabel: () => 'Filter is_deleted; row value: true',
  },
];

/** Index name (_index) → filterable field definitions for the details column chip row */
export const ARTIFACT_FILTERABLE_FIELDS: Record<string, FilterableFieldDef[]> = {
  registry: REGISTRY_FILTERABLE_FIELDS,
  usnjrnl: USNJRNL_FILTERABLE_FIELDS,
  shellbags: SHELLBAGS_FILTERABLE_FIELDS,
  lnk: LNK_FILTERABLE_FIELDS,
  evtx: EVTX_FILTERABLE_FIELDS,
  defender: DEFENDER_FILTERABLE_FIELDS,
  mft: MFT_FILTERABLE_FIELDS,
  logfile: LOGFILE_FILTERABLE_FIELDS,
};

/** Build field-kind map entries from all artifact defs (esField → kind for ES clauses). */
export function buildDetailFieldKindsFromArtifactRegistry(): Record<
  string,
  EsFieldKind
> {
  const out: Record<string, EsFieldKind> = {};
  for (const defs of Object.values(ARTIFACT_FILTERABLE_FIELDS)) {
    for (const d of defs) {
      if (d.esKind === 'boolean') {
        out[d.esField] = 'boolean';
      } else if (d.esKind === 'number') {
        out[d.esField] = 'number';
      } else {
        out[d.esField] = 'string';
      }
    }
  }
  return out;
}
