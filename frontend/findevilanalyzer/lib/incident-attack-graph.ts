import type { SearchResult } from '@/components/SearchResults';
import { getArtifactInfo, resolveArtifactIndexForDetails } from '@/lib/artifacts';
import { getEvtxChannel, getEvtxEventId } from '@/lib/evtx-normalize';
import {
  extractEventPlainSummary,
  formatCompactHostName,
  formatGapDuration,
  formatIncidentUtcTime,
  formatIncidentUtcTimestamp,
  getIncidentUtcDatePart,
  isSentinelTimestamp,
  parseIncidentTimestampMs,
} from '@/lib/incident-timeline-model';
import type {
  IncidentGraphState,
  IncidentMilestone,
  NodeRoleBadge,
  OverlayDetectionFinding,
} from '@/lib/incident-timeline-phase2-api';
import type { InvestigationCase } from '@/lib/investigation-cases-api';
import type { LatestCommentPreview } from '@/lib/record-comment-keys';
import { recordCommentPresenceKey } from '@/lib/record-comment-keys';

export type AttackTactic =
  | 'initial_access'
  | 'execution'
  | 'persistence'
  | 'discovery'
  | 'lateral_movement'
  | 'defense_evasion'
  | 'exfiltration'
  | 'activity';

export type AttackNodeKind = 'external' | 'observed' | 'host';

export interface TacticMeta {
  key: AttackTactic;
  label: string;
  shortLabel: string;
  badgeClass: string;
  strokeHex: string;
  bgHex: string;
  textHex: string;
}

export const ATTACK_TACTICS: Record<AttackTactic, TacticMeta> = {
  initial_access: {
    key: 'initial_access',
    label: 'Initial Access / C2',
    shortLabel: 'Initial / C2',
    badgeClass: 'border-sky-500/40 bg-sky-500/15 text-sky-300',
    strokeHex: '#38bdf8',
    bgHex: 'rgba(14, 165, 233, 0.16)',
    textHex: '#7dd3fc',
  },
  execution: {
    key: 'execution',
    label: 'Execution',
    shortLabel: 'Execution',
    badgeClass: 'border-orange-500/40 bg-orange-500/15 text-orange-300',
    strokeHex: '#fb923c',
    bgHex: 'rgba(249, 115, 22, 0.16)',
    textHex: '#fdba74',
  },
  persistence: {
    key: 'persistence',
    label: 'Persistence',
    shortLabel: 'Persistence',
    badgeClass: 'border-violet-500/40 bg-violet-500/15 text-violet-300',
    strokeHex: '#a78bfa',
    bgHex: 'rgba(139, 92, 246, 0.18)',
    textHex: '#c4b5fd',
  },
  discovery: {
    key: 'discovery',
    label: 'Discovery',
    shortLabel: 'Discovery',
    badgeClass: 'border-amber-500/40 bg-amber-500/15 text-amber-300',
    strokeHex: '#fbbf24',
    bgHex: 'rgba(245, 158, 11, 0.16)',
    textHex: '#fcd34d',
  },
  lateral_movement: {
    key: 'lateral_movement',
    label: 'Lateral Movement',
    shortLabel: 'Lateral',
    badgeClass: 'border-rose-500/40 bg-rose-500/15 text-rose-300',
    strokeHex: '#fb7185',
    bgHex: 'rgba(244, 63, 94, 0.18)',
    textHex: '#fda4af',
  },
  defense_evasion: {
    key: 'defense_evasion',
    label: 'Defense Evasion / Impact',
    shortLabel: 'Evasion / Impact',
    badgeClass: 'border-red-500/45 bg-red-500/15 text-red-300',
    strokeHex: '#f87171',
    bgHex: 'rgba(239, 68, 68, 0.18)',
    textHex: '#fca5a5',
  },
  exfiltration: {
    key: 'exfiltration',
    label: 'Exfiltration',
    shortLabel: 'Exfil',
    badgeClass: 'border-fuchsia-500/40 bg-fuchsia-500/15 text-fuchsia-300',
    strokeHex: '#e879f9',
    bgHex: 'rgba(217, 70, 239, 0.18)',
    textHex: '#f0abfc',
  },
  activity: {
    key: 'activity',
    label: 'Tagged Activity',
    shortLabel: 'Activity',
    badgeClass: 'border-slate-500/40 bg-slate-500/15 text-slate-300',
    strokeHex: '#94a3b8',
    bgHex: 'rgba(148, 163, 184, 0.16)',
    textHex: '#cbd5e1',
  },
};

export const TACTIC_ORDER: AttackTactic[] = [
  'initial_access',
  'execution',
  'persistence',
  'discovery',
  'lateral_movement',
  'defense_evasion',
  'exfiltration',
  'activity',
];

export interface AttackGraphSystemInput {
  id: number;
  name: string;
  hostname?: string;
  ip_address?: string;
}

export type AttackNodeOrigin = 'verified' | 'detection' | 'case' | 'manual';

export interface AttackGraphOptions {
  milestones?: IncidentMilestone[];
  graphState?: IncidentGraphState | null;
  overlayDetections?: OverlayDetectionFinding[];
  overlayCases?: InvestigationCase[];
}

export interface AttackNodeModel {
  id: string;
  label: string;
  subtitle: string;
  kind: AttackNodeKind;
  origin: AttackNodeOrigin;
  isCollected: boolean;
  badge?: NodeRoleBadge;
  note?: string;
  inChecklist?: boolean;
  rawHostNames: string[];
  ips: string[];
  maliciousCount: number;
  suspiciousCount: number;
  tactics: AttackTactic[];
  tools: string[];
  accounts: string[];
  events: SearchResult[];
  firstSeenMs: number | null;
  lastSeenMs: number | null;
  column: 0 | 1 | 2 | 3;
  x: number;
  y: number;
}

export interface AttackEdgeModel {
  id: string;
  sourceId: string;
  targetId: string;
  protocol: string;
  tactic: AttackTactic;
  origin: AttackNodeOrigin;
  isCustom?: boolean;
  customEdgeId?: string;
  milestoneId?: number;
  accounts: string[];
  count: number;
  stepNumbers: number[];
  firstStep: number;
  firstSeenMs: number | null;
  lastSeenMs: number | null;
  isMalicious: boolean;
  parallelIndex: number;
  parallelCount: number;
  events: SearchResult[];
}

export interface AttackReplayStep {
  stepNumber: number;
  timestampMs: number;
  timestampLabel: string;
  tactic: AttackTactic;
  title: string;
  subtitle: string;
  nodeIds: string[];
  edgeIds: string[];
  isMilestone?: boolean;
  milestoneId?: number;
  event?: SearchResult;
}

export interface AttackGraphData {
  nodes: AttackNodeModel[];
  edges: AttackEdgeModel[];
  replaySteps: AttackReplayStep[];
  presentTactics: AttackTactic[];
}

export const ATTACK_NODE_WIDTH = 276;
export const ATTACK_NODE_HEIGHT = 112;
const COLUMN_GAP_X = 480;
const ROW_GAP_Y = 168;
const CANVAS_PAD_X = 48;
const CANVAS_PAD_Y = 64;

const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const RMM_TOOLS: Array<{ match: RegExp; label: string; relayLabel: string }> = [
  { match: /screenconnect|connectwise\s*control/i, label: 'ScreenConnect', relayLabel: 'ScreenConnect Relay' },
  { match: /anydesk/i, label: 'AnyDesk', relayLabel: 'AnyDesk Relay' },
  { match: /splashtop/i, label: 'Splashtop', relayLabel: 'Splashtop Relay' },
  { match: /teamviewer/i, label: 'TeamViewer', relayLabel: 'TeamViewer Relay' },
  { match: /rustdesk/i, label: 'RustDesk', relayLabel: 'RustDesk Relay' },
  { match: /meshagent|meshcentral/i, label: 'MeshAgent', relayLabel: 'MeshCentral Relay' },
  { match: /\batera\b/i, label: 'Atera', relayLabel: 'Atera Relay' },
];
const DISCOVERY_TOOLS: Array<{ match: RegExp; label: string }> = [
  { match: /netscan/i, label: 'netscan.exe' },
  { match: /adfind/i, label: 'AdFind' },
  { match: /bloodhound|sharphound/i, label: 'SharpHound' },
  { match: /\bnltest\b/i, label: 'nltest' },
  { match: /nbtscan/i, label: 'nbtscan' },
  { match: /masscan/i, label: 'masscan' },
  { match: /\bnmap\b/i, label: 'nmap' },
];
const EXFIL_TOOLS: Array<{ match: RegExp; label: string }> = [
  { match: /rclone/i, label: 'rclone' },
  { match: /megasync|megacmd/i, label: 'MEGA' },
  { match: /winscp/i, label: 'WinSCP' },
  { match: /filezilla/i, label: 'FileZilla' },
  { match: /azcopy/i, label: 'AzCopy' },
];

export function isValidIpv4(value: string | null | undefined): boolean {
  if (!value) return false;
  const m = IPV4_RE.exec(value.trim());
  if (!m) return false;
  return m.slice(1).every((part) => {
    const n = Number(part);
    return n >= 0 && n <= 255;
  });
}

export function isLoopbackOrPlaceholder(value: string | null | undefined): boolean {
  const v = String(value || '').trim().toLowerCase();
  return !v || v === '-' || v === '::1' || v === '127.0.0.1' || v === '0.0.0.0' || v === 'localhost';
}

export function isPrivateIpv4(ip: string): boolean {
  const m = IPV4_RE.exec(ip.trim());
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 10 || a === 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

export function normalizeHostToken(raw: string | null | undefined): string {
  const cleaned = formatCompactHostName(raw)
    .replace(/^[\\/]+/, '')
    .replace(/[\\/]+$/, '')
    .trim();
  if (!cleaned) return '';
  if (isValidIpv4(cleaned)) return cleaned;
  // Strip DNS domain suffix like `.llcp.com` -> `LELCO1D-MAORTI1`
  const short = cleaned.split('.')[0]?.trim() || cleaned;
  return short.toUpperCase();
}

function getEventDataBlob(source: Record<string, unknown>): Record<string, unknown> {
  const unmapped = (source.unmapped ?? {}) as Record<string, unknown>;
  const evtxData = (unmapped.evtx_event_data ?? {}) as Record<string, unknown>;
  const legacyEvent = (source.Event ?? {}) as Record<string, unknown>;
  const legacyData = (legacyEvent.EventData ?? {}) as Record<string, unknown>;
  return { ...legacyData, ...evtxData };
}

function collectEventText(source: Record<string, unknown>, eventData: Record<string, unknown>): string {
  const parts: string[] = [];
  const pushStr = (v: unknown) => {
    if (typeof v === 'string' && v.trim()) parts.push(v.trim());
  };
  pushStr(source.message);
  pushStr(source.FullPath);
  pushStr(source.key_path);
  pushStr(source.value_name);
  pushStr((source.file as { path?: string } | undefined)?.path);
  pushStr((source.file as { name?: string } | undefined)?.name);
  pushStr((source.process as { name?: string } | undefined)?.name);
  pushStr((source.process as { cmd_line?: string } | undefined)?.cmd_line);
  pushStr(eventData.ServiceName);
  pushStr(eventData.ImagePath);
  pushStr(eventData.ServerName);
  pushStr(eventData.param1);
  pushStr(eventData.param3);
  pushStr(eventData._data_blob);
  if (Array.isArray(eventData._data_raw)) {
    for (const item of eventData._data_raw) pushStr(item);
  }
  return parts.join(' ');
}

function extractRmmMatch(text: string) {
  for (const rmm of RMM_TOOLS) {
    if (rmm.match.test(text)) return rmm;
  }
  return null;
}

function extractAccount(
  source: Record<string, unknown>,
  eventData: Record<string, unknown>
): string | null {
  const actor = (source.actor as { user?: { name?: string; domain?: string } } | undefined)?.user;
  const userData = eventData.UserData as
    | { EventXML?: { Param1?: string; Param2?: string } }
    | undefined;
  const name = String(
    actor?.name ||
      eventData.TargetUserName ||
      userData?.EventXML?.Param1 ||
      eventData.SubjectUserName ||
      ''
  ).trim();
  if (!name || name === '-' || name.toUpperCase() === 'SYSTEM') return null;
  const domain = String(
    actor?.domain || eventData.TargetDomainName || userData?.EventXML?.Param2 || ''
  ).trim();
  if (domain && domain !== '-' && !name.includes('\\')) {
    return `${domain.toUpperCase()}\\${name}`;
  }
  return name;
}

function extractEventIdNumber(source: Record<string, unknown>, indexName: string): number | null {
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  const raw =
    artifactKey === 'evtx'
      ? getEvtxEventId(source)
      : (() => {
          const ev = source.Event as { System?: { EventID?: unknown } } | undefined;
          const id = ev?.System?.EventID;
          if (id != null && typeof id === 'object' && '#text' in id) {
            return (id as { '#text': number | string })['#text'];
          }
          return (source.metadata as { event_code?: unknown } | undefined)?.event_code ?? id;
        })();
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string') {
    const n = Number.parseInt(raw, 10);
    return Number.isNaN(n) ? null : n;
  }
  return null;
}

function parseShareTarget(raw: string): { host: string; share: string } | null {
  const s = raw.trim();
  // Match UNC paths like `\\LA-LLCP-DC01.llcp.com\IPC$`, `\LA-LLCP-DC01.llcp.com\IPC$`, or `//10.1.8.12/c$`
  const unc = /^[\\/]{1,2}([a-zA-Z0-9._-]+)[\\/]([^\\/]+)/.exec(s);
  if (unc) {
    return { host: unc[1], share: unc[2] };
  }
  // Match ShellBags network browse path like `Desktop/Computers and Devices/10.1.8.12/10.1.8.12/c$/...`
  const sb = /Computers and Devices[\\/]+(\d{1,3}(?:\.\d{1,3}){3})(?:[\\/]+\1)?(?:[\\/]+([^\\/]+))?/i.exec(s);
  if (sb) {
    return { host: sb[1], share: sb[2] || 'share' };
  }
  return null;
}

export function classifyEventTactic(event: SearchResult): AttackTactic {
  const source = (event._source ?? {}) as Record<string, unknown>;
  const indexName = event._index ?? '';
  const artifactKey = resolveArtifactIndexForDetails(indexName);
  const eid = extractEventIdNumber(source, indexName);
  const eventData = getEventDataBlob(source);
  const text = collectEventText(source, eventData);
  const path = String(source.FullPath || (source.file as { path?: string } | undefined)?.path || '').trim();
  const rmm = extractRmmMatch(text);
  const srcIp = String(
    (source.src_endpoint as { ip?: string } | undefined)?.ip || eventData.IpAddress || ''
  ).trim();

  if (/quarantine|\.mal$/i.test(path) || eid === 1102 || /vssadmin|bcdedit|ransom/i.test(text)) {
    return 'defense_evasion';
  }
  if (EXFIL_TOOLS.some((t) => t.match.test(text))) {
    return 'exfiltration';
  }
  if (eid === 7045 || eid === 4697 || eid === 4698) {
    return 'persistence';
  }
  if (artifactKey === 'registry' && /\\run|\\services|\\imagepath|currentversion/i.test(text)) {
    return 'persistence';
  }
  if (eid === 1149 || eid === 4648 || eid === 10028) {
    return 'lateral_movement';
  }
  if (eid === 4624) {
    const unmapped = (source.unmapped ?? {}) as Record<string, unknown>;
    const lt = Number(unmapped.logon_type ?? eventData.LogonType ?? 0);
    if (lt === 3 || lt === 10) {
      if (isValidIpv4(srcIp) && !isPrivateIpv4(srcIp) && !isLoopbackOrPlaceholder(srcIp)) {
        return 'initial_access';
      }
      return 'lateral_movement';
    }
  }
  if (artifactKey === 'shellbags' && parseShareTarget(path)) {
    return 'lateral_movement';
  }
  if (rmm && (eid === 100 || eid === 101 || eid === 20)) {
    return 'initial_access';
  }
  if (eid === 30833 || eid === 30830) {
    return 'discovery';
  }
  if (DISCOVERY_TOOLS.some((t) => t.match.test(text))) {
    return 'discovery';
  }
  if (isValidIpv4(srcIp) && !isPrivateIpv4(srcIp) && !isLoopbackOrPlaceholder(srcIp)) {
    return 'initial_access';
  }
  if (artifactKey === 'prefetch' || eid === 4104 || eid === 4688) {
    return 'execution';
  }
  if (artifactKey === 'mft' && /\.(exe|dll|ps1|bat|cmd|msi|vbs)$/i.test(path)) {
    return 'execution';
  }
  return 'activity';
}

function extractToolLabel(event: SearchResult): string | null {
  const source = (event._source ?? {}) as Record<string, unknown>;
  const eventData = getEventDataBlob(source);
  const text = collectEventText(source, eventData);
  const rmm = extractRmmMatch(text);
  if (rmm) return rmm.label;
  for (const d of DISCOVERY_TOOLS) {
    if (d.match.test(text)) return d.label;
  }
  for (const ex of EXFIL_TOOLS) {
    if (ex.match.test(text)) return ex.label;
  }
  const path = String(source.FullPath || (source.file as { path?: string } | undefined)?.path || '').trim();
  if (/quarantine|\.mal$/i.test(path)) return 'Quarantine (.MAL)';
  const procName = String((source.process as { name?: string } | undefined)?.name || '').trim();
  if (procName) return procName;
  if (/\.(exe|ps1|bat|cmd|dll|msi)$/i.test(path)) {
    return path.split(/[\\/]/).pop() || null;
  }
  return null;
}

type HopDraft = {
  sourceRaw: string;
  targetRaw: string;
  sourceKindHint?: AttackNodeKind;
  targetKindHint?: AttackNodeKind;
  protocol: string;
  tactic: AttackTactic;
  account: string | null;
};

function eventTacticSummary(
  event: SearchResult,
  tactic: AttackTactic,
  hop: HopDraft | null,
  hostLabel: string
): { title: string; subtitle: string } {
  const source = (event._source ?? {}) as Record<string, unknown>;
  const eid = extractEventIdNumber(source, event._index ?? '');
  const tool = extractToolLabel(event);
  if (hop) {
    const srcLabel = formatCompactHostName(hop.sourceRaw);
    const dstLabel = formatCompactHostName(hop.targetRaw);
    return {
      title: `${srcLabel} → ${dstLabel}`,
      subtitle: `${hop.protocol}${hop.account ? ` · ${hop.account}` : ''}`,
    };
  }
  if (eid === 7045 || eid === 4697) {
    return {
      title: `${hostLabel}: ${tool || 'Service'} installed`,
      subtitle: `Persistence · EID ${eid}`,
    };
  }
  if (tactic === 'defense_evasion') {
    return {
      title: `${hostLabel}: ${tool || 'Defense / quarantine event'}`,
      subtitle: ATTACK_TACTICS[tactic].label,
    };
  }
  if (tool) {
    return {
      title: `${hostLabel}: ${tool}`,
      subtitle: ATTACK_TACTICS[tactic].label,
    };
  }
  return {
    title: `${hostLabel}: ${ATTACK_TACTICS[tactic].label}`,
    subtitle: eid ? `EID ${eid}` : 'Tagged evidence',
  };
}

function mergeNodeTactic(list: AttackTactic[], tactic: AttackTactic) {
  if (!list.includes(tactic)) list.push(tactic);
  list.sort((a, b) => TACTIC_ORDER.indexOf(a) - TACTIC_ORDER.indexOf(b));
}

export function buildAttackGraph(
  events: SearchResult[],
  systems: AttackGraphSystemInput[] = [],
  options: AttackGraphOptions = {}
): AttackGraphData {
  // Pass 1: build IP <-> canonical hostname unification maps from systems + events.
  const ipToHost = new Map<string, string>();
  const collectedHosts = new Set<string>();
  const hostToIps = new Map<string, Set<string>>();

  const recordHostIp = (hostRaw: string | null | undefined, ipRaw: string | null | undefined) => {
    const ip = String(ipRaw || '').trim();
    const norm = normalizeHostToken(hostRaw);
    if (!norm || isLoopbackOrPlaceholder(norm)) return;
    if (isValidIpv4(ip) && !isLoopbackOrPlaceholder(ip)) {
      if (!isValidIpv4(norm)) {
        ipToHost.set(ip, norm);
        const set = hostToIps.get(norm) ?? new Set<string>();
        set.add(ip);
        hostToIps.set(norm, set);
      }
    }
  };

  for (const sys of systems) {
    const norm = normalizeHostToken(sys.hostname || sys.name);
    if (norm) collectedHosts.add(norm);
    if (sys.name) collectedHosts.add(normalizeHostToken(sys.name));
    recordHostIp(sys.hostname || sys.name, sys.ip_address);
  }

  for (const ev of events) {
    const source = (ev._source ?? {}) as Record<string, unknown>;
    const hostNorm = normalizeHostToken(String(source.system_name || ''));
    if (hostNorm) collectedHosts.add(hostNorm);
    const eventData = getEventDataBlob(source);
    const srcEp = (source.src_endpoint ?? {}) as { ip?: string; hostname?: string; name?: string };
    const dstEp = (source.dst_endpoint ?? {}) as { ip?: string; hostname?: string; name?: string };
    recordHostIp(srcEp.hostname || srcEp.name || String(eventData.WorkstationName || ''), srcEp.ip || String(eventData.IpAddress || ''));
    recordHostIp(dstEp.hostname || dstEp.name, dstEp.ip);
  }

  const resolveCanonicalId = (raw: string, kindHint?: AttackNodeKind): string => {
    if (kindHint === 'external') {
      return `ext:${raw.trim().toLowerCase().replace(/[^a-z0-9._-]+/g, '-')}`;
    }
    const trimmed = raw.trim();
    if (isValidIpv4(trimmed)) {
      if (!isPrivateIpv4(trimmed) && !isLoopbackOrPlaceholder(trimmed)) {
        return `ext:${trimmed}`;
      }
      const mapped = ipToHost.get(trimmed);
      if (mapped) return `host:${mapped}`;
      return `host:${trimmed}`;
    }
    const norm = normalizeHostToken(trimmed);
    return `host:${norm || trimmed.toUpperCase()}`;
  };

  const nodeMap = new Map<string, AttackNodeModel>();
  const edgeMap = new Map<string, AttackEdgeModel>();

  const ensureNode = (
    raw: string,
    opts: { kindHint?: AttackNodeKind; ip?: string | null; rawHostName?: string | null } = {}
  ): AttackNodeModel => {
    const isExtIp = isValidIpv4(raw) && !isPrivateIpv4(raw) && !isLoopbackOrPlaceholder(raw);
    const id = resolveCanonicalId(raw, isExtIp ? 'external' : opts.kindHint);
    let node = nodeMap.get(id);
    if (!node) {
      const displayLabel =
        opts.kindHint === 'external'
          ? raw.trim()
          : isValidIpv4(raw)
            ? ipToHost.get(raw.trim()) || raw.trim()
            : normalizeHostToken(raw) || raw.trim();
      const isCollected =
        opts.kindHint !== 'external' &&
        !isExtIp &&
        collectedHosts.has(normalizeHostToken(displayLabel));
      const kind: AttackNodeKind =
        opts.kindHint === 'external' || isExtIp
          ? 'external'
          : isCollected
            ? 'host'
            : 'observed';
      node = {
        id,
        label: displayLabel,
        subtitle: '',
        kind,
        origin: 'verified',
        isCollected,
        rawHostNames: [],
        ips: [],
        maliciousCount: 0,
        suspiciousCount: 0,
        tactics: [],
        tools: [],
        accounts: [],
        events: [],
        firstSeenMs: null,
        lastSeenMs: null,
        column: 2,
        x: 0,
        y: 0,
      };
      nodeMap.set(id, node);
    }
    if (opts.rawHostName && !node.rawHostNames.includes(opts.rawHostName)) {
      node.rawHostNames.push(opts.rawHostName);
    }
    if (opts.ip && isValidIpv4(opts.ip) && !node.ips.includes(opts.ip)) {
      node.ips.push(opts.ip);
    }
    if (isValidIpv4(raw) && !node.ips.includes(raw.trim())) {
      node.ips.push(raw.trim());
    }
    const knownIps = hostToIps.get(node.label);
    if (knownIps) {
      for (const ip of knownIps) {
        if (!node.ips.includes(ip)) node.ips.push(ip);
      }
    }
    return node;
  };

  const attachEventToNode = (
    node: AttackNodeModel,
    event: SearchResult,
    tactic: AttackTactic,
    tsMs: number | null,
    account: string | null,
    tool: string | null
  ) => {
    const k = `${event._index}:${event._id}`;
    if (!node.events.some((e) => `${e._index}:${e._id}` === k)) {
      node.events.push(event);
      const tags = event._source?.tags ?? [];
      if (tags.includes('m')) node.maliciousCount += 1;
      else if (tags.includes('s')) node.suspiciousCount += 1;
    }
    mergeNodeTactic(node.tactics, tactic);
    if (account && !node.accounts.includes(account)) node.accounts.push(account);
    if (tool && !node.tools.includes(tool) && node.tools.length < 4) node.tools.push(tool);
    if (tsMs !== null && !isSentinelTimestamp(event._source?.['@timestamp'])) {
      node.firstSeenMs = node.firstSeenMs === null ? tsMs : Math.min(node.firstSeenMs, tsMs);
      node.lastSeenMs = node.lastSeenMs === null ? tsMs : Math.max(node.lastSeenMs, tsMs);
    }
  };

  // Sort chronologically for deterministic step numbering & replay.
  const sortedEvents = [...events].sort((a, b) => {
    const aSent = isSentinelTimestamp(a._source?.['@timestamp']);
    const bSent = isSentinelTimestamp(b._source?.['@timestamp']);
    if (aSent !== bSent) return aSent ? 1 : -1;
    const aMs = parseIncidentTimestampMs(a._source?.['@timestamp']) ?? 0;
    const bMs = parseIncidentTimestampMs(b._source?.['@timestamp']) ?? 0;
    return aMs - bMs;
  });

  const replaySteps: AttackReplayStep[] = [];
  const seenMilestoneKeys = new Set<string>();
  const activeNodeIds = new Set<string>();
  const activeEdgeIds = new Set<string>();
  let stepCounter = 0;

  for (const event of sortedEvents) {
    const source = (event._source ?? {}) as Record<string, unknown>;
    const rawHost = String(source.system_name || '').trim();
    if (!rawHost) continue;
    const hostNorm = normalizeHostToken(rawHost);
    const tsRaw = source['@timestamp'] as string | undefined;
    const isSent = isSentinelTimestamp(tsRaw);
    const tsMs = isSent ? null : parseIncidentTimestampMs(tsRaw);
    const indexName = event._index ?? '';
    const artifactKey = resolveArtifactIndexForDetails(indexName);
    const eid = extractEventIdNumber(source, indexName);
    const eventData = getEventDataBlob(source);
    const text = collectEventText(source, eventData);
    const path = String(source.FullPath || (source.file as { path?: string } | undefined)?.path || '').trim();
    const account = extractAccount(source, eventData);
    const tool = extractToolLabel(event);
    const tactic = classifyEventTactic(event);
    const isMal = Array.isArray(source.tags) && source.tags.includes('m');

    const hostNode = ensureNode(rawHost, { rawHostName: rawHost });
    attachEventToNode(hostNode, event, tactic, tsMs, account, tool);

    const hops: HopDraft[] = [];
    const srcEp = (source.src_endpoint ?? {}) as { ip?: string; hostname?: string; name?: string };
    const dstEp = (source.dst_endpoint ?? {}) as { ip?: string; hostname?: string; name?: string };
    const userData = eventData.UserData as { EventXML?: { Param3?: string } } | undefined;

    if (eid === 4624) {
      const unmapped = (source.unmapped ?? {}) as Record<string, unknown>;
      const lt = Number(unmapped.logon_type ?? eventData.LogonType ?? 0);
      if (lt === 3 || lt === 10) {
        const srcIp = String(srcEp.ip || eventData.IpAddress || '').trim();
        const srcName = String(srcEp.hostname || srcEp.name || eventData.WorkstationName || '').trim();
        const srcCandidate =
          !isLoopbackOrPlaceholder(srcName) ? srcName : !isLoopbackOrPlaceholder(srcIp) ? srcIp : '';
        if (srcCandidate && normalizeHostToken(srcCandidate) !== hostNorm) {
          if (isValidIpv4(srcIp) && srcName) recordHostIp(srcName, srcIp);
          hops.push({
            sourceRaw: srcCandidate,
            targetRaw: rawHost,
            protocol: lt === 10 ? 'RDP (4624)' : 'SMB Type 3',
            tactic: isValidIpv4(srcIp) && !isPrivateIpv4(srcIp) ? 'initial_access' : 'lateral_movement',
            account,
          });
        }
      }
    } else if (eid === 1149) {
      const srcIp = String(srcEp.ip || userData?.EventXML?.Param3 || '').trim();
      if (!isLoopbackOrPlaceholder(srcIp) && normalizeHostToken(srcIp) !== hostNorm) {
        hops.push({
          sourceRaw: srcIp,
          targetRaw: rawHost,
          protocol: 'RDP (1149)',
          tactic: isValidIpv4(srcIp) && !isPrivateIpv4(srcIp) ? 'initial_access' : 'lateral_movement',
          account,
        });
      }
    } else if (eid === 30833 || eid === 30830) {
      const serverName = String(eventData.ServerName || '').trim();
      const shareTarget = parseShareTarget(serverName);
      if (shareTarget && normalizeHostToken(shareTarget.host) !== hostNorm) {
        const shareLabel = shareTarget.share.toUpperCase() === 'IPC$' ? 'SMB IPC$' : `SMB ${shareTarget.share}`;
        hops.push({
          sourceRaw: rawHost,
          targetRaw: shareTarget.host,
          protocol: shareLabel,
          tactic: 'discovery',
          account,
        });
      }
    } else if (eid === 10028) {
      const target = String(eventData.param1 || '').trim();
      if (!isLoopbackOrPlaceholder(target) && normalizeHostToken(target) !== hostNorm) {
        hops.push({
          sourceRaw: rawHost,
          targetRaw: target,
          protocol: /netscan/i.test(text) ? 'DCOM / NetScan' : 'DCOM (10028)',
          tactic: 'discovery',
          account,
        });
      }
    } else if (artifactKey === 'shellbags' || path.startsWith('//') || path.startsWith('\\\\')) {
      const shareTarget = parseShareTarget(path);
      if (shareTarget && normalizeHostToken(shareTarget.host) !== hostNorm) {
        const shareLabel = /\$$/.test(shareTarget.share)
          ? `Admin Share (${shareTarget.share.toUpperCase()})`
          : 'SMB Browse';
        hops.push({
          sourceRaw: rawHost,
          targetRaw: shareTarget.host,
          protocol: shareLabel,
          tactic: 'lateral_movement',
          account,
        });
      }
    }

    // RMM remote session / C2 relay node
    const rmm = extractRmmMatch(text);
    const channel = String(
      artifactKey === 'evtx' ? getEvtxChannel(source) || '' : ''
    ).toLowerCase();
    if (rmm && (eid === 100 || eid === 101 || eid === 20 || (eid === 7045 && channel === 'system'))) {
      hops.push({
        sourceRaw: rmm.relayLabel,
        targetRaw: rawHost,
        sourceKindHint: 'external',
        protocol: eid === 7045 ? 'RMM Install' : 'RMM C2 Session',
        tactic: eid === 7045 ? 'persistence' : 'initial_access',
        account,
      });
    }

    // Generic outbound public IP hop
    const dstIp = String(dstEp.ip || '').trim();
    if (isValidIpv4(dstIp) && !isPrivateIpv4(dstIp) && !isLoopbackOrPlaceholder(dstIp)) {
      hops.push({
        sourceRaw: rawHost,
        targetRaw: dstIp,
        targetKindHint: 'external',
        protocol: tactic === 'exfiltration' ? 'Outbound Exfil' : 'External Conn',
        tactic: tactic === 'exfiltration' ? 'exfiltration' : 'initial_access',
        account,
      });
    }

    // --- Phase 2 Multi-Platform Extractors ---
    const lowerIndex = indexName.toLowerCase();
    // 1. Windows Outbound RDP Client (EID 1024 / 1102 on TerminalServices-RDPClient)
    if ((eid === 1024 || eid === 1102) && channel.includes('rdpclient')) {
      const target = String(eventData.Value || eventData.param1 || eventData.TargetServer || '').trim();
      if (target && !isLoopbackOrPlaceholder(target) && normalizeHostToken(target) !== hostNorm) {
        hops.push({
          sourceRaw: rawHost,
          targetRaw: target,
          protocol: 'RDP Outbound',
          tactic: 'lateral_movement',
          account,
        });
      }
    }
    // 2. Windows Explicit Credentials (EID 4648)
    if (eid === 4648) {
      const targetServer = String(eventData.TargetServerName || '').trim();
      if (
        targetServer &&
        !isLoopbackOrPlaceholder(targetServer) &&
        normalizeHostToken(targetServer) !== hostNorm
      ) {
        hops.push({
          sourceRaw: rawHost,
          targetRaw: targetServer,
          protocol: 'Explicit Creds (4648)',
          tactic: 'lateral_movement',
          account,
        });
      }
    }
    // 3. PowerShell Remoting / PsExec / WMI lateral targets
    const psRemotingMatch = /-ComputerName\s+['"]?([a-zA-Z0-9._-]+)/i.exec(text);
    if (psRemotingMatch && normalizeHostToken(psRemotingMatch[1]) !== hostNorm) {
      hops.push({
        sourceRaw: rawHost,
        targetRaw: psRemotingMatch[1],
        protocol: 'PSRemoting',
        tactic: 'lateral_movement',
        account,
      });
    }
    const psexecMatch = /psexec(?:\.exe)?\s+\\\\([a-zA-Z0-9._-]+)/i.exec(text);
    if (psexecMatch && normalizeHostToken(psexecMatch[1]) !== hostNorm) {
      hops.push({
        sourceRaw: rawHost,
        targetRaw: psexecMatch[1],
        protocol: 'PsExec',
        tactic: 'lateral_movement',
        account,
      });
    }
    const wmiNodeMatch = /\/node:['"]?([a-zA-Z0-9._-]+)/i.exec(text);
    if (wmiNodeMatch && normalizeHostToken(wmiNodeMatch[1]) !== hostNorm) {
      hops.push({
        sourceRaw: rawHost,
        targetRaw: wmiNodeMatch[1],
        protocol: 'WMI Remote',
        tactic: 'lateral_movement',
        account,
      });
    }
    // 4. Mark of the Web / Browser Downloads (HostUrl / ReferrerUrl)
    const unmapped = (source.unmapped ?? {}) as Record<string, unknown>;
    const motwRaw = String(unmapped.host_url || eventData.HostUrl || '').trim();
    const motwInline = /HostUrl=(https?:\/\/[^\s\r\n]+)/i.exec(text)?.[1] || '';
    const motwUrl = motwRaw || motwInline;
    if (motwUrl) {
      try {
        const domain = new URL(motwUrl).hostname;
        if (domain && !isLoopbackOrPlaceholder(domain)) {
          hops.push({
            sourceRaw: domain,
            targetRaw: rawHost,
            sourceKindHint: 'external',
            protocol: 'MOTW Download',
            tactic: 'initial_access',
            account,
          });
        }
      } catch {
        // Ignore malformed URL.
      }
    }
    // 5. M365 / Entra / BEC cloud sign-ins, inbox rules, OAuth grants, MailItemsAccessed
    if (/exchange|m365|o365|entra|azure|ual|mailbox/.test(lowerIndex)) {
      const cloudIp = String(srcEp.ip || unmapped.client_ip || eventData.ClientIP || '').trim();
      const cloudTactic: AttackTactic = /forward|inboxrule|oauth|consent/i.test(text)
        ? 'persistence'
        : /mailitemsaccessed|download|export/i.test(text)
          ? 'exfiltration'
          : 'initial_access';
      if (isValidIpv4(cloudIp) && !isPrivateIpv4(cloudIp) && !isLoopbackOrPlaceholder(cloudIp)) {
        hops.push({
          sourceRaw: cloudIp,
          targetRaw: rawHost,
          sourceKindHint: 'external',
          protocol: cloudTactic === 'persistence' ? 'BEC Rule / OAuth' : 'Cloud Sign-In',
          tactic: cloudTactic,
          account,
        });
      }
    }
    // 6. Linux / macOS SSH logons & scp/rsync/curl/rclone exfil
    if (/sshd|accepted password|accepted publickey/i.test(text)) {
      const sshIp =
        String(srcEp.ip || '').trim() ||
        /\bfrom\s+(\d{1,3}(?:\.\d{1,3}){3})\b/i.exec(text)?.[1] ||
        '';
      if (isValidIpv4(sshIp) && !isLoopbackOrPlaceholder(sshIp) && normalizeHostToken(sshIp) !== hostNorm) {
        hops.push({
          sourceRaw: sshIp,
          targetRaw: rawHost,
          sourceKindHint: isPrivateIpv4(sshIp) ? undefined : 'external',
          protocol: 'SSH Logon',
          tactic: isPrivateIpv4(sshIp) ? 'lateral_movement' : 'initial_access',
          account,
        });
      }
    }
    const exfilCmd = /\b(?:scp|rsync|rclone|curl)\b.*?(?:@|https?:\/\/)([a-zA-Z0-9._-]+)/i.exec(text);
    if (exfilCmd && !isLoopbackOrPlaceholder(exfilCmd[1]) && normalizeHostToken(exfilCmd[1]) !== hostNorm) {
      hops.push({
        sourceRaw: rawHost,
        targetRaw: exfilCmd[1],
        targetKindHint: isValidIpv4(exfilCmd[1]) && isPrivateIpv4(exfilCmd[1]) ? undefined : 'external',
        protocol: 'Remote Copy / Exfil',
        tactic: 'exfiltration',
        account,
      });
    }

    const touchedEdgeIds: string[] = [];
    for (const hop of hops) {
      const srcNode = ensureNode(hop.sourceRaw, {
        kindHint: hop.sourceKindHint,
        ip: isValidIpv4(hop.sourceRaw) ? hop.sourceRaw : null,
      });
      const dstNode = ensureNode(hop.targetRaw, {
        kindHint: hop.targetKindHint,
        ip: isValidIpv4(hop.targetRaw) ? hop.targetRaw : null,
      });
      if (srcNode.id === dstNode.id) continue;

      if (srcNode.id !== hostNode.id) {
        attachEventToNode(srcNode, event, hop.tactic, tsMs, hop.account, null);
      }
      if (dstNode.id !== hostNode.id) {
        attachEventToNode(dstNode, event, hop.tactic, tsMs, hop.account, null);
      }

      const edgeKey = `${srcNode.id}-->${dstNode.id}::${hop.protocol}`;
      let edge = edgeMap.get(edgeKey);
      if (!edge) {
        edge = {
          id: edgeKey,
          sourceId: srcNode.id,
          targetId: dstNode.id,
          protocol: hop.protocol,
          tactic: hop.tactic,
          origin: 'verified',
          accounts: [],
          count: 0,
          stepNumbers: [],
          firstStep: 0,
          firstSeenMs: tsMs,
          lastSeenMs: tsMs,
          isMalicious: isMal,
          parallelIndex: 0,
          parallelCount: 1,
          events: [],
        };
        edgeMap.set(edgeKey, edge);
      }
      edge.count += 1;
      edge.isMalicious = edge.isMalicious || isMal;
      if (hop.account && !edge.accounts.includes(hop.account)) {
        edge.accounts.push(hop.account);
      }
      if (tsMs !== null) {
        edge.firstSeenMs = edge.firstSeenMs === null ? tsMs : Math.min(edge.firstSeenMs, tsMs);
        edge.lastSeenMs = edge.lastSeenMs === null ? tsMs : Math.max(edge.lastSeenMs, tsMs);
      }
      const ek = `${event._index}:${event._id}`;
      if (!edge.events.some((e) => `${e._index}:${e._id}` === ek)) {
        edge.events.push(event);
      }
      touchedEdgeIds.push(edge.id);
    }

    // Build concise chronological replay milestones (skip sentinel timestamps).
    if (!isSent && tsMs !== null) {
      const milestoneKey =
        hops.length > 0
          ? `hop:${hops.map((h) => `${resolveCanonicalId(h.sourceRaw, h.sourceKindHint)}->${resolveCanonicalId(h.targetRaw, h.targetKindHint)}:${h.protocol}`).join('|')}`
          : `node:${hostNode.id}:${tactic}:${tool || 'ev'}`;
      if (!seenMilestoneKeys.has(milestoneKey)) {
        seenMilestoneKeys.add(milestoneKey);
        stepCounter += 1;
        activeNodeIds.add(hostNode.id);
        for (const eidKey of touchedEdgeIds) {
          activeEdgeIds.add(eidKey);
          const edgeObj = edgeMap.get(eidKey);
          if (edgeObj) {
            activeNodeIds.add(edgeObj.sourceId);
            activeNodeIds.add(edgeObj.targetId);
            if (!edgeObj.stepNumbers.includes(stepCounter)) edgeObj.stepNumbers.push(stepCounter);
            if (edgeObj.firstStep === 0) edgeObj.firstStep = stepCounter;
          }
        }
        const summary = eventTacticSummary(event, tactic, hops[0] ?? null, hostNode.label);
        replaySteps.push({
          stepNumber: stepCounter,
          timestampMs: tsMs,
          timestampLabel: `${formatIncidentUtcTimestamp(tsRaw)} UTC`,
          tactic: hops[0]?.tactic ?? tactic,
          title: summary.title,
          subtitle: summary.subtitle,
          nodeIds: Array.from(activeNodeIds),
          edgeIds: Array.from(activeEdgeIds),
          event,
        });
      }
    }
  }

  // --- Phase 2: Manual Milestones ---
  for (const ms of options.milestones ?? []) {
    const msTime = parseIncidentTimestampMs(ms.timestamp);
    const tactic: AttackTactic = TACTIC_ORDER.includes(ms.tactic) ? ms.tactic : 'activity';
    const srcRaw = (ms.host_name || '').trim();
    const dstRaw = (ms.target_host || '').trim();
    const isExtSource = /phish|email|helpdesk|external|attacker|web|vendor/i.test(
      `${ms.source_label} ${srcRaw}`
    );

    const touchedNodes: string[] = [];
    const touchedEdges: string[] = [];

    if (srcRaw) {
      const existed = nodeMap.has(
        resolveCanonicalId(srcRaw, isExtSource && !collectedHosts.has(normalizeHostToken(srcRaw)) ? 'external' : undefined)
      );
      const srcNode = ensureNode(srcRaw, {
        kindHint:
          isExtSource && !collectedHosts.has(normalizeHostToken(srcRaw))
            ? 'external'
            : undefined,
      });
      if (!existed) srcNode.origin = 'manual';
      mergeNodeTactic(srcNode.tactics, tactic);
      if (msTime !== null) {
        srcNode.firstSeenMs =
          srcNode.firstSeenMs === null ? msTime : Math.min(srcNode.firstSeenMs, msTime);
        srcNode.lastSeenMs =
          srcNode.lastSeenMs === null ? msTime : Math.max(srcNode.lastSeenMs, msTime);
      }
      touchedNodes.push(srcNode.id);

      if (dstRaw) {
        const dstExisted = nodeMap.has(resolveCanonicalId(dstRaw));
        const dstNode = ensureNode(dstRaw);
        if (!dstExisted) dstNode.origin = 'manual';
        mergeNodeTactic(dstNode.tactics, tactic);
        touchedNodes.push(dstNode.id);
        if (srcNode.id !== dstNode.id) {
          const mEdgeKey = `milestone:${ms.id}:${srcNode.id}-->${dstNode.id}`;
          stepCounter += 1;
          edgeMap.set(mEdgeKey, {
            id: mEdgeKey,
            sourceId: srcNode.id,
            targetId: dstNode.id,
            protocol: ms.title.slice(0, 28),
            tactic,
            origin: 'manual',
            milestoneId: ms.id,
            accounts: [],
            count: 1,
            stepNumbers: [stepCounter],
            firstStep: stepCounter,
            firstSeenMs: msTime,
            lastSeenMs: msTime,
            isMalicious: false,
            parallelIndex: 0,
            parallelCount: 1,
            events: [],
          });
          touchedEdges.push(mEdgeKey);
        }
      }
    }

    if (msTime !== null) {
      replaySteps.push({
        stepNumber: 0,
        timestampMs: msTime,
        timestampLabel: `${formatIncidentUtcTimestamp(ms.timestamp)} UTC`,
        tactic,
        title: ms.title,
        subtitle: ms.source_label || 'Analyst Milestone',
        nodeIds: touchedNodes,
        edgeIds: touchedEdges,
        isMilestone: true,
        milestoneId: ms.id,
      });
    }
  }

  // Re-sort replaySteps chronologically and rebuild cumulative active node/edge sets cleanly.
  replaySteps.sort((a, b) => a.timestampMs - b.timestampMs);
  const cumNodes = new Set<string>();
  const cumEdges = new Set<string>();
  replaySteps.forEach((step, idx) => {
    step.stepNumber = idx + 1;
    for (const nid of step.nodeIds) cumNodes.add(nid);
    for (const eidKey of step.edgeIds) cumEdges.add(eidKey);
    step.nodeIds = Array.from(cumNodes);
    step.edgeIds = Array.from(cumEdges);
  });

  // --- Phase 2: Saved Custom Edges ---
  for (const ce of options.graphState?.custom_edges ?? []) {
    if (!ce.sourceId || !ce.targetId || ce.sourceId === ce.targetId) continue;
    const ensureById = (nodeId: string) => {
      const existing = nodeMap.get(nodeId);
      if (existing) return existing;
      const cleanLabel = nodeId.replace(/^(host|ext):/, '');
      const created = ensureNode(cleanLabel, {
        kindHint: nodeId.startsWith('ext:') ? 'external' : undefined,
      });
      created.origin = 'manual';
      return created;
    };
    const srcNode = ensureById(ce.sourceId);
    const dstNode = ensureById(ce.targetId);
    const tactic: AttackTactic = TACTIC_ORDER.includes(ce.tactic) ? ce.tactic : 'activity';
    const edgeKey = `custom:${ce.id}`;
    edgeMap.set(edgeKey, {
      id: edgeKey,
      sourceId: srcNode.id,
      targetId: dstNode.id,
      protocol: ce.label || 'Analyst Link',
      tactic,
      origin: 'manual',
      isCustom: true,
      customEdgeId: ce.id,
      accounts: [],
      count: 1,
      stepNumbers: [],
      firstStep: 0,
      firstSeenMs: null,
      lastSeenMs: null,
      isMalicious: false,
      parallelIndex: 0,
      parallelCount: 1,
      events: [],
    });
  }

  // --- Phase 2: High/Crit Detections Overlay ---
  for (const f of options.overlayDetections ?? []) {
    const rawHost = (f.system_name || f.computer || '').trim();
    if (!rawHost) continue;
    const id = resolveCanonicalId(rawHost);
    const existed = nodeMap.has(id);
    const node = ensureNode(rawHost, { rawHostName: f.system_name || undefined });
    if (!existed) node.origin = 'detection';
    const t: AttackTactic = /lateral|rdp|smb|psexec/i.test(f.rule_title)
      ? 'lateral_movement'
      : /persist|service|task|run/i.test(f.rule_title)
        ? 'persistence'
        : /discover|scan|recon/i.test(f.rule_title)
          ? 'discovery'
          : /exfil|upload/i.test(f.rule_title)
            ? 'exfiltration'
            : /evasion|tamper|quarantine|defender/i.test(f.rule_title)
              ? 'defense_evasion'
              : 'execution';
    mergeNodeTactic(node.tactics, t);
    if (f.rule_title && node.tools.length < 4 && !node.tools.includes(f.rule_title.slice(0, 26))) {
      node.tools.push(f.rule_title.slice(0, 26));
    }
  }

  // --- Phase 2: Investigation Cases Overlay ---
  for (const c of options.overlayCases ?? []) {
    for (const ioc of c.iocs ?? []) {
      const val = (ioc.value || '').trim();
      if (!val) continue;
      if (isValidIpv4(val) && !isPrivateIpv4(val) && !isLoopbackOrPlaceholder(val)) {
        const id = resolveCanonicalId(val, 'external');
        const existed = nodeMap.has(id);
        const node = ensureNode(val, { kindHint: 'external', ip: val });
        if (!existed) node.origin = 'case';
        mergeNodeTactic(node.tactics, 'initial_access');
      }
    }
  }

  // --- Phase 2: Apply Saved Node Annotations & Collection Checklist ---
  const annotations = options.graphState?.node_annotations ?? {};
  const checklistIds = new Set(
    (options.graphState?.collection_checklist ?? []).map((item) => item.id)
  );
  for (const node of nodeMap.values()) {
    const ann = annotations[node.id];
    if (ann?.badge) node.badge = ann.badge;
    if (ann?.note) node.note = ann.note;
    if (checklistIds.has(node.id)) node.inChecklist = true;
  }

  // Fill human-friendly node subtitles.
  for (const node of nodeMap.values()) {
    if (node.kind === 'external') {
      node.subtitle = node.ips[0] || 'External / RMM Relay';
    } else if (!node.isCollected) {
      node.subtitle = node.ips[0] && node.ips[0] !== node.label ? `${node.ips[0]} · uncollected` : 'Observed only · uncollected';
    } else {
      node.subtitle = node.ips[0] || 'Collected host';
    }
  }

  // Assign left-to-right flow columns (0..3).
  const nodes = Array.from(nodeMap.values());
  const edges = Array.from(edgeMap.values()).sort((a, b) => {
    const as = a.firstStep || 9999;
    const bs = b.firstStep || 9999;
    return as - bs;
  });

  // Assign parallel edge indices per unordered node pair so bidirectional & parallel
  // edges fan cleanly apart and never stack labels on top of each other.
  const pairGroups = new Map<string, AttackEdgeModel[]>();
  for (const e of edges) {
    const pairKey = [e.sourceId, e.targetId].sort().join('<=>');
    const group = pairGroups.get(pairKey) ?? [];
    group.push(e);
    pairGroups.set(pairKey, group);
  }
  for (const group of pairGroups.values()) {
    group.forEach((edge, idx) => {
      edge.parallelIndex = idx;
      edge.parallelCount = group.length;
    });
  }

  const inDegree = new Map<string, number>();
  const outDegree = new Map<string, number>();
  const firstOutMs = new Map<string, number>();
  const firstInMs = new Map<string, number>();
  for (const e of edges) {
    outDegree.set(e.sourceId, (outDegree.get(e.sourceId) ?? 0) + 1);
    inDegree.set(e.targetId, (inDegree.get(e.targetId) ?? 0) + 1);
    if (e.firstSeenMs !== null) {
      const prevOut = firstOutMs.get(e.sourceId);
      if (prevOut === undefined || e.firstSeenMs < prevOut) firstOutMs.set(e.sourceId, e.firstSeenMs);
      const prevIn = firstInMs.get(e.targetId);
      if (prevIn === undefined || e.firstSeenMs < prevIn) firstInMs.set(e.targetId, e.firstSeenMs);
    }
  }

  const columns: Record<0 | 1 | 2 | 3, AttackNodeModel[]> = {
    0: [],
    1: [],
    2: [],
    3: [],
  };

  for (const node of nodes) {
    const ins = inDegree.get(node.id) ?? 0;
    const outs = outDegree.get(node.id) ?? 0;
    const earliestOut = firstOutMs.get(node.id) ?? Number.MAX_SAFE_INTEGER;
    const earliestIn = firstInMs.get(node.id) ?? Number.MAX_SAFE_INTEGER;
    const actsAsInitialPivot = outs >= 2 && earliestOut < earliestIn;
    let col: 0 | 1 | 2 | 3 = 2;
    if (node.kind === 'external' && outs > 0) {
      col = 0;
    } else if (node.kind === 'external' && ins > 0) {
      col = 3;
    } else if (outs > 0 && ins === 0) {
      col = 0;
    } else if (actsAsInitialPivot) {
      col = 0;
    } else if (ins > 0 && outs > 0) {
      col = 1;
    } else if (ins > 0 && outs === 0) {
      col = 2;
    } else {
      // Standalone host with no cross-host edges (e.g. quarantine/impact host)
      col = 3;
    }
    node.column = col;
    columns[col].push(node);
  }

  // Sort nodes inside each column by firstSeenMs then label.
  for (const colKey of [0, 1, 2, 3] as const) {
    columns[colKey].sort((a, b) => {
      const am = a.firstSeenMs ?? Number.MAX_SAFE_INTEGER;
      const bm = b.firstSeenMs ?? Number.MAX_SAFE_INTEGER;
      if (am !== bm) return am - bm;
      return a.label.localeCompare(b.label);
    });
  }

  // Compact empty columns visually while keeping relative order.
  const activeCols = ([0, 1, 2, 3] as const).filter((k) => columns[k].length > 0);
  const maxRows = Math.max(...activeCols.map((k) => columns[k].length), 1);
  const totalHeight = (maxRows - 1) * ROW_GAP_Y + ATTACK_NODE_HEIGHT;

  activeCols.forEach((colKey, visualColIdx) => {
    const list = columns[colKey];
    const colHeight = (list.length - 1) * ROW_GAP_Y + ATTACK_NODE_HEIGHT;
    const offsetY = CANVAS_PAD_Y + Math.round((totalHeight - colHeight) / 2);
    list.forEach((node, rowIdx) => {
      node.x = CANVAS_PAD_X + visualColIdx * COLUMN_GAP_X;
      node.y = offsetY + rowIdx * ROW_GAP_Y;
    });
  });

  const presentSet = new Set<AttackTactic>();
  for (const n of nodes) for (const t of n.tactics) presentSet.add(t);
  for (const e of edges) presentSet.add(e.tactic);
  const presentTactics = TACTIC_ORDER.filter((t) => presentSet.has(t));

  return {
    nodes,
    edges,
    replaySteps,
    presentTactics,
  };
}

function escapeXml(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function buildAttackGraphSvg(
  graph: AttackGraphData,
  title: string
): string {
  if (graph.nodes.length === 0) {
    return `<svg xmlns="http://www.w3.org/2000/svg" width="800" height="240" viewBox="0 0 800 240"><rect width="800" height="240" fill="#0b0d17"/><text x="400" y="125" fill="#94a3b8" text-anchor="middle" font-family="ui-sans-serif,system-ui,sans-serif" font-size="14">No attack path nodes to export</text></svg>`;
  }

  const maxX = Math.max(...graph.nodes.map((n) => n.x + ATTACK_NODE_WIDTH)) + 64;
  const maxY = Math.max(...graph.nodes.map((n) => n.y + ATTACK_NODE_HEIGHT)) + 84;
  const width = Math.max(900, maxX);
  const height = Math.max(420, maxY + 56);
  const topOffset = 56;
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));

  const markerDefs = TACTIC_ORDER.map(
    (t) =>
      `<marker id="arrow-${t}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 0 L 10 5 L 0 10 z" fill="${ATTACK_TACTICS[t].strokeHex}"/></marker>`
  ).join('');

  const edgeSvg = graph.edges
    .map((e) => {
      const src = nodeById.get(e.sourceId);
      const dst = nodeById.get(e.targetId);
      if (!src || !dst) return '';
      const sx = src.x + ATTACK_NODE_WIDTH;
      const sy = src.y + topOffset + ATTACK_NODE_HEIGHT / 2;
      const tx = dst.x;
      const ty = dst.y + topOffset + ATTACK_NODE_HEIGHT / 2;
      const fanOffset =
        e.parallelCount > 1
          ? (e.parallelIndex - (e.parallelCount - 1) / 2) * 44
          : 0;
      const cpx = (sx + tx) / 2;
      const cpy = (sy + ty) / 2 + fanOffset;
      const path = `M ${sx} ${sy} Q ${cpx} ${cpy}, ${tx} ${ty}`;
      const lx = 0.25 * sx + 0.5 * cpx + 0.25 * tx;
      const ly = 0.25 * sy + 0.5 * cpy + 0.25 * ty;
      const color = ATTACK_TACTICS[e.tactic].strokeHex;
      const label = `${e.firstStep ? `#${e.firstStep} · ` : ''}${e.protocol}${e.count > 1 ? ` ×${e.count}` : ''}`;
      const pillW = Math.max(96, label.length * 6.5 + 16);
      return `<g>
        <path d="${path}" fill="none" stroke="${color}" stroke-width="2" stroke-opacity="0.88" marker-end="url(#arrow-${e.tactic})"/>
        <rect x="${lx - pillW / 2}" y="${ly - 11}" width="${pillW}" height="22" rx="6" fill="#0f172a" stroke="${color}" stroke-opacity="0.65" stroke-width="1"/>
        <text x="${lx}" y="${ly + 4}" fill="#f8fafc" font-family="ui-monospace,SFMono-Regular,monospace" font-size="10.5" text-anchor="middle">${escapeXml(label)}</text>
      </g>`;
    })
    .join('\n');

  const nodeSvg = graph.nodes
    .map((n) => {
      const x = n.x;
      const y = n.y + topOffset;
      const stroke =
        n.kind === 'external'
          ? '#38bdf8'
          : n.kind === 'observed'
            ? '#f59e0b'
            : n.maliciousCount > 0
              ? '#fb7185'
              : '#a78bfa';
      const dash = n.kind === 'observed' ? ' stroke-dasharray="6 4"' : '';
      const countText = `${n.maliciousCount}M · ${n.suspiciousCount}S`;
      const toolsText = n.tools.slice(0, 3).join(' · ');
      return `<g transform="translate(${x},${y})">
        <rect width="${ATTACK_NODE_WIDTH}" height="${ATTACK_NODE_HEIGHT}" rx="10" fill="#131626" stroke="${stroke}" stroke-width="1.5"${dash}/>
        <text x="14" y="26" fill="#f8fafc" font-family="ui-sans-serif,system-ui,sans-serif" font-size="13" font-weight="600">${escapeXml(n.label.slice(0, 24))}</text>
        <text x="${ATTACK_NODE_WIDTH - 14}" y="25" fill="${stroke}" font-family="ui-monospace,monospace" font-size="10" text-anchor="end">${escapeXml(countText)}</text>
        <text x="14" y="47" fill="#94a3b8" font-family="ui-monospace,monospace" font-size="11">${escapeXml(n.subtitle.slice(0, 32))}</text>
        <text x="14" y="72" fill="#cbd5e1" font-family="ui-sans-serif,system-ui,sans-serif" font-size="10.5">${escapeXml(n.tactics.slice(0, 2).map((t) => ATTACK_TACTICS[t].shortLabel).join(' · '))}</text>
        <text x="14" y="94" fill="#94a3b8" font-family="ui-monospace,monospace" font-size="10">${escapeXml(toolsText.slice(0, 34))}</text>
      </g>`;
    })
    .join('\n');

  const legendSvg = graph.presentTactics
    .slice(0, 6)
    .map((t, idx) => {
      const lx = width - 24 - (Math.min(graph.presentTactics.length, 6) - idx) * 116;
      return `<g transform="translate(${Math.max(300, lx)}, 24)">
        <circle cx="0" cy="0" r="4" fill="${ATTACK_TACTICS[t].strokeHex}"/>
        <text x="10" y="3.5" fill="#cbd5e1" font-family="ui-sans-serif,system-ui,sans-serif" font-size="10.5">${escapeXml(ATTACK_TACTICS[t].shortLabel)}</text>
      </g>`;
    })
    .join('');

  return `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">
    <defs>${markerDefs}</defs>
    <rect width="${width}" height="${height}" fill="#0b0d17"/>
    <text x="24" y="30" fill="#f8fafc" font-family="ui-sans-serif,system-ui,sans-serif" font-size="16" font-weight="600">${escapeXml(title)}</text>
    ${legendSvg}
    <line x1="0" y1="48" x2="${width}" y2="48" stroke="#1e293b" stroke-width="1"/>
    ${edgeSvg}
    ${nodeSvg}
  </svg>`;
}

export interface ExecutiveBriefInput {
  caseName: string;
  events: SearchResult[];
  milestones: IncidentMilestone[];
  graph: AttackGraphData;
  graphState?: IncidentGraphState | null;
  latestCommentsByKey: Record<string, LatestCommentPreview>;
}

/**
 * Self-contained, print-to-PDF-ready HTML Executive Brief / Statement of Facts bundle.
 * Embeds the Attack Graph SVG, Executive Summary KPIs, Affected Hosts & Collection
 * Checklist, and a grouped chronological Statement of Facts with Milestones & Analyst Notes.
 */
export function buildExecutiveBriefHtml(input: ExecutiveBriefInput): string {
  const { caseName, events, milestones, graph, graphState, latestCommentsByKey } = input;
  const generatedAt = new Date().toISOString().slice(0, 19).replace('T', ' ');
  const maliciousCount = events.filter((e) => e._source?.tags?.includes('m')).length;
  const suspiciousCount = events.filter((e) => e._source?.tags?.includes('s')).length;
  const checklist = graphState?.collection_checklist ?? [];
  const uncollectedHosts = graph.nodes.filter((n) => n.kind === 'observed');
  const svg = buildAttackGraphSvg(graph, `${caseName} — Attack Graph`);

  type BriefRow = {
    tsMs: number;
    date: string;
    time: string;
    badge: string;
    badgeColor: string;
    host: string;
    artifact: string;
    summary: string;
    note?: string;
  };

  const rows: BriefRow[] = [];
  const undatedRows: BriefRow[] = [];
  for (const ev of events) {
    const rawTs = ev._source?.['@timestamp'];
    const isSent = isSentinelTimestamp(rawTs);
    const ms = parseIncidentTimestampMs(rawTs) ?? 0;
    const isMal = Boolean(ev._source?.tags?.includes('m'));
    const note = latestCommentsByKey[recordCommentPresenceKey(ev._index ?? '', ev._id ?? '')];
    const row: BriefRow = {
      tsMs: ms,
      date: isSent ? 'Undated' : getIncidentUtcDatePart(rawTs),
      time: isSent ? rawTs || 'missing' : `${formatIncidentUtcTime(rawTs)} UTC`,
      badge: isMal ? 'Malicious' : 'Suspicious',
      badgeColor: isMal ? '#be123c' : '#b45309',
      host: formatCompactHostName(ev._source?.system_name) || '—',
      artifact: getArtifactInfo(ev._index ?? '').name,
      summary: extractEventPlainSummary(ev),
      note: note?.body,
    };
    if (isSent) undatedRows.push(row);
    else rows.push(row);
  }

  for (const m of milestones) {
    const ms = parseIncidentTimestampMs(m.timestamp) ?? 0;
    rows.push({
      tsMs: ms,
      date: getIncidentUtcDatePart(m.timestamp),
      time: `${formatIncidentUtcTime(m.timestamp)} UTC`,
      badge: m.source_label || 'Milestone',
      badgeColor: '#6d28d9',
      host: formatCompactHostName(m.host_name) || '—',
      artifact: ATTACK_TACTICS[m.tactic]?.shortLabel ?? 'Milestone',
      summary: m.title,
      note: m.description || undefined,
    });
  }

  rows.sort((a, b) => a.tsMs - b.tsMs);

  const firstMs = rows.length > 0 ? rows[0].tsMs : null;
  const lastMs = rows.length > 0 ? rows[rows.length - 1].tsMs : null;
  const spanLabel =
    firstMs !== null && lastMs !== null
      ? `${new Date(firstMs).toISOString().slice(0, 10)} → ${new Date(lastMs).toISOString().slice(0, 10)} (${formatGapDuration(lastMs - firstMs)})`
      : 'No dated events';

  const byDate = new Map<string, BriefRow[]>();
  for (const r of rows) {
    const list = byDate.get(r.date) ?? [];
    list.push(r);
    byDate.set(r.date, list);
  }

  const hostRowsHtml = graph.nodes
    .map(
      (n) => `<tr>
        <td><strong>${escapeXml(n.label)}</strong>${n.badge ? ` <span class="role">${escapeXml(n.badge.replace('_', ' '))}</span>` : ''}</td>
        <td>${escapeXml(n.kind === 'external' ? 'External / C2' : n.isCollected ? 'Collected' : 'Observed only')}</td>
        <td class="mono">${escapeXml(n.ips.join(', ') || '—')}</td>
        <td>${n.maliciousCount}M / ${n.suspiciousCount}S</td>
        <td>${escapeXml(n.tactics.map((t) => ATTACK_TACTICS[t].shortLabel).join(', ') || '—')}</td>
        <td class="mono">${escapeXml(n.tools.join(', ') || '—')}</td>
      </tr>`
    )
    .join('\n');

  const checklistHtml =
    checklist.length > 0 || uncollectedHosts.length > 0
      ? `<section>
          <h2>Recommended Follow-Up Collection</h2>
          <p class="muted">Hosts observed in logs or flagged on the collection checklist that do not have forensic triage collected yet:</p>
          <ul>
            ${Array.from(
              new Map(
                [
                  ...checklist.map((c) => [c.id, `${c.label}${c.ip ? ` (${c.ip})` : ''} — queued on checklist`] as const),
                  ...uncollectedHosts.map((h) => [h.id, `${h.label}${h.ips[0] ? ` (${h.ips[0]})` : ''} — observed in logs`] as const),
                ]
              ).values()
            )
              .map((line) => `<li>${escapeXml(line)}</li>`)
              .join('\n')}
          </ul>
        </section>`
      : '';

  const timelineSectionsHtml = Array.from(byDate.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(
      ([date, list]) => `<div class="date-group">
        <h3>${escapeXml(date)} <span>(${list.length})</span></h3>
        <table>
          <thead><tr><th>Time</th><th>Type</th><th>Host</th><th>Source</th><th>Summary &amp; Analyst Note</th></tr></thead>
          <tbody>
            ${list
              .map(
                (r) => `<tr>
                  <td class="mono nowrap">${escapeXml(r.time)}</td>
                  <td><span class="pill" style="background:${r.badgeColor}">${escapeXml(r.badge)}</span></td>
                  <td class="mono nowrap">${escapeXml(r.host)}</td>
                  <td class="nowrap">${escapeXml(r.artifact)}</td>
                  <td>${escapeXml(r.summary)}${r.note ? `<div class="note">Note: ${escapeXml(r.note)}</div>` : ''}</td>
                </tr>`
              )
              .join('\n')}
          </tbody>
        </table>
      </div>`
    )
    .join('\n');

  const undatedHtml =
    undatedRows.length > 0
      ? `<section>
          <h2>Undated / Placeholder Records (${undatedRows.length})</h2>
          <p class="muted">Excluded from incident span and gap calculations.</p>
          <ul>
            ${undatedRows
              .map((r) => `<li><code class="mono">${escapeXml(r.time)}</code> · ${escapeXml(r.host)} · ${escapeXml(r.artifact)} — ${escapeXml(r.summary)}</li>`)
              .join('\n')}
          </ul>
        </section>`
      : '';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Executive Brief — ${escapeXml(caseName)}</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 32px; line-height: 1.45; background: #fff; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { margin: 0; font-size: 24px; }
  h2 { font-size: 16px; margin: 28px 0 10px; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; }
  h3 { font-size: 13px; margin: 16px 0 6px; color: #334155; }
  h3 span { font-weight: 400; color: #64748b; }
  .muted { color: #64748b; font-size: 12px; margin: 0 0 8px; }
  .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; }
  .kpi-value { font-size: 18px; font-weight: 700; margin-top: 4px; }
  .svg-wrap { border: 1px solid #cbd5e1; border-radius: 8px; overflow: hidden; background: #0b0d17; padding: 8px; }
  .svg-wrap svg { width: 100%; height: auto; display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 10px; }
  th, td { border-bottom: 1px solid #e2e8f0; text-align: left; padding: 6px 8px; vertical-align: top; }
  th { background: #f1f5f9; font-size: 11px; text-transform: uppercase; letter-spacing: .03em; color: #475569; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; }
  .nowrap { white-space: nowrap; }
  .pill { display: inline-block; color: #fff; font-size: 10px; font-weight: 600; padding: 2px 6px; border-radius: 4px; white-space: nowrap; }
  .role { display: inline-block; background: #ede9fe; color: #5b21b6; font-size: 10px; padding: 1px 5px; border-radius: 4px; text-transform: uppercase; margin-left: 4px; }
  .note { margin-top: 4px; padding: 4px 8px; border-left: 2px solid #7c3aed; background: #f5f3ff; color: #334155; font-size: 11px; }
  @media print { body { padding: 14px; } .date-group { break-inside: avoid; } }
</style>
</head>
<body>
  <header>
    <div>
      <h1>Executive Incident Brief — ${escapeXml(caseName)}</h1>
      <p class="muted">Find Evil Forensics · Generated ${escapeXml(generatedAt)} UTC</p>
    </div>
    <button onclick="window.print()" style="padding:6px 12px;font-size:12px;border:1px solid #94a3b8;border-radius:6px;background:#fff;cursor:pointer;">Print / Save PDF</button>
  </header>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Tagged Records</div><div class="kpi-value">${events.length} (${maliciousCount}M · ${suspiciousCount}S)</div></div>
    <div class="kpi"><div class="kpi-label">Manual Milestones</div><div class="kpi-value">${milestones.length}</div></div>
    <div class="kpi"><div class="kpi-label">Affected / Observed Nodes</div><div class="kpi-value">${graph.nodes.length} (${graph.edges.length} hops)</div></div>
    <div class="kpi"><div class="kpi-label">Incident Span (UTC)</div><div class="kpi-value" style="font-size:13px;">${escapeXml(spanLabel)}</div></div>
  </div>

  <section>
    <h2>Attack Path Map</h2>
    <div class="svg-wrap">${svg}</div>
  </section>

  <section>
    <h2>Hosts &amp; External Entities</h2>
    <table>
      <thead><tr><th>Node</th><th>Collection</th><th>IP(s)</th><th>Verdicts</th><th>Tactics</th><th>Key Tools</th></tr></thead>
      <tbody>${hostRowsHtml}</tbody>
    </table>
  </section>

  ${checklistHtml}

  <section>
    <h2>Statement of Facts (Chronological, UTC)</h2>
    ${timelineSectionsHtml}
  </section>

  ${undatedHtml}
</body>
</html>`;
}
