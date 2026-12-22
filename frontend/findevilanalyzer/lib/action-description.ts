/**
 * Action descriptions: one-line past-tense sentences for catalogued EVTX events.
 * Session Action column uses the sentence only. Surfaces without an Event ID
 * column prefix `EID {n} | `.
 */

import {
  getEvtxChannel,
  getEvtxEventDataObject,
  getEvtxEventId,
  getEvtxLogonTypeId,
} from '@/lib/evtx-normalize';

export const UNKNOWN_USER = 'Unknown user';

/** Event IDs that have an Action description. */
export const ACTION_DESCRIPTION_EVENT_IDS = new Set([
  20, 100, 101, 104, 1102, 1149, 4624, 4625, 4627, 4634, 4647, 4648, 4672, 4697,
  4698, 4699, 4700, 4701, 4702, 4798, 5379, 7045, 8194, 10028, 30830, 30833,
]);

const SCHEDULED_TASK_VERBS: Record<number, string> = {
  4698: 'created',
  4699: 'deleted',
  4700: 'enabled',
  4701: 'disabled',
  4702: 'updated',
};

export type EvtxEventSummaryOptions = {
  /** Prefix `EID {n} | ` when this surface has no Event ID column. */
  includeEventId?: boolean;
};

export function hasActionDescription(hit: Record<string, unknown>): boolean {
  const eventId = getEvtxEventId(hit);
  return eventId != null && ACTION_DESCRIPTION_EVENT_IDS.has(eventId);
}

export function evtxEventSummary(
  hit: Record<string, unknown>,
  options?: EvtxEventSummaryOptions
): string {
  const sentence = actionDescriptionSentence(hit);
  const eventId = getEvtxEventId(hit);
  if (options?.includeEventId && eventId != null && hasActionDescription(hit)) {
    return `EID ${eventId} | ${sentence}`;
  }
  return sentence;
}

function actionDescriptionSentence(hit: Record<string, unknown>): string {
  const eventId = getEvtxEventId(hit);
  if (eventId === 5379) return summarize5379(hit);
  if (eventId === 4798) return summarize4798(hit);
  if (eventId === 1102 || eventId === 104) return summarizeLogCleared(hit);
  if (eventId === 4624 || eventId === 4625) return summarizeLogon(hit, eventId === 4625);
  if (eventId === 1149) return summarize1149(hit);
  if (eventId === 4634) return `${eventDoer(hit, 'target')} logged off`;
  if (eventId === 4647) return `${eventDoer(hit, 'target')} initiated logoff`;
  if (eventId === 4648) return summarizeExplicitCredentials(hit);
  if (eventId === 4672) {
    return `${eventDoer(hit, 'subject')} was assigned special privileges`;
  }
  if (eventId === 4627) {
    return `${eventDoer(hit, 'target')} had group membership listed`;
  }
  if (eventId === 4697 || eventId === 7045) return summarizeServiceInstall(hit);
  if (eventId === 20 || eventId === 100 || eventId === 101 || eventId === 8194) {
    return summarizeApplicationDataBlob(hit);
  }
  if (eventId === 10028) return summarizeDcomActivationDenied(hit);
  if (eventId === 30833) return summarizeSmbClientConnectivity(hit, 'failed');
  if (eventId === 30830) return summarizeSmbClientConnectivity(hit, 'lost');
  if (eventId != null && SCHEDULED_TASK_VERBS[eventId]) {
    return summarizeScheduledTask(hit, SCHEDULED_TASK_VERBS[eventId]);
  }

  const channel = getEvtxChannel(hit) || '';
  if (eventId != null) {
    return `Event ${eventId}${channel ? ` | ${channel}` : ''}`.trim();
  }
  return 'EVTX event';
}

function recordField(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object'
    ? (value as Record<string, unknown>)
    : undefined;
}

function evtxProviderName(hit: Record<string, unknown>): string | null {
  const metadata = recordField(hit.metadata);
  const unmapped = recordField(hit.unmapped);
  const sys = recordField(unmapped?.evtx_system);
  const eventSys = recordField(recordField(hit.Event)?.System);
  const providerAttrs = recordField(eventSys?.Provider_attributes);
  return stringField(
    metadata?.log_provider,
    sys?.provider_name,
    providerAttrs?.Name,
    eventSys?.ProviderName
  );
}

function rdp1149UserData(hit: Record<string, unknown>): Record<string, unknown> {
  const ed = evtxEventData(hit);
  const userData =
    recordField(ed.UserData) || recordField(recordField(hit.Event)?.UserData);
  return (
    recordField(userData?.EventXML) ||
    recordField(ed.EventXML) ||
    userData ||
    {}
  );
}

function summarize1149(hit: Record<string, unknown>): string {
  const xml = rdp1149UserData(hit);
  const named = stringField(xml.Param1, targetUserName(hit, evtxEventData(hit)));
  const domain = stringField(
    xml.Param2,
    recordField(hit.user)?.domain,
    recordField(recordField(hit.actor)?.user)?.domain
  );
  const src =
    srcIp(hit) ||
    stringField(xml.Param3) ||
    logonSourceHost(hit);
  return formatHostLogonLine({
    logonType: 10,
    src,
    dst: logonDestHost(hit),
    account: qualifyAccount(named, domain),
  });
}

function winService(hit: Record<string, unknown>): Record<string, unknown> {
  return recordField(hit.win_service) || {};
}

function summarizeServiceInstall(hit: Record<string, unknown>): string {
  const ed = evtxEventData(hit);
  const svc = winService(hit);
  const name = stringField(svc.name, ed.ServiceName) || 'a service';
  const image = stringField(svc.cmd_line, ed.ImagePath, ed.ServiceFileName);
  const who = eventDoer(hit, 'subject');
  const imageLeaf = image
    ? truncateLabel(image.replace(/^"+|"+$/g, ''), 56)
    : null;
  const svcLabel = truncateLabel(name, 40);
  if (imageLeaf) {
    return `${who} installed service "${svcLabel}" (${imageLeaf})`;
  }
  return `${who} installed service "${svcLabel}"`;
}

const SKIP_EVENTDATA_KEYS = new Set([
  'binary',
  '_data_raw',
  '_data_blob',
  'data',
  'userdata',
  'eventxml',
]);

function pathLeaf(path: string): string {
  const normalized = path.replace(/\\/g, '/');
  return normalized.split('/').filter(Boolean).pop() || path;
}

function looksLikeIpv4(value: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value);
}

function looksLikeGuid(value: string): boolean {
  return /^\{?[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}?$/.test(
    value
  );
}

function looksLikeFilePath(value: string): boolean {
  return /^[a-zA-Z]:[\\/]/.test(value) || /\\[^\\]+\.[a-z0-9]{2,4}$/i.test(value);
}

function looksLikeSid(value: string): boolean {
  return /^S-1-/i.test(value);
}

function scalarText(value: unknown): string | null {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (value && typeof value === 'object' && '#text' in value) {
    return scalarText((value as { '#text': unknown })['#text']);
  }
  return null;
}

/** Named EventData fields plus positional ParamN / Data[] values. */
function collectEvtxParams(hit: Record<string, unknown>): {
  named: Record<string, string>;
  positional: string[];
} {
  const named: Record<string, string> = {};
  const positional: string[] = [];
  const bags: Record<string, unknown>[] = [];
  const fromBlock = getEvtxEventDataObject(hit);
  if (fromBlock) bags.push(fromBlock);
  bags.push(evtxEventData(hit));
  const unmapped = recordField(hit.unmapped);
  if (unmapped) bags.push(unmapped);

  const takePositional = (index: number, value: unknown) => {
    const text = scalarText(value);
    if (!text || positional[index]) return;
    positional[index] = text;
  };

  for (const bag of bags) {
    for (const [key, value] of Object.entries(bag)) {
      const lower = key.toLowerCase();
      if (SKIP_EVENTDATA_KEYS.has(lower)) continue;
      const paramMatch = /^param(\d+)$/i.exec(key);
      if (paramMatch) {
        takePositional(Number(paramMatch[1]) - 1, value);
        continue;
      }
      const text = scalarText(value);
      if (text && named[key] == null) named[key] = text;
    }

    const data = bag.Data;
    if (Array.isArray(data)) {
      data.forEach((item, i) => takePositional(i, item));
    }
    const raw = bag._data_raw;
    if (Array.isArray(raw)) {
      const short = raw.every(
        (item) =>
          typeof item === 'string' && item.length < 240 && !item.includes('\n')
      );
      if (short) raw.forEach((item, i) => takePositional(i, item));
    }
  }

  return { named, positional: positional.filter((v) => v != null && v !== '') };
}

function summarizeDcomActivationDenied(hit: Record<string, unknown>): string {
  const { named, positional } = collectEvtxParams(hit);
  const appName = stringField(named.ApplicationName, named.ServiceName);
  let clsid = stringField(named.CLSID, named.Clsid);
  const appid = stringField(named.APPID, named.ApplicationID, named.AppId);
  let ip = srcIp(hit);
  let path: string | null = null;
  const leftover: string[] = [];

  for (const value of positional) {
    if (looksLikeFilePath(value) && !path) {
      path = value;
      continue;
    }
    if (looksLikeIpv4(value) && !ip) {
      ip = value;
      continue;
    }
    if (looksLikeGuid(value) && !clsid) {
      clsid = value;
      continue;
    }
    if (looksLikeSid(value)) {
      leftover.push(value);
      continue;
    }
    leftover.push(value);
  }

  const label = path ? pathLeaf(path) : appName;
  let line = 'DCOM denied local activation';
  if (label) line += ` of "${truncateLabel(label, 48)}"`;
  if (path && path !== label) line += ` (${truncateLabel(path, 96)})`;
  if (ip) line += ` from ${ip}`;

  const details: string[] = [];
  if (clsid) details.push(`CLSID ${clsid}`);
  if (appid) details.push(`APPID ${appid}`);
  for (const extra of leftover) {
    if (extra === appName || extra === path || extra === label) continue;
    details.push(truncateLabel(extra, 48));
  }
  if (details.length) line += ` (${details.join('; ')})`;
  return line;
}

function summarizeApplicationDataBlob(hit: Record<string, unknown>): string {
  const ed = evtxEventData(hit);
  const blob =
    stringField(ed._data_blob) ||
    (Array.isArray(ed._data_raw)
      ? ed._data_raw
          .filter((item): item is string => typeof item === 'string')
          .join('\n')
      : null);
  if (blob) {
    const lines = blob
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const first = lines[0] || '';
    const connected = first.match(/^(.+?)\s+(Connected|Disconnected)$/i);
    const pathLine = lines.find((line) => /^Executable Path:/i.test(line));
    const exe = pathLine
      ? pathLeaf(pathLine.replace(/^Executable Path:\s*/i, '').trim())
      : null;
    if (connected) {
      const who = quoteAccount(samOnly(connected[1]) || connected[1]);
      const verb = connected[2].toLowerCase();
      if (exe) return `${who} ${verb} (${exe})`;
      return `${who} ${verb}`;
    }
    if (first) return truncateLabel(first, 140);
  }
  const message = evtxMessageFallback(hit);
  if (message) return message;
  const eventId = getEvtxEventId(hit);
  const channel = getEvtxChannel(hit) || 'Application';
  return eventId != null ? `Event ${eventId} | ${channel}` : 'Application event';
}

function summarizeSmbClientConnectivity(
  hit: Record<string, unknown>,
  kind: 'failed' | 'lost'
): string {
  const ed = evtxEventData(hit);
  const dst = recordField(hit.dst_endpoint);
  const server = stringField(
    ed.ServerName,
    ed.Name,
    ed.Address,
    dst?.hostname,
    dst?.name,
    dst?.ip
  );
  const verb = kind === 'failed' ? 'failed to connect' : 'lost connectivity';
  if (server) return `SMB client ${verb} to ${server}`;
  return `SMB client ${verb}`;
}

/** Compact first line of the Windows message, for uncatalogued CSV rows. */
export function evtxMessageFallback(hit: Record<string, unknown>): string | null {
  const raw = stringField(hit.message);
  if (!raw) return null;
  const line = raw.split(/\r?\n/)[0]?.trim() || '';
  if (!line) return null;
  return truncateLabel(line, 140);
}

export function evtxProviderLabel(hit: Record<string, unknown>): string | null {
  const provider = evtxProviderName(hit);
  if (!provider) return null;
  return provider.replace(/^Microsoft-Windows-/i, '');
}

function evtxEventData(hit: Record<string, unknown>): Record<string, unknown> {
  const unmapped = (hit.unmapped || {}) as Record<string, unknown>;
  const ed = unmapped.evtx_event_data;
  return ed && typeof ed === 'object' ? (ed as Record<string, unknown>) : {};
}

function asFiniteNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function truncateLabel(text: string, max = 48): string {
  const t = text.trim();
  if (t.length <= max) return t;
  return `${t.slice(0, max - 1)}…`;
}

/** SAM / account name only (domain shown in session summary). */
function samOnly(value: string | null | undefined): string | null {
  if (!value) return null;
  const s = value.trim();
  if (!s) return null;
  const leaf = s.includes('\\') ? s.split('\\').pop() : s;
  return leaf ? truncateLabel(leaf, 40) : null;
}

function stringField(...values: unknown[]): string | null {
  for (const value of values) {
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return null;
}

function actorUserName(hit: Record<string, unknown>): string | null {
  const actor = hit.actor as Record<string, unknown> | undefined;
  const user = actor?.user as Record<string, unknown> | undefined;
  return typeof user?.name === 'string' ? user.name : null;
}

function targetUserName(hit: Record<string, unknown>, ed: Record<string, unknown>): string | null {
  const user = hit.user as Record<string, unknown> | undefined;
  return stringField(user?.name, ed.TargetUserName);
}

function subjectUserName(hit: Record<string, unknown>, ed: Record<string, unknown>): string | null {
  return stringField(actorUserName(hit), ed.SubjectUserName);
}

function eventDoer(hit: Record<string, unknown>, role: 'subject' | 'target'): string {
  const ed = evtxEventData(hit);
  const raw = role === 'target' ? targetUserName(hit, ed) : subjectUserName(hit, ed);
  return quoteAccount(samOnly(raw));
}

/** Wrap a SAM/account name in quotes for activity sentences. */
function quoteAccount(name: string | null | undefined): string {
  if (!name || name === UNKNOWN_USER) return UNKNOWN_USER;
  const trimmed = name.trim();
  if (!trimmed) return UNKNOWN_USER;
  if (trimmed.startsWith('"') && trimmed.endsWith('"')) return trimmed;
  return `"${trimmed}"`;
}

function srcIp(hit: Record<string, unknown>): string | null {
  const ep = hit.src_endpoint as Record<string, unknown> | undefined;
  return typeof ep?.ip === 'string' && ep.ip.trim() ? ep.ip.trim() : null;
}

function isBlankHost(value: string | null | undefined): boolean {
  if (!value) return true;
  const v = value.trim();
  return !v || v === '-' || v.toLowerCase() === 'unknown';
}

function shortHost(value: string): string {
  const v = value.trim();
  if (looksLikeIpv4(v) || v.includes(':')) return v;
  const first = v.split('.')[0];
  return first || v;
}

function splitAccount(raw: string | null | undefined): {
  domain: string | null;
  sam: string | null;
} {
  if (!raw || !raw.trim()) return { domain: null, sam: null };
  const s = raw.trim();
  if (s.includes('@')) {
    const at = s.indexOf('@');
    return { sam: s.slice(0, at) || null, domain: s.slice(at + 1) || null };
  }
  const i = s.indexOf('\\');
  if (i === -1) return { domain: null, sam: s };
  return { domain: s.slice(0, i) || null, sam: s.slice(i + 1) || null };
}

function qualifyAccount(
  raw: string | null | undefined,
  domainHint?: string | null
): string | null {
  const { domain: fromName, sam } = splitAccount(raw);
  if (!sam || sam === '-') return null;
  const domain = fromName || (domainHint && domainHint.trim() !== '-' ? domainHint.trim() : null);
  if (domain) return `${domain}\\${sam}`;
  return sam;
}

function accountFqdn(hit: Record<string, unknown>, role: 'subject' | 'target'): string | null {
  const ed = evtxEventData(hit);
  const user = recordField(hit.user);
  const actorUser = recordField(recordField(hit.actor)?.user);
  const raw = role === 'target' ? targetUserName(hit, ed) : subjectUserName(hit, ed);
  const domain =
    role === 'target'
      ? stringField(splitAccount(raw).domain, user?.domain, ed.TargetDomainName, actorUser?.domain)
      : stringField(
          splitAccount(raw).domain,
          actorUser?.domain,
          ed.SubjectDomainName,
          user?.domain
        );
  return qualifyAccount(raw, domain);
}

function logonSourceHost(hit: Record<string, unknown>): string | null {
  const ed = evtxEventData(hit);
  const src = recordField(hit.src_endpoint);
  const named = stringField(ed.WorkstationName, src?.hostname, src?.name);
  if (!isBlankHost(named) && named && !looksLikeIpv4(named)) return shortHost(named);
  const ip = srcIp(hit) || stringField(ed.IpAddress, src?.ip);
  if (!isBlankHost(ip) && ip && ip !== '::1') return ip;
  if (!isBlankHost(named) && named) return shortHost(named);
  return null;
}

function logonDestHost(hit: Record<string, unknown>): string | null {
  const dst = recordField(hit.dst_endpoint);
  const device = recordField(hit.device);
  const unmapped = recordField(hit.unmapped);
  const sys = recordField(unmapped?.evtx_system);
  const named = stringField(
    dst?.hostname,
    device?.hostname,
    hit.system_name,
    device?.name,
    sys?.computer
  );
  if (!isBlankHost(named) && named) return shortHost(named);
  return null;
}

function formatHostLogonLine(opts: {
  logonType?: number | null;
  failed?: boolean;
  unlock?: boolean;
  src?: string | null;
  dst?: string | null;
  account?: string | null;
}): string {
  const kind = opts.unlock ? 'unlock' : opts.failed ? 'failed logon' : 'logon';
  let line =
    opts.logonType != null ? `Type ${opts.logonType} ${kind}` : kind.charAt(0).toUpperCase() + kind.slice(1);
  const src = opts.src && !isBlankHost(opts.src) ? opts.src : null;
  const dst = opts.dst && !isBlankHost(opts.dst) ? opts.dst : null;
  if (src && dst && src.toLowerCase() === dst.toLowerCase()) {
    line += ` to ${dst}`;
  } else {
    if (src) line += ` from ${src}`;
    if (dst) line += ` to ${dst}`;
  }
  if (opts.account) line += ` with ${opts.account} account`;
  return line;
}

function isRdpLogon(hit: Record<string, unknown>, logonType: number | undefined): boolean {
  const classUid = hit.class_uid as number | undefined;
  const unmapped = (hit.unmapped || {}) as Record<string, unknown>;
  return classUid === 4005 || unmapped.is_rdp === true || logonType === 10;
}

function summarizeLogon(hit: Record<string, unknown>, failed: boolean): string {
  const logonType = getEvtxLogonTypeId(hit);
  const unlock = !failed && logonType === 7 && !isRdpLogon(hit, logonType);
  return formatHostLogonLine({
    logonType,
    failed,
    unlock,
    src: logonSourceHost(hit),
    dst: logonDestHost(hit),
    account: accountFqdn(hit, 'target'),
  });
}

function summarizeExplicitCredentials(hit: Record<string, unknown>): string {
  const ed = evtxEventData(hit);
  const subject = accountFqdn(hit, 'subject');
  const target = accountFqdn(hit, 'target');
  const src = logonSourceHost(hit);
  let dst = stringField(ed.TargetServerName);
  if (dst && dst.trim().toLowerCase() === 'localhost') {
    dst = logonDestHost(hit) || dst;
  }
  if (isBlankHost(dst)) dst = logonDestHost(hit);
  if (dst) dst = shortHost(dst);

  let line = 'Explicit credentials';
  if (src && dst && src.toLowerCase() === dst.toLowerCase()) {
    line += ` to ${dst}`;
  } else {
    if (src) line += ` from ${src}`;
    if (dst) line += ` to ${dst}`;
  }
  if (subject) line += ` with ${subject} account`;
  if (target && target.toLowerCase() !== (subject || '').toLowerCase()) {
    line += ` as ${target}`;
  }
  return line;
}

function scheduledTaskLeaf(hit: Record<string, unknown>): string | null {
  const ed = evtxEventData(hit);
  const raw = stringField(ed.TaskName, hit.TaskName);
  if (!raw) return null;
  const parts = raw.split('\\').filter(Boolean);
  const leaf = parts.length ? parts[parts.length - 1] : raw;
  const trimmed = leaf.trim();
  return trimmed ? truncateLabel(trimmed, 48) : null;
}

function summarizeScheduledTask(hit: Record<string, unknown>, verb: string): string {
  const who = eventDoer(hit, 'subject');
  const leaf = scheduledTaskLeaf(hit);
  if (leaf) return `${who} ${verb} scheduled task "${leaf}"`;
  return `${who} ${verb} a scheduled task`;
}

/** Windows Security Keywords (System): Audit Success vs Audit Failure. */
const WINDOWS_AUDIT_SUCCESS_KEYWORDS = '0x8020000000000000';
const WINDOWS_AUDIT_FAILURE_KEYWORDS = '0x8010000000000000';

function normalizeKeywords(value: unknown): string {
  return String(value ?? '')
    .trim()
    .toLowerCase();
}

/**
 * Audit Success/Failure from System.Keywords.
 * Note: for 5379 this means the audit record itself, not whether CredMan returned secrets —
 * use ReturnCode + CountOfCredentialsReturned for the operation result.
 */
export function windowsAuditOutcome(
  keywords: unknown
): 'success' | 'failure' | null {
  const k = normalizeKeywords(keywords);
  if (!k) return null;
  if (k === WINDOWS_AUDIT_SUCCESS_KEYWORDS || k.includes('audit success')) {
    return 'success';
  }
  if (k === WINDOWS_AUDIT_FAILURE_KEYWORDS || k.includes('audit failure')) {
    return 'failure';
  }
  return null;
}

/** Analyst-facing one-liner for Security 5379 (CredMan read). */
export function summarize5379(hit: Record<string, unknown>): string {
  const unmapped = (hit.unmapped || {}) as Record<string, unknown>;
  const ed = evtxEventData(hit);
  const count = asFiniteNumber(
    unmapped.count_of_credentials_returned ?? ed.CountOfCredentialsReturned
  );
  const returnCode = unmapped.return_code ?? ed.ReturnCode;
  const returnCodeNum = asFiniteNumber(returnCode);

  let succeeded: boolean | null = null;
  if (returnCodeNum != null) {
    succeeded = returnCodeNum === 0;
  } else if (typeof unmapped.credential_read_succeeded === 'boolean') {
    succeeded = unmapped.credential_read_succeeded;
  }

  const who = quoteAccount(samOnly(subjectUserName(hit, ed)));
  const verb =
    succeeded === true
      ? 'successfully read'
      : succeeded === false
        ? 'failed to read'
        : 'read';
  const countPart =
    count == null
      ? 'credentials'
      : count === 1
        ? '1 credential'
        : `${count} credentials`;

  const targetRaw =
    (typeof unmapped.credential_target === 'string' && unmapped.credential_target) ||
    (typeof ed.TargetName === 'string' && ed.TargetName) ||
    (Array.isArray(hit.resources) &&
      hit.resources[0] &&
      typeof hit.resources[0] === 'object' &&
      typeof (hit.resources[0] as Record<string, unknown>).name === 'string' &&
      ((hit.resources[0] as Record<string, unknown>).name as string)) ||
    null;
  const target = targetRaw ? shortenCredTarget(targetRaw) : null;

  let line = `${who} ${verb} ${countPart} from Credential Manager`;
  if (target) line += ` (${target})`;
  return line;
}

/** Prefer a short CredMan TargetName (token/cert/WinStore/MSA vault id). */
function shortenCredTarget(raw: string): string {
  const t = raw.trim();
  const typed = t.match(/WindowsLive:\(([^)]+)\):name=([^;]+)/i);
  if (typed) return truncateLabel(`${typed[1]} ${typed[2]}`, 40);
  const userEq = t.match(/(?:^|[;:])user=([^;]+)/i);
  if (userEq?.[1]) return truncateLabel(userEq[1], 40);
  const targetEq = t.match(/target=([^;]+)/i);
  if (targetEq?.[1]) {
    const v = targetEq[1].trim();
    const nestedUser = v.match(/user=([^;]+)/i);
    if (nestedUser?.[1]) return truncateLabel(nestedUser[1], 40);
    return truncateLabel(v, 40);
  }
  const nameEq = t.match(/name=([^;]+)/i);
  if (nameEq?.[1]) return truncateLabel(nameEq[1], 40);
  const stripped = t
    .replace(/^WindowsLive:/i, '')
    .replace(/^MicrosoftAccount:/i, '')
    .replace(/^LegacyGeneric:/i, '')
    .replace(/^Domain:target=/i, '');
  return truncateLabel(stripped || t, 40);
}

/** Analyst-facing one-liner for Security 4798 (local group membership enumerated).
 * Subject = who enumerated; Target/User = whose local groups were listed.
 */
export function summarize4798(hit: Record<string, unknown>): string {
  const ed = evtxEventData(hit);

  const subject = samOnly(subjectUserName(hit, ed));
  const target = samOnly(targetUserName(hit, ed));
  const who = quoteAccount(subject);

  const process =
    hit.process && typeof hit.process === 'object'
      ? (hit.process as Record<string, unknown>)
      : null;
  const procName =
    (typeof process?.name === 'string' && process.name) ||
    (typeof (process?.file as Record<string, unknown> | undefined)?.path === 'string' &&
      ((process?.file as Record<string, unknown>).path as string).split(/[/\\]/).pop()) ||
    (typeof ed.CallerProcessName === 'string' &&
      ed.CallerProcessName.split(/[/\\]/).pop()) ||
    null;

  const procPart = procName ? ` (${truncateLabel(procName, 36)})` : '';

  if (subject && target && subject.toLowerCase() === target.toLowerCase()) {
    return `${who} enumerated their own local groups${procPart}`;
  }
  if (target) {
    return `${who} enumerated ${quoteAccount(target)}'s local groups${procPart}`;
  }
  return `${who} enumerated local group membership${procPart}`;
}

/** Friendly channel label for 104/1102 log-clear events. */
export function clearedLogDisplayName(channel: unknown, eventId?: number | null): string {
  const raw = String(channel ?? '').trim();
  if (!raw) {
    return eventId === 1102 ? 'Security' : 'Event';
  }
  const lower = raw.toLowerCase();
  if (lower === 'security') return 'Security';
  if (lower === 'system') return 'System';
  if (lower === 'application') return 'Application';
  if (lower === 'setup') return 'Setup';
  if (lower === 'forwardedevents' || lower === 'forwarded events') {
    return 'ForwardedEvents';
  }
  if (lower.includes('directory service')) return 'Directory Service';
  if (lower.includes('dns server')) return 'DNS Server';
  if (lower === 'windows powershell' || lower.includes('powershell')) {
    return 'PowerShell';
  }
  const leaf = raw.split('/').pop() || raw;
  if (/^operational$/i.test(leaf) && raw.includes('/')) {
    const provider = raw.split('/')[0] || raw;
    return truncateLabel(provider.replace(/^Microsoft-Windows-/i, ''), 28);
  }
  return truncateLabel(leaf.replace(/^Microsoft-Windows-/i, ''), 28);
}

function subjectUserFromLogClearedEd(ed: Record<string, unknown>): string | null {
  const direct =
    (typeof ed.SubjectUserName === 'string' && ed.SubjectUserName.trim()) || null;
  if (direct) return direct;
  const userData = ed.UserData as Record<string, unknown> | undefined;
  const lfc =
    (userData?.LogFileCleared as Record<string, unknown> | undefined) ||
    (userData?.logfilecleared as Record<string, unknown> | undefined) ||
    (ed.LogFileCleared as Record<string, unknown> | undefined);
  if (lfc && typeof lfc.SubjectUserName === 'string' && lfc.SubjectUserName.trim()) {
    return lfc.SubjectUserName.trim();
  }
  return null;
}

/** Analyst-facing one-liner for Security 1102 / System 104 (any cleared channel). */
export function summarizeLogCleared(hit: Record<string, unknown>): string {
  const unmapped = (hit.unmapped || {}) as Record<string, unknown>;
  const ed = evtxEventData(hit);
  const eventId = getEvtxEventId(hit);
  const channel =
    unmapped.cleared_log_channel ||
    (Array.isArray(hit.resources) &&
      hit.resources[0] &&
      typeof hit.resources[0] === 'object' &&
      (hit.resources[0] as Record<string, unknown>).name) ||
    getEvtxChannel(hit) ||
    (eventId === 1102 ? 'Security' : null);
  const logName = clearedLogDisplayName(channel, eventId);
  const username = quoteAccount(
    samOnly(subjectUserFromLogClearedEd(ed) || subjectUserName(hit, ed))
  );

  return `${username} cleared the ${logName} Event Log`;
}
