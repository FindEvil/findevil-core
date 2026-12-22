/**
 * Normalize OCSF EVTX documents: Windows event may live at _source.Event (legacy)
 * or under evtx_raw / unmapped.raw_evtx_event (FindEvil EVTX → OCSF pipeline).
 */

export const WINDOWS_POWERSHELL_CHANNEL = 'Windows PowerShell';
export const DEFENDER_OPERATIONAL_CHANNEL =
  'Microsoft-Windows-Windows Defender/Operational';

/** Raw Elasticsearch _source for an EVTX hit. */
export type EvtxHitSource = Record<string, unknown>;

export function getEvtxEventBlock(
  source: EvtxHitSource | undefined
): Record<string, unknown> | undefined {
  if (!source) return undefined;
  const top = source.Event;
  if (top && typeof top === 'object') {
    return top as Record<string, unknown>;
  }
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  const evtxRaw = source.evtx_raw as Record<string, unknown> | undefined;
  const rawWrapper =
    (evtxRaw as Record<string, unknown> | undefined) ??
    (unmapped?.raw_evtx_event as Record<string, unknown> | undefined);
  const nested = rawWrapper?.Event;
  if (nested && typeof nested === 'object') {
    return nested as Record<string, unknown>;
  }
  const evtxEventData = unmapped?.evtx_event_data;
  const evtxSystem = unmapped?.evtx_system;
  if (
    (evtxEventData && typeof evtxEventData === 'object') ||
    (evtxSystem && typeof evtxSystem === 'object')
  ) {
    const block: Record<string, unknown> = {};
    if (evtxSystem && typeof evtxSystem === 'object') {
      block.System = evtxSystem;
    }
    if (evtxEventData && typeof evtxEventData === 'object') {
      const ed = evtxEventData as Record<string, unknown>;
      if (ed.UserData && typeof ed.UserData === 'object') {
        block.UserData = ed.UserData;
        const { UserData: _ud, EventXML: _ex, ...rest } = ed;
        void _ud;
        void _ex;
        if (Object.keys(rest).length > 0) {
          block.EventData = rest;
        } else if (ed.EventXML && typeof ed.EventXML === 'object') {
          block.UserData = { EventXML: ed.EventXML };
        }
      } else if (ed.EventXML && typeof ed.EventXML === 'object') {
        block.UserData = { EventXML: ed.EventXML };
      } else {
        block.EventData = ed;
      }
    }
    if (Object.keys(block).length > 0) {
      return block;
    }
  }
  return undefined;
}

function coerceEventId(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = parseInt(value, 10);
    if (!Number.isNaN(n)) return n;
  }
  if (value && typeof value === 'object' && '#text' in (value as object)) {
    return coerceEventId((value as { '#text': unknown })['#text']);
  }
  return undefined;
}

/**
 * Event ID: prefer OCSF `metadata.event_code` (e.g. "4624"), then legacy `unmapped.event_id`,
 * then raw `Event.System.EventID`.
 */
export function getEvtxEventId(source: EvtxHitSource | undefined): number | undefined {
  if (!source) return undefined;
  const metadata = source.metadata as Record<string, unknown> | undefined;
  const fromMetadata = metadata?.event_code;
  const fromMetaNum = coerceEventId(fromMetadata);
  if (fromMetaNum != null) return fromMetaNum;

  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  const fromUnmapped = unmapped?.event_id;
  if (typeof fromUnmapped === 'number' && Number.isFinite(fromUnmapped)) {
    return fromUnmapped;
  }
  if (typeof fromUnmapped === 'string') {
    const n = coerceEventId(fromUnmapped);
    if (n != null) return n;
  }
  const ev = getEvtxEventBlock(source);
  const sys = ev?.System as Record<string, unknown> | undefined;
  const eid = sys?.EventID ?? sys?.EventId;
  return coerceEventId(eid);
}

/**
 * Channel / log: prefer OCSF `metadata.log_name` (e.g. "Security"), then `unmapped.channel`,
 * then raw `Event.System.Channel`.
 */
export function getEvtxChannel(source: EvtxHitSource | undefined): string | undefined {
  if (!source) return undefined;
  const metadata = source.metadata as Record<string, unknown> | undefined;
  const logName = metadata?.log_name;
  if (typeof logName === 'string' && logName.trim()) return logName.trim();

  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  const ch = unmapped?.channel;
  if (typeof ch === 'string' && ch.trim()) return ch.trim();
  const ev = getEvtxEventBlock(source);
  const sys = ev?.System as Record<string, unknown> | undefined;
  const fromSys = sys?.Channel;
  if (typeof fromSys === 'string' && fromSys.trim()) return fromSys.trim();
  return undefined;
}

/**
 * Logon type: prefer canonical OCSF `logon_type_id`, then compatibility `unmapped.logon_type`.
 */
export function getEvtxLogonTypeId(source: EvtxHitSource | undefined): number | undefined {
  if (!source) return undefined;
  const top = source.logon_type_id;
  if (typeof top === 'number' && Number.isFinite(top)) return top;
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  const mirror = unmapped?.logon_type;
  if (typeof mirror === 'number' && Number.isFinite(mirror)) return mirror;
  if (typeof mirror === 'string' && mirror.trim() !== '') {
    const n = parseInt(mirror, 10);
    if (!Number.isNaN(n)) return n;
  }
  return undefined;
}

/** Normalize Windows LogonId; drop empty / null session markers. */
function normalizeLogonId(value: unknown): string | null {
  if (value == null) return null;
  const s = String(value).trim();
  if (!s || s === '-' || s === '0x0' || s === '0x00') return null;
  return s;
}

/**
 * Resolve Windows LogonId from OCSF session uid, unmapped.logon_id, or
 * Subject/Target LogonId on the document / EventData.
 */
export function getEvtxLogonId(source: EvtxHitSource | undefined): string | null {
  if (!source) return null;
  const actor = source.actor as Record<string, unknown> | undefined;
  const session = actor?.session as Record<string, unknown> | undefined;
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  for (const candidate of [
    session?.uid,
    unmapped?.logon_id,
    source.SubjectLogonId,
    source.TargetLogonId,
    source.SubjectLogonID,
    source.TargetLogonID,
  ]) {
    const lid = normalizeLogonId(candidate);
    if (lid) return lid;
  }
  const eventData = getEvtxEventDataObject(source);
  if (eventData) {
    for (const [key, val] of Object.entries(eventData)) {
      const leaf = key.includes('.') ? key.split('.').pop() || key : key;
      const leafLower = leaf.toLowerCase();
      if (
        leafLower === 'subjectlogonid' ||
        leafLower === 'targetlogonid' ||
        leafLower === 'logonid'
      ) {
        const lid = normalizeLogonId(val);
        if (lid) return lid;
      }
    }
  }
  return null;
}

export function getEvtxComputer(source: EvtxHitSource | undefined): string | undefined {
  if (!source) return undefined;
  const device = source.device as { name?: unknown } | undefined;
  const deviceName = device?.name;
  if (typeof deviceName === 'string' && deviceName.trim()) return deviceName.trim();
  const ev = getEvtxEventBlock(source);
  const sys = ev?.System as Record<string, unknown> | undefined;
  const computer = sys?.Computer;
  if (typeof computer === 'string' && computer.trim()) return computer.trim();
  const sn = source.system_name;
  if (typeof sn === 'string' && sn.trim()) return sn.trim();
  return undefined;
}

export function isWindowsPowerShellChannel(channel: string | undefined): boolean {
  return channel === WINDOWS_POWERSHELL_CHANNEL;
}

export function isDefenderOperationalChannel(channel: string | undefined): boolean {
  if (!channel) return false;
  return channel.toLowerCase() === DEFENDER_OPERATIONAL_CHANNEL.toLowerCase();
}

export const RDP_CLIENT_CHANNEL =
  'Microsoft-Windows-TerminalServices-RDPClient/Operational';

export function isRdpClientChannel(channel: string | undefined): boolean {
  if (!channel) return false;
  return channel.toLowerCase().includes('terminalservices-rdpclient');
}

export type EvtxEndpointShape = {
  ip?: unknown;
  hostname?: unknown;
  name?: unknown;
};

/** Prefer IP, then hostname, then name (FQDN). */
export function formatEvtxEndpointLabel(
  endpoint: EvtxEndpointShape | null | undefined
): string | null {
  if (!endpoint || typeof endpoint !== 'object') return null;
  for (const key of ['ip', 'hostname', 'name'] as const) {
    const v = endpoint[key];
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return null;
}

/**
 * True for outbound RDPClient Operational events (1024 trying / 1025 connected).
 * No session/logon id on this channel.
 */
export function isRdpClientOutboundEvent(
  source: EvtxHitSource | undefined
): boolean {
  if (!source) return false;
  const eid = getEvtxEventId(source);
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  if (unmapped?.rdp_role === 'client') {
    return eid == null || eid === 1024 || eid === 1025;
  }
  if (!isRdpClientChannel(getEvtxChannel(source))) return false;
  return eid === 1024 || eid === 1025;
}

export function getRdpClientServerTarget(
  source: EvtxHitSource | undefined
): string | null {
  if (!source) return null;
  const dst = formatEvtxEndpointLabel(
    source.dst_endpoint as EvtxEndpointShape | undefined
  );
  if (dst) return dst;
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  const server = unmapped?.rdp_server;
  if (typeof server === 'string' && server.trim()) return server.trim();
  const ed = getEvtxEventDataObject(source);
  const value = ed?.Value;
  const name = ed?.Name;
  if (
    typeof value === 'string' &&
    value.trim() &&
    (name == null ||
      String(name).trim() === '' ||
      String(name).trim().toLowerCase() === 'server name')
  ) {
    return value.trim();
  }
  return null;
}

/**
 * Analyst one-liner for outbound RDPClient 1024/1025.
 * Example: "Outbound RDP connecting to 10.0.0.22 from WS-01"
 */
export function summarizeRdpClientEvtx(
  source: EvtxHitSource | undefined
): string | null {
  if (!isRdpClientOutboundEvent(source)) return null;
  const eid = getEvtxEventId(source);
  const verb = eid === 1025 ? 'connected' : 'connecting';
  const msg = source?.message;
  if (typeof msg === 'string' && msg.trim()) {
    // Prefer indexed message when present ("RDP client connecting from … to …")
    return msg.trim();
  }
  const from =
    formatEvtxEndpointLabel(source?.src_endpoint as EvtxEndpointShape | undefined) ||
    getEvtxComputer(source) ||
    'this host';
  const to = getRdpClientServerTarget(source) || 'unknown server';
  const fromShort = from.includes('.') ? from.split('.', 1)[0] : from;
  return `Outbound RDP ${verb} from ${fromShort} to ${to}`;
}

/** Inbound RDP auth on RCM/LSM 1149 (server-side host log). */
export function isRdpInbound1149(source: EvtxHitSource | undefined): boolean {
  if (!source) return false;
  const eid = getEvtxEventId(source);
  if (eid !== 1149) return false;
  const unmapped = source.unmapped as Record<string, unknown> | undefined;
  if (unmapped?.rdp_role === 'client') return false;
  return true;
}

/**
 * Analyst one-liner for inbound 1149.
 * Example: "RDP logon from 10.0.0.5 to HOST01 as example\\jdoe"
 */
export function summarizeRdpInbound1149(
  source: EvtxHitSource | undefined
): string | null {
  if (!isRdpInbound1149(source)) return null;
  const msg = source?.message;
  if (typeof msg === 'string' && msg.trim()) return msg.trim();

  const from =
    formatEvtxEndpointLabel(source?.src_endpoint as EvtxEndpointShape | undefined) ||
    'unknown client';
  const to =
    formatEvtxEndpointLabel(source?.dst_endpoint as EvtxEndpointShape | undefined) ||
    (() => {
      const c = getEvtxComputer(source);
      if (!c) return 'this host';
      return c.includes('.') ? c.split('.', 1)[0] : c;
    })();
  const actor = source?.actor as
    | { user?: { name?: unknown; domain?: unknown } }
    | undefined;
  const un = actor?.user?.name;
  const dn = actor?.user?.domain;
  let user = '';
  if (typeof un === 'string' && un.trim()) {
    user =
      typeof dn === 'string' && dn.trim()
        ? `${dn.trim()}\\${un.trim()}`
        : un.trim();
  }
  if (user) return `RDP logon from ${from} to ${to} as ${user}`;
  return `RDP logon from ${from} to ${to}`;
}

export type EvtxEventDataShape = Record<string, unknown>;

export function getEvtxEventDataObject(
  source: EvtxHitSource | undefined
): EvtxEventDataShape | undefined {
  const ev = getEvtxEventBlock(source);
  const ed = ev?.EventData;
  if (ed && typeof ed === 'object') {
    return ed as EvtxEventDataShape;
  }
  const unmapped = source?.unmapped as Record<string, unknown> | undefined;
  const fromUnmapped = unmapped?.evtx_event_data;
  if (fromUnmapped && typeof fromUnmapped === 'object') {
    const payload = fromUnmapped as Record<string, unknown>;
    if (payload.UserData) {
      const { UserData: _ud, ...rest } = payload;
      void _ud;
      if (Object.keys(rest).length > 0) {
        return rest as EvtxEventDataShape;
      }
      return undefined;
    }
    return payload as EvtxEventDataShape;
  }
  return undefined;
}

/**
 * Decode JSON-style `\r\n` / `\n` / `\t` sequences that appear as literals in
 * PowerShell EventData blobs (common when arrays were stringified for display).
 *
 * Avoids rewriting Windows path segments like `C:\temp` by only treating `\t`
 * as a tab when it follows a line break escape or sits at a line start.
 */
export function unescapeEvtxDisplayText(text: string): string {
  if (!text || !/\\[nrt]/.test(text)) return text;
  let out = text.replace(/\\r\\n/g, '\n').replace(/\\n/g, '\n').replace(/\\r/g, '\n');
  // Tab indent in PS engine-state dumps: "\n\tKey=Value" or leading "\tKey="
  out = out.replace(/(^|\n)\\t/g, '$1\t');
  return out;
}

function _evtxStringBlobs(eventData: EvtxEventDataShape): string[] {
  const blobs: string[] = [];
  const push = (v: unknown) => {
    if (typeof v === 'string' && v.trim()) blobs.push(v);
    else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string' && item.trim()) blobs.push(item);
      }
    }
  };
  push(eventData._data_blob);
  push(eventData.Data);
  push(eventData._data_raw);
  return blobs;
}

/**
 * Parse HostApplication= from PowerShell module logging (EID 400/403/600) Data blobs.
 */
export function parsePowerShellHostApplication(
  eventData: EvtxEventDataShape | undefined
): string {
  if (!eventData) return '';
  for (const blob of _evtxStringBlobs(eventData)) {
    const text = unescapeEvtxDisplayText(blob);
    const lines = text.split(/\r\n|\n/);
    for (const line of lines) {
      const marker = 'HostApplication=';
      if (line.includes(marker)) {
        const idx = line.indexOf(marker);
        return line.slice(idx + marker.length).trim();
      }
    }
  }
  return '';
}

function _formatEvtxScalarForDisplay(value: unknown): string {
  if (value == null) return '';
  if (typeof value === 'string') return unescapeEvtxDisplayText(value);
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) {
    // Do not JSON.stringify — that turns real newlines into visible `\r\n`.
    return value
      .map((item) =>
        typeof item === 'string'
          ? unescapeEvtxDisplayText(item)
          : item == null
            ? ''
            : typeof item === 'object'
              ? JSON.stringify(item, null, 2)
              : String(item)
      )
      .filter((s) => s !== '')
      .join('\n\n');
  }
  if (typeof value === 'object') {
    return JSON.stringify(value, null, 2);
  }
  return String(value);
}

/** Human-readable block for Event Data section (overview / raw helper). */
export function formatEvtxEventDataForDisplay(
  eventData: EvtxEventDataShape | undefined
): string | null {
  if (!eventData) return null;

  // OCSF pipeline stores positional PowerShell Data[] as _data_blob / _data_raw.
  const blob = eventData._data_blob;
  if (typeof blob === 'string' && blob.trim()) {
    return unescapeEvtxDisplayText(blob);
  }

  const dataField = eventData.Data;
  if (Array.isArray(dataField)) {
    const joined = _formatEvtxScalarForDisplay(dataField);
    return joined || null;
  }
  if (typeof dataField === 'string') return unescapeEvtxDisplayText(dataField);
  if (
    dataField &&
    typeof dataField === 'object' &&
    '#text' in (dataField as object)
  ) {
    return unescapeEvtxDisplayText(
      String((dataField as { '#text': unknown })['#text'])
    );
  }

  const raw = eventData._data_raw;
  if (raw != null && (typeof raw === 'string' || Array.isArray(raw))) {
    const joined = _formatEvtxScalarForDisplay(raw);
    if (joined) return joined;
  }

  const skip = new Set(['Binary', '_data_raw', '_data_blob', 'Data']);
  const lines: string[] = [];
  for (const [k, v] of Object.entries(eventData)) {
    if (skip.has(k)) continue;
    if (v == null) continue;
    lines.push(`${k}: ${_formatEvtxScalarForDisplay(v)}`);
  }
  return lines.length ? lines.join('\n') : null;
}

/** Merge nested Event into a copy of source so legacy format*() functions see Event at top level. */
export function mergeEvtxEventIntoSource(
  source: EvtxHitSource
): EvtxHitSource {
  if (source.Event) return source;
  const block = getEvtxEventBlock(source);
  if (!block) return source;
  return { ...source, Event: block };
}
