import type { Citation } from '@/forensics-ai/lib/investigation-assistant-api';
import { orgSearchDocumentHref } from '@/lib/org-search-href';

/** Human-readable forensic source for an ES index (evtx-v2 → EVTX). */
export function prettyCitationIndex(index: string | undefined | null): string {
  const raw = (index || '').trim();
  if (!raw) return 'Forensic document';
  const base = raw.replace(/-v\d+$/i, '').toLowerCase();
  if (base === 'evtx' || base.startsWith('evtx-') || base.startsWith('evtx_')) return 'EVTX';
  if (base === 'detection-findings' || base === 'findings' || base.startsWith('detection')) {
    return 'Finding';
  }
  const head = base.split(/[-_]/)[0] || base;
  const names: Record<string, string> = {
    mft: 'MFT',
    usnjrnl: 'USN Journal',
    shellbags: 'Shellbags',
    prefetch: 'Prefetch',
    jumplist: 'Jump List',
    lnk: 'LNK',
    registry: 'Registry',
    ual: 'UAL',
    useraccess: 'UAL',
    srum: 'SRUM',
    amcache: 'Amcache',
    shimcache: 'ShimCache',
    defender: 'Defender MPLog',
    powershell: 'PowerShell history',
    logfile: 'Log file',
    browser: 'Browser',
    activities: 'ActivitiesCache',
    mpenginedb: 'MpEngineDb',
    iis: 'IIS',
    memory: 'Memory',
    network: 'Network',
  };
  return names[head] || head.toUpperCase();
}

/** Shorten long forensic doc ids for display (never show a full 64-char hash). */
export function shortCitationId(id: string | undefined | null): string {
  const raw = String(id || '').trim();
  if (!raw) return 'unknown';
  return raw.length > 14 ? `${raw.slice(0, 8)}…${raw.slice(-4)}` : raw;
}

/**
 * Title for a case evidence card: analyst summary when present, else forensic source + short id.
 * Strips leading "EVTX · " duplication when the UI already shows the source badge.
 */
export function forensicEvidenceTitle(citation: Citation): string {
  const id = String(citation.id || '').trim();
  const label = (citation.label || '').trim();
  const source = prettyCitationIndex(citation.index);
  if (
    label &&
    label !== id &&
    !label.startsWith('document:') &&
    !/^[a-z][a-z0-9_.-]*\/[A-Za-z0-9_-]{8,}$/i.test(label)
  ) {
    // "EVTX · WMIEXEC …" → keep the human part for the title line.
    const prefixed = new RegExp(`^${source}\\s*[·:-]\\s*`, 'i');
    const human = label.replace(prefixed, '').trim() || label;
    return human.length > 120 ? `${human.slice(0, 117)}…` : human;
  }
  return `${source} event`;
}

/** Compact label for citation chips (never dump a bare 64-char hash as the only text). */
export function citationLabel(citation: Citation): string {
  const id = String(citation.id || '').trim();
  const shortId = shortCitationId(id);

  if (citation.type === 'document') {
    const idx = prettyCitationIndex(citation.index);
    const label = (citation.label || '').trim();
    // Backend often sets label to "index/doc_id" — prefer friendly chip text.
    if (
      label &&
      !label.startsWith('document:') &&
      label !== id &&
      !label.includes('/')
    ) {
      return label.length > 42 ? `${label.slice(0, 39)}…` : label;
    }
    return `${idx} event · ${shortId}`;
  }

  const label = (citation.label || '').trim();
  if (label && label !== id && !label.startsWith(`${citation.type}:`)) {
    return label.length > 48 ? `${label.slice(0, 45)}…` : label;
  }

  switch (citation.type) {
    case 'finding':
      return label || `Finding · ${shortId}`;
    case 'system':
      return label || `System · ${shortId}`;
    case 'identity':
      return label || `Identity · ${shortId}`;
    case 'detection_run':
      return label || `Detection run · ${shortId}`;
    default:
      return label || `${citation.type}:${shortId}`;
  }
}

/**
 * Resolve a citation to an in-org relative path, or null if not navigable.
 * Document citations deep-link into Search with a working `_id` field filter
 * (SearchResults reads `df` / `doc_id` — bare `index`+`doc_id` alone never applied a query).
 */
export function citationHref(orgId: string | number, citation: Citation): string | null {
  const id = citation.id;
  switch (citation.type) {
    case 'finding':
      return `/organization/${orgId}/detections?finding=${encodeURIComponent(id)}`;
    case 'identity':
      return `/organization/${orgId}/identity/${encodeURIComponent(id)}`;
    case 'system':
      return `/organization/${orgId}/system/${encodeURIComponent(id)}`;
    case 'document':
      return orgSearchDocumentHref(orgId, { docId: id, index: citation.index });
    case 'detection_run':
    case 'other':
    default:
      return citation.url_hint || null;
  }
}

export function suggestedPrompts(
  module: string | undefined,
  opts?: { zeroFindingsHint?: boolean; incidentTimelineAttached?: boolean }
): string[] {
  if (opts?.incidentTimelineAttached) {
    return ['Generate incident summary', 'Generate Host summary'];
  }
  if (opts?.zeroFindingsHint) {
    return [
      'What evidence indices have data?',
      'Search unusual PowerShell',
      'What process activity exists for this host?',
    ];
  }
  switch (module) {
    case 'detections':
      return [
        'Explain this finding',
        'Related activity on this host?',
        'What should I triage first?',
      ];
    case 'search':
    case 'search-triage':
      return [
        'Summarize selected events',
        'How do I pivot on this process?',
        'What evidence indices have data?',
      ];
    case 'identities':
      return [
        'What activity is tied to this identity?',
        'Any critical findings for this user?',
      ];
    case 'investigation-cases':
      return [
        'Summarize this investigation case',
        'What evidence still needs pivoting?',
        'Are there related identities or IOCs I should add?',
      ];
    case 'systems':
      return [
        'What findings exist for this system?',
        'Summarize recent activity on this host',
      ];
    case 'overview':
    default:
      return [
        'What should I triage first?',
        'Any critical findings?',
        'What process activity exists for this host?',
      ];
  }
}
