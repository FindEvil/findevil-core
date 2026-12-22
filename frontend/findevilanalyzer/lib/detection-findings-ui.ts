import type {
  DetectionContributingSignal,
  DetectionFindingKind,
} from '@/lib/detection-api';

export type FindingKindFields = {
  finding_kind?: DetectionFindingKind;
  contributing_signals?: DetectionContributingSignal[];
  signal_ids?: string[];
};

export function findingKindOf(finding: FindingKindFields): DetectionFindingKind {
  const raw = (finding.finding_kind || 'standalone').toLowerCase();
  if (raw === 'correlated' || raw === 'signal') return raw;
  return 'standalone';
}

export function isCorrelatedFinding(finding: FindingKindFields): boolean {
  if (findingKindOf(finding) === 'correlated') return true;
  return (finding.contributing_signals?.length ?? 0) > 0;
}

export function contributingSignalCount(finding: FindingKindFields): number {
  const hydrated = finding.contributing_signals?.length ?? 0;
  if (hydrated > 0) return hydrated;
  return finding.signal_ids?.length ?? 0;
}

const ENTITY_LABELS: Record<string, string> = {
  user_account: 'User',
  process_name: 'Process',
  process_path: 'Process path',
  file_path: 'File',
  ip_address: 'IP',
  file_hash: 'Hash',
};

/** Short analyst-facing summary of signal correlation entities. */
export function formatSignalEntities(
  entities: DetectionContributingSignal['entities']
): string {
  if (!entities || typeof entities !== 'object') return '—';
  const parts: string[] = [];
  for (const [key, label] of Object.entries(ENTITY_LABELS)) {
    const value = entities[key];
    if (value && String(value).trim()) {
      parts.push(`${label}: ${String(value).trim()}`);
    }
  }
  for (const [key, value] of Object.entries(entities)) {
    if (ENTITY_LABELS[key] || value == null || String(value).trim() === '') continue;
    parts.push(`${key}: ${String(value).trim()}`);
  }
  return parts.length > 0 ? parts.join(' · ') : '—';
}

export function severityBadgeVariant(
  level: string
): 'default' | 'secondary' | 'destructive' | 'outline' {
  const l = (level || '').toLowerCase();
  if (l === 'critical' || l === 'high') return 'destructive';
  if (l === 'medium' || l === 'med') return 'default';
  return 'secondary';
}

/** Raw signals API requires a host scope; browser uses the system filter value. */
export function rawSignalsHostFromSystemFilter(systemFilter: string): string | null {
  const host = (systemFilter || '').trim();
  if (!host || host === 'all') return null;
  return host;
}