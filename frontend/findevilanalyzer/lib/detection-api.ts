import { apiFetch } from '@/lib/api-client';
import { SEARCH_DSL_PATH, buildDslProxyPayload } from '@/lib/elasticsearch-public';

export type DetectionFindingKind = 'standalone' | 'correlated' | 'signal';

export interface DetectionContributingSignal {
  id: string;
  time: string | number;
  rule_id: string;
  rule_title: string;
  rule_level: string;
  severity_id?: number;
  system_name: string;
  source_index: string;
  source_doc_id: string;
  rule_engine?: string | null;
  entities?: Record<string, string> | null;
  attack_tags?: string[];
  correlated_finding_id?: string | null;
  detection_run_id?: number | null;
}

export interface DetectionFindingSummary {
  id: string;
  finding_kind?: DetectionFindingKind;
  time: string | number;
  rule_title: string;
  rule_id?: string;
  level: string;
  computer: string;
  channel: string;
  event_id: string;
  record_id: string;
  system_name: string;
  severity_id?: number;
  signal_ids?: string[];
  contributing_signals?: DetectionContributingSignal[];
  /** Detection engine / EDR product when present (e.g. sentinelone). */
  engine?: string | null;
  product_name?: string | null;
  system_linked?: boolean | null;
  /** SentinelOne vendor threat/alert id when engine=sentinelone. */
  vendor_id?: string | null;
  item_kind?: string | null;
  file_path?: string | null;
  edr_agent_id?: string | null;
  source: { index: string; doc_id: string; original_event_uid?: string };
}

export type DetectionSignalSummary = DetectionContributingSignal;

export interface DetectionSignalsListResponse {
  page: number;
  page_size: number;
  total: number;
  signals: DetectionSignalSummary[];
}

export interface DetectionFindingRule {
  id: number;
  name: string;
  type: string;
  is_enabled: boolean;
  content: string;
}

export interface DetectionFindingDetail extends DetectionFindingSummary {
  details?: string;
  rule?: DetectionFindingRule;
  /** Resolved System id for linked SentinelOne agents (detail only). */
  system_id?: number | null;
}

export interface DetectionFindingsListResponse {
  page: number;
  page_size: number;
  total: number;
  findings: DetectionFindingSummary[];
}

export interface DetectionGroupSummary {
  id: number;
  name: string;
  description: string;
  autorun_enabled: boolean;
  detection_count: number;
  created_at: string;
  updated_at: string;
}

export interface DetectionRunSummary {
  id: number;
  status: string;
  system_id?: number;
  processed_file_id?: number | null;
  rules_total: number;
  rules_completed: number;
  findings_emitted: number;
  error: string;
  started_at: string | null;
  completed_at: string | null;
}

export interface SourceEventHit {
  _id: string;
  _index: string;
  _source: Record<string, unknown>;
}

export async function listDetectionFindings(
  orgId: string,
  params: Record<string, string | number> = {}
): Promise<DetectionFindingsListResponse> {
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => q.set(k, String(v)));
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-findings/?${q.toString()}`
  );
  if (!res.ok) {
    throw new Error(`Failed to list detection findings (${res.status})`);
  }
  return res.json();
}

export async function getDetectionFinding(
  orgId: string,
  findingId: string
): Promise<{ finding: DetectionFindingDetail }> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-findings/${encodeURIComponent(findingId)}/`
  );
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to load finding (${res.status})`));
  }
  return res.json();
}

export async function listDetectionSignals(
  orgId: string,
  params: Record<string, string | number>
): Promise<DetectionSignalsListResponse> {
  const q = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => q.set(k, String(v)));
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-signals/?${q.toString()}`
  );
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to list detection signals (${res.status})`));
  }
  return res.json();
}

async function fetchSourceEventOnIndex(
  docId: string,
  indexPattern?: string | null
): Promise<SourceEventHit | null> {
  const body = {
    size: 1,
    query: { ids: { values: [docId] } },
  };
  const res = await apiFetch(SEARCH_DSL_PATH, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(buildDslProxyPayload(body, indexPattern)),
  });
  if (!res.ok) {
    throw new Error(`Failed to load source event (${res.status})`);
  }
  const data = await res.json();
  const hit = data?.hits?.hits?.[0];
  if (!hit) return null;
  return {
    _id: hit._id,
    _index: hit._index,
    _source: hit._source || {},
  };
}

/** Fetch a single EVTX (or other) source document by index + id via the search DSL proxy. */
export async function fetchSourceEvent(
  index: string,
  docId: string
): Promise<SourceEventHit | null> {
  if (!docId) return null;
  if (index) {
    try {
      const hit = await fetchSourceEventOnIndex(docId, index);
      if (hit) return hit;
    } catch {
      // Alias vs versioned names (evtx vs evtx-v2) can 404 a pinned index.
    }
  }
  return fetchSourceEventOnIndex(docId, null);
}

async function parseApiError(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string; detail?: string };
    return body.error || body.detail || fallback;
  } catch {
    return fallback;
  }
}

export async function listDetectionGroups(
  orgId: string
): Promise<{ groups: DetectionGroupSummary[] }> {
  const res = await apiFetch(`/api/organizations/${orgId}/detection-groups/`);
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to list detection groups (${res.status})`));
  }
  return res.json();
}

export async function createDetectionGroup(
  orgId: string,
  body: { name: string; description?: string; detection_ids?: number[] }
): Promise<{ group: DetectionGroupSummary }> {
  const res = await apiFetch(`/api/organizations/${orgId}/detection-groups/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to create detection group (${res.status})`));
  }
  return res.json();
}

export async function toggleDetectionGroupAutorun(
  orgId: string,
  groupId: number
): Promise<{ group: DetectionGroupSummary }> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-groups/${groupId}/toggle/`,
    { method: 'POST' }
  );
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to toggle detection group (${res.status})`));
  }
  return res.json();
}

export async function deleteDetectionGroup(
  orgId: string,
  groupId: number
): Promise<void> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-groups/${groupId}/`,
    { method: 'DELETE' }
  );
  if (!res.ok) {
    throw new Error(await parseApiError(res, `Failed to delete detection group (${res.status})`));
  }
}

export async function listDetectionRuns(
  orgId: string
): Promise<{ runs: DetectionRunSummary[] }> {
  const res = await apiFetch(`/api/organizations/${orgId}/detection-runs/`);
  if (!res.ok) {
    throw new Error(`Failed to list detection runs (${res.status})`);
  }
  return res.json();
}

export async function getDetectionRun(
  orgId: string,
  runId: number
): Promise<{ run: DetectionRunSummary }> {
  const res = await apiFetch(`/api/organizations/${orgId}/detection-runs/${runId}/`);
  if (!res.ok) {
    throw new Error(`Failed to load detection run (${res.status})`);
  }
  return res.json();
}
