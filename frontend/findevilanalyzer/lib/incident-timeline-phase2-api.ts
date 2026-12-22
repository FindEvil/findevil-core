import { apiFetch } from '@/lib/api-client';
import type { AttackTactic } from '@/lib/incident-attack-graph';
import type { InvestigationCase } from '@/lib/investigation-cases-api';

export type NodeRoleBadge = 'patient_zero' | 'crown_jewel' | 'contained' | '';

export interface IncidentMilestone {
  id: number;
  timestamp: string;
  title: string;
  description: string;
  tactic: AttackTactic;
  source_label: string;
  host_name: string;
  target_host: string;
  created_by: {
    username: string;
    first_name: string;
    last_name: string;
  } | null;
  created_at: string | null;
  updated_at: string | null;
}

export interface IncidentMilestoneInput {
  timestamp: string;
  title: string;
  description?: string;
  tactic?: AttackTactic;
  source_label?: string;
  host_name?: string;
  target_host?: string;
}

export interface NodeAnnotation {
  badge?: NodeRoleBadge;
  note?: string;
}

export interface CustomGraphEdge {
  id: string;
  sourceId: string;
  targetId: string;
  label: string;
  tactic: AttackTactic;
}

export interface CollectionChecklistItem {
  id: string;
  label: string;
  ip?: string;
  added_at?: string;
}

export interface IncidentGraphState {
  node_positions: Record<string, { x: number; y: number }>;
  node_annotations: Record<string, NodeAnnotation>;
  custom_edges: CustomGraphEdge[];
  collection_checklist: CollectionChecklistItem[];
  updated_at: string | null;
}

export const EMPTY_GRAPH_STATE: IncidentGraphState = {
  node_positions: {},
  node_annotations: {},
  custom_edges: [],
  collection_checklist: [],
  updated_at: null,
};

export interface OverlayDetectionFinding {
  id: string;
  time: string | null;
  rule_title: string;
  rule_id: string;
  level: string;
  computer: string;
  channel: string;
  event_id: string;
  system_name: string;
  severity_id: number | null;
}

export async function fetchIncidentMilestones(
  orgId: number
): Promise<IncidentMilestone[]> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/milestones/`
  );
  if (!res.ok) {
    throw new Error('Failed to load timeline milestones');
  }
  const data = (await res.json()) as { milestones?: IncidentMilestone[] };
  return Array.isArray(data.milestones) ? data.milestones : [];
}

export async function createIncidentMilestone(
  orgId: number,
  input: IncidentMilestoneInput
): Promise<IncidentMilestone> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/milestones/`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || 'Failed to create milestone');
  }
  return (await res.json()) as IncidentMilestone;
}

export async function updateIncidentMilestone(
  orgId: number,
  milestoneId: number,
  input: Partial<IncidentMilestoneInput>
): Promise<IncidentMilestone> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/milestones/${milestoneId}/`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || 'Failed to update milestone');
  }
  return (await res.json()) as IncidentMilestone;
}

export async function deleteIncidentMilestone(
  orgId: number,
  milestoneId: number
): Promise<void> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/milestones/${milestoneId}/`,
    { method: 'DELETE' }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || 'Failed to delete milestone');
  }
}

export async function fetchIncidentGraphState(
  orgId: number
): Promise<IncidentGraphState> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/graph-state/`
  );
  if (!res.ok) {
    return { ...EMPTY_GRAPH_STATE };
  }
  const data = (await res.json()) as Partial<IncidentGraphState>;
  return {
    node_positions: data.node_positions ?? {},
    node_annotations: data.node_annotations ?? {},
    custom_edges: Array.isArray(data.custom_edges) ? data.custom_edges : [],
    collection_checklist: Array.isArray(data.collection_checklist)
      ? data.collection_checklist
      : [],
    updated_at: data.updated_at ?? null,
  };
}

export async function saveIncidentGraphState(
  orgId: number,
  patch: Partial<Omit<IncidentGraphState, 'updated_at'>>
): Promise<IncidentGraphState> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/incident-timeline/graph-state/`,
    {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(patch),
    }
  );
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error((err as { error?: string }).error || 'Failed to save graph state');
  }
  return (await res.json()) as IncidentGraphState;
}

export async function fetchOverlayDetections(
  orgId: number,
  pageSize = 100
): Promise<{ findings: OverlayDetectionFinding[]; total: number }> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/detection-findings/?severity_id_min=4&page_size=${pageSize}`
  );
  if (!res.ok) {
    return { findings: [], total: 0 };
  }
  const data = (await res.json()) as {
    findings?: OverlayDetectionFinding[];
    total?: number;
  };
  return {
    findings: Array.isArray(data.findings) ? data.findings : [],
    total: typeof data.total === 'number' ? data.total : 0,
  };
}

export async function fetchOverlayCases(orgId: number): Promise<InvestigationCase[]> {
  const res = await apiFetch(
    `/api/organizations/${orgId}/investigation-cases/?page_size=50`
  );
  if (!res.ok) {
    return [];
  }
  const data = (await res.json()) as { results?: InvestigationCase[] };
  return Array.isArray(data.results) ? data.results : [];
}
