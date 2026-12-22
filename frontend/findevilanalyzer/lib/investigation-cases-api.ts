import { apiFetch } from '@/lib/api-client';
import type { AssistantStatus, Citation } from '@/forensics-ai/lib/investigation-assistant-api';

export type CaseStatus = 'open' | 'merged' | 'closed';
export type CaseSeverity = 'low' | 'medium' | 'high' | 'critical';
export type CaseSource = 'ai_created' | 'human_created';
export type MergeProposalStatus = 'proposed' | 'confirmed' | 'dismissed';

export interface InvestigationCaseIoc {
  id: string;
  ioc_type: string;
  value: string;
  label?: string;
  citations: Citation[];
  first_seen_at?: string | null;
  source?: string;
  created_at: string;
}

export interface MalwareFamilyAttribution {
  id: string;
  family_name: string;
  citations: Citation[];
}

export interface CaseIdentityRef {
  identity_id: number;
  organization_id?: number;
  label?: string;
  /** Windows SID when known from OrganizationIdentity. */
  sid?: string | null;
  citations: Citation[];
}

export interface InvestigationCase {
  id: string;
  organization_id: number;
  title: string;
  summary: string;
  status: CaseStatus;
  severity: CaseSeverity;
  source: CaseSource;
  merged_into_case_id?: string | null;
  closed_by?: number | null;
  closed_at?: string | null;
  close_reason?: string | null;
  conversation_id?: string | null;
  triage_job_id?: string | null;
  evidence_citations: Citation[];
  identity_refs: CaseIdentityRef[];
  iocs: InvestigationCaseIoc[];
  malware_families: MalwareFamilyAttribution[];
  linked_lead_ids: string[];
  linked_triage_job_ids: string[];
  history_entry_count: number;
  created_by: number;
  created_at: string;
  updated_at: string;
  redirect?: { to_case_id: string; reason: string };
}

export interface CaseHistoryEntry {
  id: string;
  sequence: number;
  entry_type: string;
  summary: string;
  actor: 'agent' | 'human';
  created_by?: number | null;
  conversation_id?: string | null;
  triage_job_id?: string | null;
  trace_pointer?: Record<string, unknown> | null;
  citations: Citation[];
  created_at: string;
}

export interface MergeProposal {
  id: string;
  organization_id: number;
  survivor_case_id: string;
  merged_case_ids: string[];
  status: MergeProposalStatus;
  rationale?: string;
  overlap_summary?: {
    shared_ioc_count?: number;
    shared_identity_count?: number;
    shared_lead_count?: number;
  } | null;
  proposed_by: 'agent' | 'human';
  proposed_by_user_id?: number | null;
  created_at: string;
}

export interface CaseListResponse {
  page: number;
  page_size: number;
  total: number;
  results: InvestigationCase[];
}

export interface CaseCreateRequest {
  title: string;
  summary: string;
  severity: CaseSeverity;
  evidence_citations?: Citation[];
}

export class InvestigationCasesApiError extends Error {
  code: string;
  status: number;

  constructor(status: number, code: string, detail: string) {
    super(detail);
    this.status = status;
    this.code = code;
  }
}

export function isCasesUiEnabled(status: AssistantStatus | null | undefined): boolean {
  if (!status?.enabled) return false;
  // When field absent (older servers), mirror enabled; when present, require true.
  if (status.investigation_cases_enabled == null) return true;
  return Boolean(status.investigation_cases_enabled);
}

async function parseError(res: Response): Promise<never> {
  let code = 'error';
  let detail = `Request failed (${res.status})`;
  try {
    const body = (await res.json()) as { code?: string; detail?: string };
    code = body.code || code;
    detail = body.detail || detail;
  } catch {
    /* ignore */
  }
  throw new InvestigationCasesApiError(res.status, code, detail);
}

function base(orgId: string | number): string {
  return `/api/organizations/${orgId}/investigation-cases`;
}

export async function listInvestigationCases(
  orgId: string | number,
  params?: {
    status?: CaseStatus;
    severity?: CaseSeverity;
    source?: CaseSource;
    page?: number;
    page_size?: number;
  }
): Promise<CaseListResponse> {
  const q = new URLSearchParams();
  if (params?.status) q.set('status', params.status);
  if (params?.severity) q.set('severity', params.severity);
  if (params?.source) q.set('source', params.source);
  if (params?.page) q.set('page', String(params.page));
  if (params?.page_size) q.set('page_size', String(params.page_size));
  const qs = q.toString();
  const res = await apiFetch(qs ? `${base(orgId)}/?${qs}` : `${base(orgId)}/`);
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function getInvestigationCase(
  orgId: string | number,
  caseId: string
): Promise<InvestigationCase> {
  const res = await apiFetch(`${base(orgId)}/${caseId}/`);
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function createInvestigationCase(
  orgId: string | number,
  body: CaseCreateRequest
): Promise<InvestigationCase> {
  const res = await apiFetch(`${base(orgId)}/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function closeInvestigationCase(
  orgId: string | number,
  caseId: string,
  close_reason?: string
): Promise<InvestigationCase> {
  const res = await apiFetch(`${base(orgId)}/${caseId}/close/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(close_reason ? { close_reason } : {}),
  });
  if (!res.ok) await parseError(res);
  return res.json();
}

/** Permanently delete a case (history + merge refs). Does not delete ES evidence. */
export async function deleteInvestigationCase(
  orgId: string | number,
  caseId: string
): Promise<void> {
  const res = await apiFetch(`${base(orgId)}/${caseId}/`, {
    method: 'DELETE',
  });
  if (!res.ok) await parseError(res);
}

export async function listCaseHistory(
  orgId: string | number,
  caseId: string,
  order: 'asc' | 'desc' = 'asc'
): Promise<{ page: number; page_size: number; total: number; results: CaseHistoryEntry[] }> {
  const res = await apiFetch(`${base(orgId)}/${caseId}/history/?order=${order}`);
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function listMergeProposals(
  orgId: string | number,
  statusFilter?: MergeProposalStatus
): Promise<{ page: number; page_size: number; total: number; results: MergeProposal[] }> {
  const q = new URLSearchParams();
  if (statusFilter) q.set('status', statusFilter);
  const qs = q.toString();
  const res = await apiFetch(
    qs ? `${base(orgId)}/merge-proposals/?${qs}` : `${base(orgId)}/merge-proposals/`
  );
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function confirmMergeProposal(
  orgId: string | number,
  proposalId: string
): Promise<{ survivor_case: InvestigationCase; proposal: MergeProposal }> {
  const res = await apiFetch(`${base(orgId)}/merge-proposals/${proposalId}/confirm/`, {
    method: 'POST',
  });
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function dismissMergeProposal(
  orgId: string | number,
  proposalId: string
): Promise<MergeProposal> {
  const res = await apiFetch(`${base(orgId)}/merge-proposals/${proposalId}/dismiss/`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  if (!res.ok) await parseError(res);
  return res.json();
}

export async function linkLeadToCase(
  orgId: string | number,
  caseId: string,
  leadId: string
): Promise<InvestigationCase> {
  const res = await apiFetch(`${base(orgId)}/${caseId}/links/leads/${leadId}/`, {
    method: 'POST',
  });
  if (!res.ok) await parseError(res);
  return res.json();
}

export function caseDetailHref(orgId: string | number, caseId: string): string {
  return `/organization/${orgId}/investigation-cases/${caseId}`;
}

/** Case detail with Evidence panel selected (in-page toggle). */
export function caseEvidenceHref(orgId: string | number, caseId: string): string {
  return `/organization/${orgId}/investigation-cases/${caseId}?view=evidence`;
}

/** Case detail with Indicators panel selected (in-page toggle). */
export function caseIndicatorsHref(orgId: string | number, caseId: string): string {
  return `/organization/${orgId}/investigation-cases/${caseId}?view=indicators`;
}

export function casesListHref(orgId: string | number): string {
  return `/organization/${orgId}/investigation-cases`;
}
