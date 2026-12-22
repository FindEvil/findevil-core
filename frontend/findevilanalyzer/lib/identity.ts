/**
 * Types and helpers for the Identity module (OpenAPI OrganizationIdentity).
 * Activity event helpers remain in user-activity.ts for shared formatters.
 */

import { apiFetch } from '@/lib/api-client';

export type AccountType = "local" | "domain" | "machine" | "unknown";

export type IdentityFilter = "all" | "users_only" | "machine_only";

export interface GroupObservation {
  name: string;
  sid?: string | null;
  first_seen?: string | null;
  last_seen?: string | null;
  source: "logon" | "membership_change" | "sam" | string;
}

export interface PrivilegeObservation {
  name: string;
  first_seen?: string | null;
  last_seen?: string | null;
  logon_id?: string | null;
  source: string;
}

export interface RdpDestinationObservation {
  host: string;
  username_hint?: string | null;
  cert_hash?: string | null;
  mru_index?: number | null;
  last_write?: string | null;
  system_name?: string | null;
  source: "registry_tsc" | string;
}

export interface ReconstructedSession {
  logon_id: string;
  system_name: string;
  first_seen?: string | null;
  last_seen?: string | null;
  event_count: number;
  completeness: "inferred" | "open_ended" | "complete";
  signals: string[];
  sample_event_codes: string[];
  linked_logon_id?: string | null;
  logon_type?: number | null;
  is_rdp?: boolean | null;
  search_query?: string | null;
  search_path?: string | null;
  notes?: string | null;
}

/** @deprecated Use ReconstructedSession — kept for transitional imports. */
export type SessionObservation = ReconstructedSession;

export interface OrganizationIdentity {
  id: number;
  sid?: string | null;
  display_name: string;
  /** Legacy alias of display_name from API. */
  username?: string;
  account_type: AccountType;
  is_machine_account: boolean;
  username_variants: string[];
  profile_paths?: string[];
  system_names: string[];
  artifact_sources: string[];
  first_seen: string | null;
  last_seen: string | null;
  observed_groups?: GroupObservation[];
  observed_privileges?: PrivilegeObservation[];
  rdp_destinations?: RdpDestinationObservation[];
  group_count?: number;
  privilege_count?: number;
  high_privilege?: boolean;
}

export interface IdentityListResponse {
  results: OrganizationIdentity[];
  count: number;
  total_count?: number;
  page: number;
  page_size: number;
  user_count?: number;
  machine_count?: number;
  high_privilege_count?: number;
  domain_count?: number;
  local_count?: number;
  available_sources?: string[];
}

export interface IdentitySyncResponse {
  synced_count: number;
  created?: number;
  updated?: number;
  message?: string;
}

export interface IdentityActivityResponse {
  hits?: Record<string, unknown>[];
  total?: number;
  from?: number;
  size?: number;
}

export interface SessionEventHit {
  type?: string;
  '@timestamp'?: string | number | null;
  system_name?: string | null;
  class_uid?: number | null;
  disposition_id?: number | null;
  logon_type_id?: number | null;
  message?: string | null;
  metadata?: Record<string, unknown>;
  unmapped?: Record<string, unknown>;
  actor?: {
    user?: {
      name?: string | null;
      uid?: string | null;
      domain?: string | null;
    };
  } | null;
  src_endpoint?: Record<string, unknown> | null;
  resources?: Array<Record<string, unknown>>;
  finding_info?: Record<string, unknown> | null;
}

export interface SessionEventsResponse {
  results: SessionEventHit[];
  count: number;
  total?: number;
  earliest?: string | null;
  latest?: string | null;
  system_name: string;
  logon_id: string;
}

export async function fetchSessionEvents(
  orgId: number | string,
  params: { system_name: string; logon_id: string; size?: number }
): Promise<SessionEventsResponse> {
  const qs = new URLSearchParams({
    system_name: params.system_name,
    logon_id: params.logon_id,
  });
  if (params.size != null) qs.set('size', String(params.size));
  const res = await apiFetch(
    `/api/organizations/${orgId}/session-events/?${qs.toString()}`
  );
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(
      (body as { error?: string }).error ||
        `Failed to load session events (${res.status})`
    );
  }
  return res.json();
}

export interface IdentitySubResourceResponse<T> {
  results: T[];
  count?: number;
  empty_reason?: string | null;
}

/** Fallback empty-state copy when API omits empty_reason (CON-ID-001 / REQ-ID-032/053). */
export const EMPTY_REASON_GROUPS_FALLBACK =
  "Required Event ID 4627 (group membership at logon) or SAM local group data was not present in evidence for this identity.";

export const EMPTY_REASON_PRIVILEGES_FALLBACK =
  "Required Event ID 4672 (special privileges assigned) was not present in evidence for this identity.";

export const EMPTY_REASON_RDP_FALLBACK =
  "Terminal Server Client history was not found — NTUSER hive may be absent, or mstsc /public may have been used (skips writing destination history).";

export function isMachineIdentity(identity: OrganizationIdentity): boolean {
  return (
    identity.is_machine_account === true ||
    identity.account_type === "machine" ||
    (identity.display_name || "").trim().endsWith("$")
  );
}

export function formatAccountType(accountType: AccountType | string): string {
  switch (accountType) {
    case "local":
      return "Local";
    case "domain":
      return "Domain";
    case "machine":
      return "Machine";
    default:
      return "Unknown";
  }
}

export {
  type ActivityCategory,
  formatTimestamp,
  truncateSidMiddle,
  compactSystemLabel,
  formatArtifactSourceLabel,
  parseDomainUser,
  eventSummary,
  artifactTypeFromHit,
  classifyActivityHit,
  extractEventKeyFields,
  sanitizeEventForRawJson,
  isLoginOrSessionHit,
  isLogonEvtxHit,
  evtxEventSummary,
  ualEventSummary,
} from "@/lib/user-activity";
