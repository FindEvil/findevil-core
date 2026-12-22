/** Core edition — Investigation AI APIs are Forensics-only. */

export type AssistantModule =
  | "overview"
  | "search"
  | "incident-timeline"
  | "detections"
  | "identities"
  | "systems"
  | "investigation-cases"
  | "other";

export type AssistantStatus = {
  enabled: false;
  global_enabled: false;
  organization_enabled: false;
  leads_enabled: false;
  triage_jobs_enabled: false;
  investigation_cases_enabled: false;
  malware_analysis_enabled: false;
  read_only: true;
};

export interface EventRef {
  index: string;
  doc_id: string;
}

export interface ConversationContext {
  finding_ids?: string[];
  selected_event_refs?: EventRef[];
  identity_ids?: number[];
  system_ids?: number[];
  host_names?: string[];
  investigation_case_ids?: string[];
  incident_timeline?: boolean;
  module?: AssistantModule;
}

export interface Citation {
  type:
    | "finding"
    | "document"
    | "identity"
    | "system"
    | "detection_run"
    | "other";
  id: string;
  index?: string;
  label?: string;
  organization_id: number;
  url_hint?: string;
  hostname?: string;
  os_display_name?: string;
  status?: string;
  domain?: string;
  level?: string;
  system_name?: string;
  time?: string;
  severity_id?: number;
  event_code?: string;
  channel?: string;
}

export async function getInvestigationAssistantStatus(
  orgId: string,
  opts?: { force?: boolean },
): Promise<AssistantStatus> {
  void orgId;
  void opts;
  return {
    enabled: false,
    global_enabled: false,
    organization_enabled: false,
    leads_enabled: false,
    triage_jobs_enabled: false,
    investigation_cases_enabled: false,
    malware_analysis_enabled: false,
    read_only: true,
  };
}