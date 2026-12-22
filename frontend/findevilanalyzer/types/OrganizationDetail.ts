import type { EdrSystemMetadata } from "@/lib/edr-system";
import type { HostnameHistoryEntry } from "@/lib/hostname-history";

export interface OrganizationSystem {
  id: number;
  name: string;
  os: string;
  ip_address: string;
  ip_addresses?: string[];
  assigned_analyst: string;
  status: string;
  processing_progress: number;
  hostname?: string;
  /** On-disk / Elasticsearch system_name (often a collection-prefixed folder). */
  folder_path?: string;
  /** Canonical Elasticsearch system_name (locked at parse time). */
  system_name_for_es?: string;
  organization_id?: number;
  hostname_history?: HostnameHistoryEntry[];
  os_version?: string;
  os_display_name?: string;
  domain?: string;
  system_info_extracted?: boolean;
  system_info_source?: string;
  system_metadata?: EdrSystemMetadata & Record<string, unknown>;
  agent_status?: "online" | "offline" | "unknown" | "no_agent";
  agent_status_label?: string;
  last_seen_at?: string | null;
  pipeline_status?: "idle" | "processing" | "ready" | "error";
  pipeline_status_label?: string;
  system_type?: string | null;
  is_domain_controller?: boolean;
  has_file_listing?: boolean;
  ingest_progress?: Record<string, unknown>;
  veeam_backup_provenance?: {
    file_name: string;
    size_bytes: number;
    sha256: string;
    format_version: number;
    metadata_checksum_verified: boolean;
    machine_name: string;
    mft_sources: Array<{
      partition_index: number;
      partition_offset: number;
      inner_path: string;
      disk_stream_sha256: string;
    }>;
  } | null;
}

export interface HostParseSummary {
  files_total: number;
  files_completed: number;
  files_failed: number;
  files_parsing: number;
  files_pending: number;
  records_indexed: number;
  records_failed: number;
}

export interface HostLatestAcquisitionSummary {
  id: number;
  acquisition_display_id: string;
  status: string;
  source: string;
  provider: string;
  created_at: string | null;
  completed_at: string | null;
}

export interface HostSummaryMetrics {
  findings_count: number;
  high_plus_findings_count: number;
  highest_severity_id: number | null;
  malicious_tags: number;
  suspicious_tags: number;
  parse: HostParseSummary;
  latest_acquisition: HostLatestAcquisitionSummary | null;
}

export interface OrganizationHostsSummaryResponse {
  organization_id: number;
  es_available: boolean;
  hosts: Record<string, HostSummaryMetrics>;
}

export interface DetectionGroup {
  id: string;
  name: string;
  description: string;
  detection_count: number;
  created_at: string;
}

export interface OrganizationDetectionGroup {
  id: string;
  group: DetectionGroup;
  added_at: string;
  status: "active" | "disabled";
}

export interface OrganizationDetail {
  id: number;
  name: string;
  organization_name_for_es?: string;
  description: string;
  created_at: string;
  last_updated: string;
  systems: OrganizationSystem[];
  detection_groups?: OrganizationDetectionGroup[];
  setup_completed_at?: string | null;
  setup_state?: {
    integrations_skipped?: boolean;
    storage_skipped?: boolean;
  };
  falcon_configured?: boolean;
  storage_configured?: boolean;
  storage_limit_bytes?: number;
  storage_used_bytes?: number;
  storage_used_percent?: number;
  storage_backend_mode?: "platform" | "customer";
}
