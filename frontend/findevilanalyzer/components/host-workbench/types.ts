import type { SystemInfoResponse } from "@/lib/system-detail";
import type { VeeamBackupProvenance } from "@/components/VeeamBackupProvenancePanel";

export type HostWorkbenchTabId =
  | "overview"
  | "processes"
  | "timeline"
  | "filevault"
  | "acquisitions"
  | "file-listing";

export interface WorkbenchSystem extends SystemInfoResponse {
  id: number;
  name: string;
  os: string;
  ip_address: string;
  assigned_analyst: string;
  status: string;
  has_file_listing?: boolean;
  veeam_backup_provenance?: VeeamBackupProvenance | null;
}

export interface HostProcessPidInstance {
  pid: number;
  ppid: number | null;
  parent_name: string;
  source: string;
  created_time: string | null;
  exit_time: string | null;
  command_line: string;
  user: string;
}

export interface HostProcessRow {
  id: number;
  system_id: number;
  process_key: string;
  name: string;
  path: string;
  sha256: string;
  sha1: string;
  md5: string;
  publisher: string;
  sources: string[];
  source_labels: string[];
  source_counts: Record<string, number>;
  execution_count: number;
  first_seen: string | null;
  last_seen: string | null;
  users: string[];
  parent_processes: string[];
  command_lines: string[];
  pid_instances: HostProcessPidInstance[];
  is_lolbin: boolean;
  detection_count: number;
  tagged_malicious: number;
  tagged_suspicious: number;
  has_pid_tree: boolean;
  updated_at: string | null;
}

export interface HostProcessListResponse {
  processes: HostProcessRow[];
  pagination: {
    count: number;
    page: number;
    page_size: number;
    total_pages: number;
  };
  summary: {
    total: number;
    lolbin_count: number;
    with_cmdline_count: number;
    with_pid_tree_count: number;
    tagged_count: number;
    by_source: Record<string, number>;
  };
}

export interface ArtifactCoverageItem {
  file_type: string;
  files_count: number;
  records_processed: number;
  completed_count: number;
  failed_count: number;
  latest_status: string;
}

export interface HostDetectionSummaryItem {
  id: string;
  es_index: string;
  title: string;
  description: string;
  severity_id: number;
  severity: string;
  timestamp: string | null;
  channel: string;
  event_code: string;
  artifact_type: string;
  source_doc_id: string;
}

export interface HostTimelineEventItem {
  id: string;
  kind: "tagged" | "detection";
  tag: "m" | "s" | "g" | null;
  severity: string | null;
  artifact_type: string;
  es_index: string;
  es_doc_id: string;
  timestamp: string | null;
  title: string;
  channel: string;
  event_code: string;
  details: Record<string, string>;
}

export interface HostWorkbenchResponse {
  system: WorkbenchSystem;
  kpis: {
    detections_total: number;
    detections_by_severity: Record<string, number>;
    processes_total: number;
    processes_lolbin: number;
    filevault_total: number;
    acquisitions_total: number;
    processed_files_total: number;
    tagged_counts: { m: number; s: number; g: number };
    total_raw_es_records: number;
  };
  artifact_coverage: ArtifactCoverageItem[];
  top_detections: HostDetectionSummaryItem[];
  notable_processes: HostProcessRow[];
  timeline_events: HostTimelineEventItem[];
  undated_events: HostTimelineEventItem[];
  undated_count: number;
}

export function buildHostSearchHref(
  orgId: string | number,
  esSystemName: string,
  extraQuery?: string
): string {
  const params = new URLSearchParams();
  if (esSystemName) {
    params.set("hs", JSON.stringify([{ op: "eq", v: esSystemName }]));
  }
  if (extraQuery) {
    params.set("q", extraQuery);
  }
  const qs = params.toString();
  return `/organization/${orgId}/search${qs ? `?${qs}` : ""}`;
}

export function formatUtcDateTime(value: string | null | undefined): string {
  if (!value) return "—";
  const d = new Date(value);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1975) return "—";
  return d.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function sourceBadgeLabel(source: string): string {
  const map: Record<string, string> = {
    evtx: "EVTX",
    memory: "Memory",
    defender_mpenginedb: "MpEngineDb",
    defender_mplog: "MPLog",
    prefetch: "Prefetch",
    srum: "SRUM",
    activities_cache: "Win Timeline",
    powershell_history: "PS History",
    amcache: "Amcache",
    shimcache: "Shimcache",
  };
  return map[source] ?? source;
}

export function severityBadgeClass(severity: string | null | undefined): string {
  const s = (severity ?? "").toLowerCase();
  if (s === "critical" || s === "fatal") {
    return "border-rose-500/40 bg-rose-500/15 text-rose-300";
  }
  if (s === "high") {
    return "border-orange-500/40 bg-orange-500/15 text-orange-300";
  }
  if (s === "medium") {
    return "border-amber-500/40 bg-amber-500/15 text-amber-300";
  }
  if (s === "low") {
    return "border-blue-500/40 bg-blue-500/15 text-blue-300";
  }
  return "border-border bg-muted/50 text-muted-foreground";
}
