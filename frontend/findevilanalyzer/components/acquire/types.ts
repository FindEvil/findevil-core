export type AcquireSource = "edr" | "offline" | "cloud_bucket";

export type AcquireStepId =
  | "source"
  | "host"
  | "profile"
  | "offline"
  | "cloud_bucket"
  | "offline_confirm"
  | "review"
  | "progress"
  | "summary";

export interface AcquisitionHost {
  id: number;
  name: string;
  hostname: string;
  os: string;
  os_display_name?: string;
  ip_address?: string | null;
  edr_platform?: string;
  edr_online_state?: string;
  edr_status?: string;
  last_edr_sync?: string;
}

export interface AcquisitionProfileArtifact {
  label: string;
  remote_path: string;
  notes?: string;
}

export type AcquisitionProfileSource = "builtin" | "custom";

/** Sentinel id for ad-hoc catalog selection in the Acquire wizard (not sent to the API). */
export const CUSTOM_ARTIFACTS_PROFILE_ID = "__custom_artifacts__";

export interface AcquisitionProfile {
  id: string;
  name: string;
  description: string;
  os_targets: string[];
  artifact_count: number;
  artifacts: AcquisitionProfileArtifact[];
  source?: AcquisitionProfileSource;
}

export interface CustomCollectionPath {
  label: string;
  remote_path: string;
}

export interface ArtifactCatalogPath {
  label: string;
  remote_path: string;
  notes?: string;
}

export interface ArtifactCatalogEntry {
  id: string;
  name: string;
  description: string;
  os: string;
  category: string;
  paths: ArtifactCatalogPath[];
  supporting_paths: ArtifactCatalogPath[];
  file_count: number;
}

export interface ArtifactCatalogResponse {
  categories: string[];
  artifacts: ArtifactCatalogEntry[];
}

export interface OrganizationCollectionProfile {
  id: number;
  public_id: string;
  name: string;
  description: string;
  os: string;
  artifact_ids: string[];
  custom_paths: CustomCollectionPath[];
  archived: boolean;
  artifact_count?: number;
  artifacts?: AcquisitionProfileArtifact[];
  created_at?: string;
  updated_at?: string;
}

export interface ProcessedFileSummary {
  id: number;
  file_name: string;
  file_path: string;
  file_type: string;
  parser_name: string;
  status: "PENDING" | "PARSING" | "COMPLETED" | "FAILED" | string;
  records_processed: number;
  failed_records: number;
  error_message?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  size_bytes?: number | null;
  duration_ms?: number | null;
  /** Position in the deployment memory queue (1 = next); 0 when running. */
  memory_queue_position?: number | null;
}

export interface ParseByTypeItem {
  file_type: string;
  display_name: string;
  files_total: number;
  files_completed: number;
  files_failed: number;
  files_parsing: number;
  files_pending: number;
  size_bytes: number | null;
  duration_ms: number | null;
  work_duration_ms: number | null;
  records_indexed: number;
  records_failed: number;
}

export interface ParseSummary {
  records_indexed?: number;
  records_failed?: number;
  files_total?: number;
  files_completed?: number;
  files_failed?: number;
  files_parsing?: number;
  files_pending?: number;
  size_bytes?: number | null;
  duration_ms?: number | null;
  work_duration_ms?: number | null;
}

export interface CloudStorageLocation {
  provider: string | null;
  provider_label: string;
  bucket: string | null;
  region: string | null;
  namespace?: string | null;
  object_key: string;
  storage_uri: string;
  console_url?: string | null;
}

export interface AcquisitionArtifactResult {
  id: number;
  label: string;
  remote_path: string;
  status: string;
  error?: string | null;
  started_at?: string | null;
  completed_at?: string | null;
  local_filename?: string | null;
  cloud_uploaded?: boolean;
  cloud_object_key?: string | null;
  cloud_upload_error?: string | null;
  cloud_storage_location?: CloudStorageLocation | null;
  parse_status?: "pending" | "parsing" | "complete" | "failed" | "partial" | "not_applicable";
  records_indexed?: number;
  records_failed?: number;
  size_bytes?: number | null;
  duration_ms?: number | null;
  work_duration_ms?: number | null;
  notes?: string;
  processed_files?: ProcessedFileSummary[];
}

export interface AcquisitionJobResult {
  id: number;
  acquisition_display_id?: string;
  system_id: number;
  system_name?: string | null;
  system_hostname?: string | null;
  source: AcquireSource;
  profile_id?: string | null;
  status: string;
  storage_folder?: string | null;
  provider?: string | null;
  provider_label?: string | null;
  can_cancel?: boolean;
  summary: {
    total?: number;
    succeeded?: number;
    failed?: number;
    skipped?: number;
    phase?: string;
    flow_state?: string;
    collection_notice?: string;
  };
  plan?: CollectionPlanPreview;
  error?: string | null;
  initiated_by_display?: string | null;
  created_at: string;
  completed_at?: string | null;
  artifacts?: AcquisitionArtifactResult[];
  task_id?: string;
  message?: string;
  poll_status?: string;
  current?: number;
  total?: number;
  acquisition_progress_percent?: number;
  parse_progress_percent?: number | null;
  parse_status?: "pending" | "parsing" | "complete" | "failed" | "partial" | "not_applicable";
  parse_summary?: ParseSummary | null;
  parse_by_type?: ParseByTypeItem[];
  /** Present for offline uploads — original collection package filename. */
  offline_upload_label?: string | null;
  cloud_uploaded?: boolean;
  cloud_object_key?: string | null;
  cloud_upload_error?: string | null;
  cloud_storage_location?: CloudStorageLocation | null;
  started_at?: string | null;
}

export type CollectionCapabilityState =
  | "supported"
  | "limited"
  | "needs_permission"
  | "not_supported"
  | "unknown";

export interface CollectionProfileCapability {
  profile_id: string;
  supported: number;
  unsupported: number;
}

export interface CollectionProviderCapability {
  provider: string;
  state: CollectionCapabilityState;
  reason: string;
  profiles: CollectionProfileCapability[];
}

export interface CollectionCapabilitiesResponse {
  system_id: number;
  providers: CollectionProviderCapability[];
}

export interface CollectionPlanStep {
  label: string;
  remote_path: string;
  native?: string;
  status: "ok" | "unsupported";
  reason?: string;
}

export interface CollectionPlanPreview {
  system_id: number;
  provider: string;
  notice?: string;
  steps: CollectionPlanStep[];
  limits?: Record<string, number>;
}

export const COLLECTION_STARTABLE_STATES: CollectionCapabilityState[] = [
  "supported",
  "limited",
  "unknown",
];

export function providerDisplayName(provider: string): string {
  switch (provider) {
    case "falcon":
      return "CrowdStrike Falcon";
    case "velociraptor":
      return "Velociraptor";
    case "sentinelone":
      return "SentinelOne";
    case "fortiedr":
      return "FortiEDR";
    default:
      return provider;
  }
}

export function profileCapabilityForProvider(
  capabilities: CollectionProviderCapability | null | undefined,
  profileId: string
): CollectionProfileCapability | null {
  if (!capabilities) return null;
  return capabilities.profiles.find((row) => row.profile_id === profileId) ?? null;
}

export function isProfileStartableOnProvider(
  capability: CollectionProviderCapability,
  profileId: string
): boolean {
  if (!COLLECTION_STARTABLE_STATES.includes(capability.state)) {
    return false;
  }
  const row = profileCapabilityForProvider(capability, profileId);
  return Boolean(row && row.supported > 0);
}

export function isOrgCustomProfileId(profileId: string): boolean {
  return profileId.startsWith("custom:");
}

export function profileDisabledReason(
  providers: CollectionProviderCapability[],
  profileId: string
): string | null {
  if (profileId === CUSTOM_ARTIFACTS_PROFILE_ID || isOrgCustomProfileId(profileId)) {
    const startable = providers.filter((row) =>
      COLLECTION_STARTABLE_STATES.includes(row.state)
    );
    if (startable.length === 0) {
      const reason = providers.find((row) => row.reason)?.reason;
      return reason || "Collection is not supported on any EDR linked to this host.";
    }
    return null;
  }
  const startable = providers.filter((row) =>
    COLLECTION_STARTABLE_STATES.includes(row.state)
  );
  if (startable.length === 0) {
    const reason = providers.find((row) => row.reason)?.reason;
    return reason || "Collection is not supported on any EDR linked to this host.";
  }
  if (startable.some((row) => isProfileStartableOnProvider(row, profileId))) {
    return null;
  }
  const blocked = startable
    .map((row) => {
      const summary = profileCapabilityForProvider(row, profileId);
      if (summary && summary.unsupported > 0 && summary.supported === 0) {
        return row.reason;
      }
      return row.reason || `This profile cannot be collected on ${providerDisplayName(row.provider)}.`;
    })
    .find(Boolean);
  return blocked || "This profile cannot be collected on the linked EDRs.";
}

export const ACQUIRE_STEPS_EDR: { id: AcquireStepId; label: string }[] = [
  { id: "source", label: "Source" },
  { id: "host", label: "Host" },
  { id: "profile", label: "Profile" },
  { id: "review", label: "Review" },
];

export const ACQUIRE_STEPS_ADD_OFFLINE_TO_HOST: { id: AcquireStepId; label: string }[] = [
  { id: "offline", label: "Upload" },
  { id: "offline_confirm", label: "Confirm" },
];

export const ACQUIRE_STEPS_OFFLINE: { id: AcquireStepId; label: string }[] = [
  { id: "source", label: "Source" },
  { id: "offline", label: "Upload" },
  { id: "offline_confirm", label: "Confirm details" },
];

export const ACQUIRE_STEPS_CLOUD_BUCKET: { id: AcquireStepId; label: string }[] = [
  { id: "source", label: "Source" },
  { id: "cloud_bucket", label: "Cloud bucket" },
  { id: "offline_confirm", label: "Confirm details" },
];

export type OfflinePackagePhase =
  | "pending"
  | "uploading"
  | "stored"
  | "queued"
  | "preparing_archive"
  | "unzipping"
  | "extracting_image"
  | "reading_host_details"
  | "ready"
  | "error"
  | "confirmed";

export interface OfflineSystemDetails {
  name: string;
  hostname: string;
  os: string;
  ip_address: string;
  os_display_name: string;
  ip_addresses?: string[];
}

export interface CloudIntakeSource {
  bucketId: number;
  objectKey: string;
  kind: "archive" | "disk_image";
}

export interface OfflinePackage {
  id: string;
  file: File | null;
  filename?: string;
  sizeBytes?: number;
  cloudSource?: CloudIntakeSource;
  systemId?: number;
  compressedFileId?: number;
  uploadProgress: number;
  extractionProgress: number;
  bytesDone: number;
  bytesTotal: number;
  phase: OfflinePackagePhase;
  phaseStartedAt?: number;
  error?: string;
  details: OfflineSystemDetails;
  /** When true, upload targets an existing system (do not delete on wizard abandon). */
  usesExistingSystem?: boolean;
}

export function packageFilename(pkg: Pick<OfflinePackage, "file" | "filename">): string {
  return pkg.filename || pkg.file?.name || "collection.zip";
}

export {
  OFFLINE_UPLOAD_PROGRESS_WEIGHT,
  offlineOverallProgress,
  offlineProgressLabel,
} from "./offline-progress";

export function osProfileFilter(os: string): string {
  const normalized = (os || "").toLowerCase();
  if (normalized.includes("mac")) return "macos";
  if (normalized.includes("win")) return "windows";
  return normalized;
}

export function onlineStateLabel(state?: string): string {
  const value = (state || "unknown").toLowerCase();
  if (value === "online") return "Online";
  if (value === "offline") return "Offline";
  return "Unknown";
}

export function acquireSourceLabel(source: AcquireSource | string): string {
  if (source === "offline") return "Offline collection";
  if (source === "cloud_bucket" || source === "cloud_intake") return "Cloud bucket";
  if (source === "edr") return "EDR";
  return source;
}

export function jobStatusLabel(status: string): string {
  switch (status) {
    case "complete":
      return "Complete";
    case "partial":
      return "Partial";
    case "failed":
      return "Failed";
    case "running":
      return "Running";
    case "queued":
      return "Queued";
    case "cancelled":
      return "Cancelled";
    default:
      return status;
  }
}

export function edrCollectionProgressLine(job: AcquisitionJobResult): string {
  const summary = job.summary || {};
  if (job.provider === "velociraptor") {
    if (summary.phase === "importing") {
      return "Importing files from Velociraptor…";
    }
    if (summary.flow_state === "finished" && (job.status === "running" || job.status === "queued")) {
      return "Collection finished on server · preparing import…";
    }
    if (job.status === "running" && summary.flow_state === "running") {
      return "Collection running on Velociraptor…";
    }
    if (job.status === "queued" || summary.flow_state === "queued") {
      return "Collection queued on Velociraptor…";
    }
  }
  if (job.status === "running" && summary.phase === "discovering") {
    return "Discovering artifacts…";
  }
  if (job.status === "running") {
    return "Processing collection…";
  }
  if ((summary.total ?? 0) === 0) {
    return "Preparing acquisition…";
  }
  return `${summary.succeeded ?? 0}/${summary.total ?? 0} artifacts collected`;
}

/** Terminal artifact counts / total — matches ActiveAcquisitionJobsPanel. */
export function artifactProgressPercent(job: AcquisitionJobResult): number {
  if (job.acquisition_progress_percent != null) {
    return job.acquisition_progress_percent;
  }
  const artifacts = job.artifacts || [];
  if (!artifacts.length) {
    const total = job.summary?.total ?? 0;
    const done = (job.summary?.succeeded ?? 0) + (job.summary?.failed ?? 0);
    return total > 0 ? Math.round((done / total) * 100) : 0;
  }
  const terminal = artifacts.filter((a) =>
    ["success", "failed", "skipped"].includes(a.status)
  ).length;
  return Math.round((terminal / artifacts.length) * 100);
}

export function formatParseSummary(
  summary?: {
    records_indexed?: number;
    records_failed?: number;
    files_total?: number;
    files_completed?: number;
    files_failed?: number;
  } | null
): string | null {
  if (!summary) return null;
  const parts: string[] = [];
  const filesTotal = summary.files_total ?? 0;
  const filesCompleted = summary.files_completed ?? 0;
  const filesFailed = summary.files_failed ?? 0;
  const indexed = summary.records_indexed ?? 0;
  const recordErrors = summary.records_failed ?? 0;

  if (filesTotal > 0) {
    parts.push(`${filesCompleted}/${filesTotal} files parsed`);
    if (filesFailed > 0) {
      parts.push(`${filesFailed} file${filesFailed === 1 ? "" : "s"} failed`);
    }
  }
  if (indexed > 0) {
    parts.push(`${indexed.toLocaleString()} records indexed`);
  }
  if (recordErrors > 0) {
    parts.push(`${recordErrors.toLocaleString()} record errors`);
  }
  return parts.length > 0 ? parts.join(" · ") : null;
}

export function isParsePipelinePending(job: AcquisitionJobResult): boolean {
  const succeeded = job.summary?.succeeded ?? 0;
  if (succeeded <= 0) return false;
  const filesTotal = job.parse_summary?.files_total ?? 0;
  if (job.parse_status === "not_applicable" || !job.parse_status) {
    return true;
  }
  if (job.parse_status === "pending" && filesTotal === 0) {
    return true;
  }
  return false;
}

export function jobNeedsPolling(job: AcquisitionJobResult): boolean {
  if (job.status === "queued" || job.status === "running") return true;
  if (isParseInProgress(job.parse_status, job.parse_progress_percent)) return true;
  return isParsePipelinePending(job);
}

export function acquisitionStatusDetail(job: AcquisitionJobResult): string {
  const summary = job.summary || {};
  const phase = summary.phase;
  const filesFailed = job.parse_summary?.files_failed ?? 0;
  const filesParsing = job.parse_summary?.files_parsing ?? 0;
  const filesPending = job.parse_summary?.files_pending ?? 0;
  const parseActive = filesParsing + filesPending;
  const artifactFailed = summary.failed ?? 0;
  const artifactTotal = summary.total ?? 0;
  const artifactsCollected = summary.succeeded ?? 0;

  if (job.status === "queued") {
    return "Queued";
  }

  if (job.status === "running") {
    if (job.provider === "velociraptor") {
      if (phase === "importing") {
        return "Importing from Velociraptor";
      }
      const flowState = summary.flow_state;
      if (flowState === "finished") {
        return "Importing from Velociraptor";
      }
      if (flowState === "running") {
        return "Collecting on Velociraptor";
      }
      if (flowState === "queued") {
        return "Queued on Velociraptor";
      }
    }
    if (phase === "discovering") {
      return "Discovering artifacts…";
    }
    if (artifactTotal === 0) {
      return "Preparing acquisition…";
    }
    const collectionTerminal = artifactsCollected + artifactFailed + (summary.skipped ?? 0);
    if (collectionTerminal < artifactTotal) {
      return `Collecting artifacts (${artifactsCollected}/${artifactTotal})`;
    }
  }

  if (job.status === "failed") {
    if (artifactFailed > 0) {
      return `Acquisition failed · ${artifactFailed} artifact${artifactFailed === 1 ? "" : "s"} failed`;
    }
    return "Acquisition failed";
  }

  const parseStatus = job.parse_status;

  if (parseStatus === "parsing" || parseStatus === "pending") {
    if (parseActive > 0) {
      return `Parsing (${parseActive} active)`;
    }
    if (parseStatus === "pending") {
      return "Acquisition complete · Parsing pending";
    }
    return "Parsing…";
  }

  if (parseStatus === "failed") {
    return filesFailed > 0
      ? `Failed · ${filesFailed} file${filesFailed === 1 ? "" : "s"} failed`
      : "Failed";
  }

  if (parseStatus === "partial") {
    return filesFailed > 0
      ? `Partially complete · ${filesFailed} file${filesFailed === 1 ? "" : "s"} failed`
      : "Partially complete";
  }

  if (artifactFailed > 0) {
    return `Partially complete · ${artifactFailed} artifact${artifactFailed === 1 ? "" : "s"} failed to collect`;
  }

  if (isParsePipelinePending(job)) {
    return "Discovery complete · parsing starting…";
  }

  if (filesFailed > 0) {
    return `Acquisition complete · ${filesFailed} file${filesFailed === 1 ? "" : "s"} failed`;
  }

  return "Acquisition complete";
}

export function acquisitionStatusClass(job: AcquisitionJobResult): string {
  if (job.status === "failed" || job.parse_status === "failed") {
    return "font-medium text-destructive";
  }
  if (
    job.status === "partial" ||
    job.parse_status === "partial" ||
    (job.summary?.failed ?? 0) > 0
  ) {
    return "font-medium text-destructive";
  }
  if (
    job.status === "running" ||
    job.status === "queued" ||
    job.parse_status === "parsing" ||
    job.parse_status === "pending" ||
    isParsePipelinePending(job)
  ) {
    return "font-medium text-primary";
  }
  return "font-medium";
}

export function parseStatusDetail(
  status?: AcquisitionJobResult["parse_status"],
  summary?: AcquisitionJobResult["parse_summary"]
): string {
  const filesFailed = summary?.files_failed ?? 0;
  const filesParsing = summary?.files_parsing ?? 0;
  const filesPending = summary?.files_pending ?? 0;
  const active = filesParsing + filesPending;

  if (status === "parsing" || status === "pending") {
    if (active > 0) {
      return `${parseStatusLabel(status)} (${active} active)`;
    }
    return parseStatusLabel(status);
  }

  if (status === "failed") {
    return filesFailed > 0
      ? `Failed (${filesFailed} file${filesFailed === 1 ? "" : "s"})`
      : "Failed";
  }

  if (status === "partial") {
    return filesFailed > 0
      ? `Partial (${filesFailed} file${filesFailed === 1 ? "" : "s"} failed)`
      : "Partial";
  }

  if (status === "complete" && filesFailed > 0) {
    return `Complete (${filesFailed} failed)`;
  }

  return parseStatusLabel(status);
}

export function isParseInProgress(
  status?: AcquisitionJobResult["parse_status"],
  progress?: number | null
): boolean {
  if (status !== "parsing" && status !== "pending") return false;
  return progress == null || progress < 100;
}

export function parseStatusLabel(
  status?: "pending" | "parsing" | "complete" | "failed" | "partial" | "not_applicable" | string
): string {
  switch (status) {
    case "complete":
      return "Complete";
    case "partial":
      return "Partial";
    case "parsing":
      return "Parsing";
    case "failed":
      return "Failed";
    case "pending":
      return "Pending";
    case "not_applicable":
      return "N/A";
    default:
      return status || "Unknown";
  }
}

export function processedFileStatusClass(status: string): string {
  if (status === "COMPLETED") {
    return "bg-green-500/10 text-green-600 dark:text-green-400";
  }
  if (status === "FAILED") {
    return "bg-destructive/10 text-destructive";
  }
  if (status === "PARSING") {
    return "bg-primary/10 text-primary";
  }
  return "bg-muted text-muted-foreground";
}
