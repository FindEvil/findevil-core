import type { OfflinePackage, OfflinePackagePhase } from "./types";

/** Upload occupies the first 40% of the offline package progress bar. */
export const OFFLINE_UPLOAD_PROGRESS_WEIGHT = 40;
const OFFLINE_PREPARING_PROGRESS_WEIGHT = 20;
const OFFLINE_UNZIP_PROGRESS_WEIGHT = 35;
const OFFLINE_READING_HOLD = 95;

export type IngestProgressSnapshot = {
  phase?: string;
  bytes_done?: number;
  bytes_total?: number;
  error_code?: string;
  error_message?: string;
};

export function extractIngestErrorMessage(snapshot: SystemIngestSnapshot): string | undefined {
  const message = snapshot.ingest_progress?.error_message;
  return typeof message === "string" && message.trim() ? message.trim() : undefined;
}

export type SystemIngestSnapshot = {
  status?: string;
  hostname?: string;
  ingest_progress?: IngestProgressSnapshot | null;
};

const BYTE_PHASES: OfflinePackagePhase[] = [
  "preparing_archive",
  "unzipping",
  "extracting_image",
];

function bytePercent(done: number, total: number): number {
  if (total <= 0) return 0;
  return Math.round((done / total) * 100);
}

export function formatOfflineElapsed(startedAtMs: number, nowMs: number): string {
  const elapsedMs = Math.max(0, nowMs - startedAtMs);
  const totalSeconds = Math.max(0, Math.floor(elapsedMs / 1000));
  if (totalSeconds < 60) {
    return `${totalSeconds}s`;
  }
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return `${minutes}m ${String(seconds).padStart(2, "0")}s`;
}

export function offlineOverallProgress(
  pkg: Pick<
    OfflinePackage,
    "phase" | "uploadProgress" | "bytesDone" | "bytesTotal"
  >
): number {
  if (pkg.phase === "ready" || pkg.phase === "confirmed") return 100;
  if (pkg.phase === "uploading") {
    return Math.round((Math.min(pkg.uploadProgress, 100) / 100) * OFFLINE_UPLOAD_PROGRESS_WEIGHT);
  }
  if (pkg.phase === "stored" || pkg.phase === "queued") {
    return OFFLINE_UPLOAD_PROGRESS_WEIGHT;
  }
  if (pkg.phase === "preparing_archive") {
    const pct = bytePercent(pkg.bytesDone, pkg.bytesTotal);
    return OFFLINE_UPLOAD_PROGRESS_WEIGHT + Math.round((pct / 100) * OFFLINE_PREPARING_PROGRESS_WEIGHT);
  }
  if (pkg.phase === "unzipping" || pkg.phase === "extracting_image") {
    const pct = bytePercent(pkg.bytesDone, pkg.bytesTotal);
    return (
      OFFLINE_UPLOAD_PROGRESS_WEIGHT +
      OFFLINE_PREPARING_PROGRESS_WEIGHT +
      Math.round((pct / 100) * OFFLINE_UNZIP_PROGRESS_WEIGHT)
    );
  }
  if (pkg.phase === "reading_host_details") {
    return OFFLINE_READING_HOLD;
  }
  return 0;
}

export function offlineProgressLabel(
  pkg: Pick<
    OfflinePackage,
    | "phase"
    | "uploadProgress"
    | "bytesDone"
    | "bytesTotal"
    | "phaseStartedAt"
    | "cloudSource"
  >,
  options?: { nowMs?: number }
): string {
  const nowMs = options?.nowMs ?? Date.now();
  const isCloud = Boolean(pkg.cloudSource);
  switch (pkg.phase) {
    case "pending":
      return isCloud ? "Selected for pull" : "Ready to upload";
    case "uploading":
      return isCloud
        ? "Starting bucket pull…"
        : `Uploading ${Math.min(pkg.uploadProgress, 99)}%`;
    case "stored":
      return isCloud ? "Pull queued" : "Stored";
    case "queued":
      return `Queued · ${formatOfflineElapsed(pkg.phaseStartedAt ?? nowMs, nowMs)}`;
    case "preparing_archive": {
      const pct = bytePercent(pkg.bytesDone, pkg.bytesTotal);
      if (isCloud) {
        return pct > 0 ? `Pulling from bucket ${pct}%` : "Pulling from bucket…";
      }
      return pct > 0 ? `Preparing archive ${pct}%` : "Preparing archive…";
    }
    case "unzipping": {
      const pct = bytePercent(pkg.bytesDone, pkg.bytesTotal);
      return pct > 0 ? `Unzipping ${pct}%` : "Unzipping…";
    }
    case "extracting_image": {
      const pct = bytePercent(pkg.bytesDone, pkg.bytesTotal);
      return pct > 0 ? `Extracting disk image ${pct}%` : "Extracting disk image…";
    }
    case "reading_host_details":
      return `Reading host details · ${formatOfflineElapsed(pkg.phaseStartedAt ?? nowMs, nowMs)}`;
    case "ready":
      return "Ready to confirm";
    case "confirmed":
      return "Confirmed";
    case "error":
      return "Failed";
    default:
      return "";
  }
}

export function applyIngestSnapshot(
  pkg: OfflinePackage,
  snapshot: SystemIngestSnapshot
): Partial<OfflinePackage> {
  if (snapshot.status === "Extraction Failed") {
    return {
      phase: "error",
      error: extractIngestErrorMessage(snapshot) || pkg.error || "Extraction failed",
    };
  }
  if (snapshot.status === "Awaiting Confirmation") {
    return { phase: "ready", error: undefined };
  }

  const ingest = snapshot.ingest_progress;
  const rawPhase = ingest?.phase || "";
  if (rawPhase === "failed") {
    return {
      phase: "error",
      error: extractIngestErrorMessage(snapshot) || pkg.error || "Extraction failed",
    };
  }
  const valid: OfflinePackagePhase[] = [
    "stored",
    "queued",
    "preparing_archive",
    "unzipping",
    "extracting_image",
    "reading_host_details",
    "ready",
  ];
  if (!valid.includes(rawPhase as OfflinePackagePhase)) {
    return {};
  }
  const phase = rawPhase as OfflinePackagePhase;
  const bytesDone = Number(ingest?.bytes_done || 0);
  const bytesTotal = Number(ingest?.bytes_total || 0);
  const patch: Partial<OfflinePackage> = {
    phase,
    bytesDone,
    bytesTotal,
  };
  if (BYTE_PHASES.includes(phase) && bytesTotal > 0) {
    patch.extractionProgress = bytePercent(bytesDone, bytesTotal);
  }
  return patch;
}

export function retryKind(pkg: OfflinePackage): "store" | "reingest" | null {
  if (pkg.phase !== "error") return null;
  if (pkg.compressedFileId && pkg.systemId) return "reingest";
  return "store";
}
