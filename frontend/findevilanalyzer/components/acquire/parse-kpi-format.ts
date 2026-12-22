/** Shared parse-KPI formatters (GUD-002 / GUD-003 / GUD-011). */

const BYTE_UNITS = ["B", "KB", "MB", "GB", "TB"] as const;

const ARTIFACT_AREA_ALIASES: Record<string, string> = {
  mft: "mft",
  mft2es: "mft",
  evtx: "evtx",
  usn: "usn",
  usnjrnl: "usn",
  registry: "registry",
  mplog: "mplog",
  defender: "mplog",
  console_history: "powershell",
  powershell: "powershell",
  prefetch: "prefetch",
  prefetch2es: "prefetch",
  ual: "ual",
  ual2es: "ual",
  useraccesslogging: "ual",
  shellbags: "shellbags",
  shellbags2es: "shellbags",
  lnk: "lnk",
  lnk2es: "lnk",
  browser_activity: "browser_activity",
  browser_activity2es: "browser_activity",
  activities_cache: "activities_cache",
  activities_cache2es: "activities_cache",
  mpenginedb: "mpenginedb",
  mpenginedb2es: "mpenginedb",
  memory: "memory",
  memory2es: "memory",
};

export function processedFileAreaKey(
  fileType?: string | null,
  parserName?: string | null
): string {
  for (const raw of [parserName, fileType]) {
    const alias = (raw || "").trim().toLowerCase();
    if (alias && ARTIFACT_AREA_ALIASES[alias]) {
      return ARTIFACT_AREA_ALIASES[alias];
    }
  }
  const key = (fileType || parserName || "").trim().toLowerCase();
  return key || "other";
}

export function formatParseBytes(bytes: number | null | undefined): string {
  if (bytes == null) return "—";
  if (bytes === 0) return "0 B";
  const k = 1024;
  const exponent = Math.min(
    Math.floor(Math.log(bytes) / Math.log(k)),
    BYTE_UNITS.length - 1
  );
  const scaled = bytes / Math.pow(k, exponent);
  const label = BYTE_UNITS[exponent];
  if (Number.isInteger(scaled)) {
    return `${scaled} ${label}`;
  }
  return `${scaled.toFixed(1)} ${label}`;
}

export function formatParseDuration(durationMs: number | null | undefined): string {
  if (durationMs == null) return "—";
  const totalSeconds = Math.max(0, Math.round(durationMs / 1000));
  if (totalSeconds < 60) {
    return `${totalSeconds}s`;
  }
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours <= 0) {
    return `${minutes}m ${seconds}s`;
  }
  return `${hours}h ${minutes}m`;
}

export function formatParseRecords(count: number | null | undefined): string {
  if (count == null) return "—";
  return count.toLocaleString();
}

export function formatTypeHeader(args: {
  displayName: string;
  sizeBytes: number | null | undefined;
  durationMs: number | null | undefined;
  recordsIndexed: number | null | undefined;
}): string {
  return [
    args.displayName,
    formatParseBytes(args.sizeBytes),
    formatParseDuration(args.durationMs),
    formatParseRecords(args.recordsIndexed),
  ].join(" · ");
}
