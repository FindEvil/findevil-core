/**
 * Helpers for displaying Host name history with honest provenance labels,
 * UTC timestamps, relative durations, and distinct prior-hostname detection.
 */

import { formatDistanceToNowStrict } from "date-fns";

export interface HostnameHistoryEntry {
  hostname: string;
  date: string;
  source: string;
  last_seen?: string;
  event_type?: string;
  is_current?: boolean;
}

export interface ObservedRangeDisplay {
  firstFormatted: string;
  lastFormatted: string;
  durationLabel: string | null;
}

export interface DisplayHostnameHistoryRow {
  hostname: string;
  isCurrent: boolean;
  primaryDate: string;
  primaryDateFormatted: string;
  ageLabel: string | null;
  provenanceLabel: string;
  source: string;
  observedRange?: ObservedRangeDisplay;
}

const SOURCE_PRIORITY: Record<string, number> = {
  evtx_6011_new: 100,
  registry_computer_name: 90,
  registry_install_date: 80,
  evtx_6011: 75,
  evtx_observed: 60,
  registry_active_vs_current: 40,
  registry_tcpip_hostname: 35,
  edr_first_seen: 30,
};

function sourcePriority(source: string): number {
  const s = (source || "").toLowerCase();
  if (s in SOURCE_PRIORITY) return SOURCE_PRIORITY[s];
  if (s.startsWith("registry_controlset")) return 50;
  if (s.startsWith("registry")) return 45;
  return 10;
}

function parseIsoMs(value: string | null | undefined): number | null {
  if (!value) return null;
  const text = value.trim();
  if (!text || text.toLowerCase() === "unknown") return null;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? ms : null;
}

export function formatHistoryUtc(value: string | null | undefined): string {
  const ms = parseIsoMs(value);
  if (ms === null) return "Date unavailable";
  const d = new Date(ms);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

export function formatRelativeAge(
  value: string | null | undefined,
  nowMs?: number
): string | null {
  const ms = parseIsoMs(value);
  if (ms === null) return null;
  try {
    const base = typeof nowMs === "number" ? new Date(nowMs) : new Date();
    const d = new Date(ms);
    if (d.getTime() > base.getTime()) return null;
    // Compare against current clock if no explicit nowMs is given.
    if (typeof nowMs === "number") {
      const diffSec = Math.max(1, Math.floor((base.getTime() - d.getTime()) / 1000));
      if (diffSec < 60) return `${diffSec}s ago`;
      const diffMin = Math.floor(diffSec / 60);
      if (diffMin < 60) return `${diffMin}m ago`;
      const diffHr = Math.floor(diffMin / 60);
      if (diffHr < 24) return `${diffHr}h ago`;
      const diffDays = Math.floor(diffHr / 24);
      if (diffDays < 30) return `${diffDays}d ago`;
      const diffMonths = Math.floor(diffDays / 30);
      if (diffMonths < 12) return `${diffMonths}mo ago`;
      const diffYears = Math.floor(diffDays / 365);
      const remMonths = Math.floor((diffDays % 365) / 30);
      return remMonths > 0 ? `${diffYears}y ${remMonths}m ago` : `${diffYears}y ago`;
    }
    return formatDistanceToNowStrict(d, { addSuffix: true });
  } catch {
    return null;
  }
}

export function formatObservedDuration(
  firstIso: string | null | undefined,
  lastIso: string | null | undefined
): string | null {
  const firstMs = parseIsoMs(firstIso);
  const lastMs = parseIsoMs(lastIso);
  if (firstMs === null || lastMs === null || lastMs <= firstMs) return null;
  const days = Math.floor((lastMs - firstMs) / (1000 * 60 * 60 * 24));
  if (days < 1) return null;
  if (days === 1) return "1 day";
  if (days < 30) return `${days} days`;
  const months = Math.floor(days / 30);
  if (months < 12) return `${months} mo`;
  const years = Math.floor(days / 365);
  const remMonths = Math.floor((days % 365) / 30);
  return remMonths > 0 ? `${years}y ${remMonths}m` : `${years}y`;
}

export function hostnameProvenanceLabel(source: string): string {
  const s = (source || "").toLowerCase();
  switch (s) {
    case "evtx_6011_new":
      return "Renamed to · Event log (6011)";
    case "evtx_6011":
      return "Renamed from · Event log (6011)";
    case "registry_computer_name":
      return "Set · Registry";
    case "registry_install_date":
      return "OS installed · Registry";
    case "evtx_observed":
      return "Observed since · Event log";
    case "registry_active_vs_current":
    case "registry_tcpip_hostname":
      return "Pending rename · Registry";
    case "edr_first_seen":
      return "First seen · EDR";
    case "current_fallback":
      return "Current name";
    default:
      if (s.startsWith("registry_controlset")) {
        return "Alternate control set · Registry";
      }
      if (s.startsWith("registry")) {
        return "Registry";
      }
      return source || "Current name";
  }
}

/**
 * Return unique entries whose hostname differs (case-insensitively) from the
 * current hostname so table rename indicators only fire on actual renames.
 */
export function getPreviousHostnames(
  entries: HostnameHistoryEntry[] | null | undefined,
  currentHostname: string | null | undefined
): HostnameHistoryEntry[] {
  if (!entries || entries.length === 0) return [];
  const currentNorm = (currentHostname || "").trim().toLowerCase();
  const seen = new Set<string>();
  const previous: HostnameHistoryEntry[] = [];

  for (const entry of entries) {
    const name = (entry?.hostname || "").trim();
    const norm = name.toLowerCase();
    if (!name || norm === "unknown") continue;
    if (currentNorm && norm === currentNorm) continue;
    if (seen.has(norm)) continue;
    seen.add(norm);
    previous.push(entry);
  }
  return previous;
}

/**
 * Build merged, display-ready hostname history rows for the Host Inspector Drawer.
 * Always includes the current hostname first when non-empty, grouping multiple
 * sources for the same hostname into a single row with an optional observed range.
 */
export function buildDisplayHostnameHistory(
  entries: HostnameHistoryEntry[] | null | undefined,
  currentHostname: string | null | undefined,
  options?: {
    osInstallDate?: string | null;
    edrFirstSeen?: string | null;
    nowMs?: number;
  }
): DisplayHostnameHistoryRow[] {
  const cleanCurrent = (currentHostname || "").trim();
  const currentNorm = cleanCurrent.toLowerCase();
  const grouped = new Map<string, { displayName: string; items: HostnameHistoryEntry[] }>();

  for (const entry of entries || []) {
    const name = (entry?.hostname || "").trim();
    const norm = name.toLowerCase();
    if (!name || norm === "unknown") continue;
    const existing = grouped.get(norm);
    if (existing) {
      existing.items.push(entry);
    } else {
      grouped.set(norm, { displayName: name, items: [entry] });
    }
  }

  if (cleanCurrent && !grouped.has(currentNorm)) {
    const fallbackItems: HostnameHistoryEntry[] = [];
    if (options?.osInstallDate && parseIsoMs(options.osInstallDate) !== null) {
      fallbackItems.push({
        hostname: cleanCurrent,
        date: options.osInstallDate,
        source: "registry_install_date",
        event_type: "installed",
      });
    } else if (options?.edrFirstSeen && parseIsoMs(options.edrFirstSeen) !== null) {
      fallbackItems.push({
        hostname: cleanCurrent,
        date: options.edrFirstSeen,
        source: "edr_first_seen",
      });
    } else {
      fallbackItems.push({
        hostname: cleanCurrent,
        date: "Unknown",
        source: "current_fallback",
      });
    }
    grouped.set(currentNorm, { displayName: cleanCurrent, items: fallbackItems });
  }

  const rows: Array<DisplayHostnameHistoryRow & { sortMs: number }> = [];

  for (const [norm, group] of Array.from(grouped.entries())) {
    const isCurrent = Boolean(currentNorm) && norm === currentNorm;
    const observedItems = group.items.filter(
      (i) => (i.source || "").toLowerCase() === "evtx_observed"
    );

    // Pick best primary source: prefer known timestamp when comparing close priorities,
    // otherwise highest source precision.
    const sortedItems = [...group.items].sort((a, b) => {
      const aHasDate = parseIsoMs(a.date) !== null;
      const bHasDate = parseIsoMs(b.date) !== null;
      if (aHasDate !== bHasDate) return aHasDate ? -1 : 1;
      const pDiff = sourcePriority(b.source) - sourcePriority(a.source);
      if (pDiff !== 0) return pDiff;
      const aMs = parseIsoMs(a.date) ?? 0;
      const bMs = parseIsoMs(b.date) ?? 0;
      return bMs - aMs;
    });

    const primary = sortedItems[0];
    let primaryDate = primary.date || "Unknown";
    let primarySource = primary.source || "current_fallback";

    if (parseIsoMs(primaryDate) === null && isCurrent) {
      if (options?.osInstallDate && parseIsoMs(options.osInstallDate) !== null) {
        primaryDate = options.osInstallDate;
        primarySource = "registry_install_date";
      } else if (options?.edrFirstSeen && parseIsoMs(options.edrFirstSeen) !== null) {
        primaryDate = options.edrFirstSeen;
        primarySource = "edr_first_seen";
      }
    }

    let observedRange: ObservedRangeDisplay | undefined;
    if (observedItems.length > 0) {
      let minMs: number | null = null;
      let maxMs: number | null = null;
      let minIso = "";
      let maxIso = "";
      for (const obs of observedItems) {
        const startMs = parseIsoMs(obs.date);
        const endMs = parseIsoMs(obs.last_seen) ?? startMs;
        if (startMs !== null && (minMs === null || startMs < minMs)) {
          minMs = startMs;
          minIso = obs.date;
        }
        if (endMs !== null && (maxMs === null || endMs > maxMs)) {
          maxMs = endMs;
          maxIso = obs.last_seen || obs.date;
        }
      }
      if (minIso && maxIso) {
        observedRange = {
          firstFormatted: formatHistoryUtc(minIso),
          lastFormatted: formatHistoryUtc(maxIso),
          durationLabel: formatObservedDuration(minIso, maxIso),
        };
      }
    }

    const primaryMs = parseIsoMs(primaryDate);
    rows.push({
      hostname: isCurrent ? cleanCurrent : group.displayName,
      isCurrent,
      primaryDate,
      primaryDateFormatted: formatHistoryUtc(primaryDate),
      ageLabel: formatRelativeAge(primaryDate, options?.nowMs),
      provenanceLabel: hostnameProvenanceLabel(primarySource),
      source: primarySource,
      observedRange,
      sortMs: primaryMs ?? -1,
    });
  }

  rows.sort((a, b) => {
    if (a.isCurrent !== b.isCurrent) return a.isCurrent ? -1 : 1;
    if (a.sortMs !== b.sortMs) return b.sortMs - a.sortMs;
    return a.hostname.localeCompare(b.hostname);
  });

  return rows.map((row) => ({
    hostname: row.hostname,
    isCurrent: row.isCurrent,
    primaryDate: row.primaryDate,
    primaryDateFormatted: row.primaryDateFormatted,
    ageLabel: row.ageLabel,
    provenanceLabel: row.provenanceLabel,
    source: row.source,
    observedRange: row.observedRange,
  }));
}
