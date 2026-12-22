/**
 * Pure filtering, sorting, KPI aggregation, display formatting, and safe CSV
 * export utilities for the Hosts workbench (/organization/[id]/systems).
 */

import {
  getEdrMetadata,
  isEdrManagedSystem,
} from "@/lib/edr-system";
import {
  resolveHostConnectivityLabel,
} from "@/lib/edr-connectivity";
import type {
  HostSummaryMetrics,
  OrganizationSystem,
} from "@/types/OrganizationDetail";

export type HostSegment = "all" | "evidence" | "online" | "attention";
export type HostOsFamily = "windows" | "linux" | "macos" | "other" | "unknown";
export type HostRole = "dc" | "server" | "workstation";
export type HostAgentFacet = "all" | "online" | "offline" | "stale" | "unmanaged";
export type HostSortKey =
  | "triage"
  | "host"
  | "evidence"
  | "signals"
  | "os"
  | "agent"
  | "last_seen";
export type HostSortDir = "asc" | "desc";

export interface HostOsInfo {
  family: HostOsFamily;
  label: string;
  fullLabel: string;
  versionDetail: string | null;
}

export interface HostEvidenceState {
  kind: "acquiring" | "processing" | "error" | "partial" | "ready" | "none";
  label: string;
  detail: string | null;
  /** Higher value sorts earlier in triage priority. */
  priority: number;
}

export interface HostFilters {
  segment: HostSegment;
  query: string;
  osFamily: "all" | HostOsFamily;
  role: "all" | HostRole;
  agent: HostAgentFacet;
}

export interface FleetKpis {
  total: number;
  domainControllers: number;
  servers: number;
  workstations: number;
  evidenceReady: number;
  totalParsedFiles: number;
  attentionNeeded: number;
  activeCount: number;
  errorCount: number;
  hostsWithFindings: number;
  totalFindings: number;
  onlineAgents: number;
  edrManaged: number;
  unmanaged: number;
}

const NON_ASSIGNABLE_IPS = new Set(["0.0.0.0", "127.0.0.1", "255.255.255.255"]);
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function resolveHostDisplayName(system: OrganizationSystem): string {
  if (system.system_info_extracted && system.hostname?.trim()) {
    return system.hostname.trim();
  }
  return system.name || system.hostname || `Host ${system.id}`;
}

export function resolveHostSearchName(system: OrganizationSystem): string {
  return (
    system.system_name_for_es ||
    system.folder_path ||
    system.hostname ||
    system.name ||
    ""
  ).trim();
}

export function resolveHostValidIps(system: OrganizationSystem): string[] {
  const raw =
    system.ip_addresses && system.ip_addresses.length > 0
      ? system.ip_addresses
      : system.ip_address
        ? [system.ip_address]
        : [];
  const unique = new Set<string>();
  for (const item of raw) {
    const ip = (item || "").trim();
    if (ip && !NON_ASSIGNABLE_IPS.has(ip)) {
      unique.add(ip);
    }
  }
  return Array.from(unique);
}

export function resolveHostOsInfo(system: OrganizationSystem): HostOsInfo {
  const rawDisplay = (system.os_display_name || "").trim();
  const rawOs = (system.os || "").trim();
  const candidate = rawDisplay || rawOs;
  const lower = candidate.toLowerCase();

  let family: HostOsFamily = "unknown";
  if (!candidate || lower === "unknown") {
    family = "unknown";
  } else if (lower.includes("windows")) {
    family = "windows";
  } else if (lower.includes("mac") || lower.includes("darwin") || lower.includes("osx")) {
    family = "macos";
  } else if (
    lower.includes("linux") ||
    lower.includes("ubuntu") ||
    lower.includes("debian") ||
    lower.includes("centos") ||
    lower.includes("redhat") ||
    lower.includes("rhel") ||
    lower.includes("amazon linux") ||
    lower.includes("fedora") ||
    lower.includes("suse")
  ) {
    family = "linux";
  } else {
    family = "other";
  }

  // Keep raw OS empty/unknown clean as "—".
  if (family === "unknown") {
    return { family: "unknown", label: "—", fullLabel: "", versionDetail: null };
  }

  // Shorten overly verbose Windows edition strings for table readability while keeping fullLabel for tooltips.
  let label = candidate;
  if (family === "windows") {
    label = candidate
      .replace(/^Microsoft\s+/i, "")
      .replace(/\s+(Datacenter|Standard|Enterprise|Evaluation)$/i, "")
      .trim();
  }

  const sm = (system.system_metadata || {}) as Record<string, unknown>;
  const arch =
    (typeof sm.os_arch === "string" && sm.os_arch.trim()) ||
    (typeof sm.edr_os_arch === "string" && sm.edr_os_arch.trim())
      ? (typeof sm.os_arch === "string" && sm.os_arch.trim()) ||
        String(sm.edr_os_arch).trim()
      : null;
  const version = (system.os_version || "").trim() || null;
  const versionParts = [version, arch].filter(Boolean);

  return {
    family,
    label,
    fullLabel: candidate,
    versionDetail: versionParts.length > 0 ? versionParts.join(" · ") : null,
  };
}

export function resolveHostRole(system: OrganizationSystem): HostRole | null {
  if (system.is_domain_controller) return "dc";
  const st = (system.system_type || "").trim().toLowerCase();
  if (st.includes("domain controller") || st === "dc") return "dc";
  if (st.includes("server")) return "server";
  if (st.includes("workstation") || st.includes("desktop") || st.includes("laptop")) {
    return "workstation";
  }
  const osText = `${system.os_display_name || ""} ${system.os || ""}`.toLowerCase();
  if (osText.includes("server")) return "server";
  if (system.system_info_extracted && osText.trim() && !osText.includes("unknown")) {
    return "workstation";
  }
  return null;
}

export function resolveHostRoleLabel(role: HostRole | null): string | null {
  if (role === "dc") return "Domain Controller";
  if (role === "server") return "Server";
  if (role === "workstation") return "Workstation";
  return null;
}

export function resolveHostAgentFacetValue(
  system: OrganizationSystem
): Exclude<HostAgentFacet, "all"> {
  const label = (resolveHostConnectivityLabel(system) || "No agent").toLowerCase();
  if (label === "online") return "online";
  if (label.includes("stale")) return "stale";
  if (label === "offline" || label === "decommissioned") return "offline";
  if (!isEdrManagedSystem(system) || label === "no agent") return "unmanaged";
  return "offline";
}

export function resolveHostVendorLabel(system: OrganizationSystem): string | null {
  if (!isEdrManagedSystem(system)) return null;
  const raw = (getEdrMetadata(system).edr_platform || "").trim();
  if (!raw) return "EDR";
  if (raw === "CrowdStrike" || raw === "CrowdStrike Falcon") return "Falcon";
  if (raw === "SentinelOne") return "S1";
  if (raw === "Velociraptor") return "Velociraptor";
  return raw;
}

export function resolveHostLastSeenIso(system: OrganizationSystem): string | null {
  if (system.last_seen_at) return system.last_seen_at;
  if (isEdrManagedSystem(system)) {
    return getEdrMetadata(system).last_edr_sync ?? null;
  }
  return null;
}

export function resolveHostEvidenceState(
  system: OrganizationSystem,
  acquiringIds: ReadonlySet<number>,
  summary?: HostSummaryMetrics | null
): HostEvidenceState {
  if (acquiringIds.has(system.id)) {
    return {
      kind: "acquiring",
      label: "Acquiring…",
      detail: summary?.latest_acquisition?.acquisition_display_id ?? null,
      priority: 60,
    };
  }

  const parse = summary?.parse;
  const hasParseFiles = Boolean(parse && parse.files_total > 0);
  const pipeline = system.pipeline_status;

  if (pipeline === "processing" || (parse && (parse.files_parsing > 0 || parse.files_pending > 0))) {
    const detail = hasParseFiles
      ? `${parse!.files_completed.toLocaleString()}/${parse!.files_total.toLocaleString()} parsed`
      : system.processing_progress > 0
        ? `${system.processing_progress}%`
        : system.pipeline_status_label || null;
    return {
      kind: "processing",
      label: "Parsing",
      detail,
      priority: 50,
    };
  }

  if (pipeline === "error") {
    return {
      kind: "error",
      label: "Failed",
      detail: system.pipeline_status_label || "Pipeline error",
      priority: 45,
    };
  }

  if (hasParseFiles && parse!.files_failed > 0 && parse!.files_completed === 0) {
    return {
      kind: "error",
      label: "Parse failed",
      detail: `${parse!.files_failed.toLocaleString()} failed`,
      priority: 44,
    };
  }

  if (hasParseFiles && parse!.files_failed > 0) {
    return {
      kind: "partial",
      label: "Partial",
      detail: `${parse!.files_completed.toLocaleString()} parsed · ${parse!.files_failed.toLocaleString()} failed`,
      priority: 40,
    };
  }

  if (pipeline === "ready" || hasParseFiles || system.has_file_listing) {
    const parts: string[] = [];
    if (hasParseFiles) {
      parts.push(`${parse!.files_completed.toLocaleString()} parsed`);
    } else if (system.has_file_listing) {
      parts.push("Disk listing");
    } else if (summary?.latest_acquisition?.source === "offline") {
      parts.push("Offline upload");
    }
    return {
      kind: "ready",
      label: "Ready",
      detail: parts.length > 0 ? parts.join(" · ") : null,
      priority: 20,
    };
  }

  return {
    kind: "none",
    label: "Not collected",
    detail: null,
    priority: 0,
  };
}

export function hasHostEvidence(
  system: OrganizationSystem,
  acquiringIds: ReadonlySet<number>,
  summary?: HostSummaryMetrics | null
): boolean {
  const kind = resolveHostEvidenceState(system, acquiringIds, summary).kind;
  return kind === "ready" || kind === "partial" || kind === "processing" || kind === "acquiring";
}

export function hostNeedsAttention(
  system: OrganizationSystem,
  acquiringIds: ReadonlySet<number>,
  summary?: HostSummaryMetrics | null
): boolean {
  const state = resolveHostEvidenceState(system, acquiringIds, summary);
  if (
    state.kind === "acquiring" ||
    state.kind === "processing" ||
    state.kind === "error" ||
    state.kind === "partial"
  ) {
    return true;
  }
  if (!summary) return false;
  return summary.high_plus_findings_count > 0 || summary.malicious_tags > 0;
}

export function computeFleetKpis(
  systems: OrganizationSystem[],
  acquiringIds: ReadonlySet<number>,
  summaryById: Record<string, HostSummaryMetrics>
): FleetKpis {
  let domainControllers = 0;
  let servers = 0;
  let workstations = 0;
  let evidenceReady = 0;
  let totalParsedFiles = 0;
  let attentionNeeded = 0;
  let activeCount = 0;
  let errorCount = 0;
  let hostsWithFindings = 0;
  let totalFindings = 0;
  let onlineAgents = 0;
  let edrManaged = 0;
  let unmanaged = 0;

  for (const system of systems) {
    const summary = summaryById[String(system.id)];
    const role = resolveHostRole(system);
    if (role === "dc") domainControllers += 1;
    else if (role === "server") servers += 1;
    else if (role === "workstation") workstations += 1;

    const evidence = resolveHostEvidenceState(system, acquiringIds, summary);
    if (evidence.kind === "ready" || evidence.kind === "partial") {
      evidenceReady += 1;
    }
    if (evidence.kind === "acquiring" || evidence.kind === "processing") {
      activeCount += 1;
    }
    if (evidence.kind === "error" || evidence.kind === "partial") {
      errorCount += 1;
    }
    if (summary?.parse?.files_completed) {
      totalParsedFiles += summary.parse.files_completed;
    }
    if (hostNeedsAttention(system, acquiringIds, summary)) {
      attentionNeeded += 1;
    }
    if (summary && summary.findings_count > 0) {
      hostsWithFindings += 1;
      totalFindings += summary.findings_count;
    }

    const agentFacet = resolveHostAgentFacetValue(system);
    if (agentFacet === "online") onlineAgents += 1;
    if (isEdrManagedSystem(system)) edrManaged += 1;
    else unmanaged += 1;
  }

  return {
    total: systems.length,
    domainControllers,
    servers,
    workstations,
    evidenceReady,
    totalParsedFiles,
    attentionNeeded,
    activeCount,
    errorCount,
    hostsWithFindings,
    totalFindings,
    onlineAgents,
    edrManaged,
    unmanaged,
  };
}

export function filterHosts(
  systems: OrganizationSystem[],
  filters: HostFilters,
  acquiringIds: ReadonlySet<number>,
  summaryById: Record<string, HostSummaryMetrics>
): OrganizationSystem[] {
  const q = filters.query.trim().toLowerCase();

  return systems.filter((system) => {
    const summary = summaryById[String(system.id)];

    if (filters.segment === "evidence" && !hasHostEvidence(system, acquiringIds, summary)) {
      return false;
    }
    if (filters.segment === "online" && resolveHostAgentFacetValue(system) !== "online") {
      return false;
    }
    if (filters.segment === "attention" && !hostNeedsAttention(system, acquiringIds, summary)) {
      return false;
    }

    if (filters.osFamily !== "all" && resolveHostOsInfo(system).family !== filters.osFamily) {
      return false;
    }

    if (filters.role !== "all" && resolveHostRole(system) !== filters.role) {
      return false;
    }

    if (filters.agent !== "all" && resolveHostAgentFacetValue(system) !== filters.agent) {
      return false;
    }

    if (!q) return true;

    const historyText = (system.hostname_history || [])
      .map((h) => h.hostname || "")
      .join(" ");
    const ips = resolveHostValidIps(system).join(" ");
    const haystack = [
      system.name,
      system.hostname,
      system.folder_path,
      ips,
      system.domain,
      system.os_display_name,
      system.os,
      historyText,
    ]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();

    return haystack.includes(q);
  });
}

function signalScore(summary?: HostSummaryMetrics): number {
  if (!summary) return 0;
  const sev = (summary.highest_severity_id ?? 0) * 10000;
  const findings = summary.findings_count * 10;
  const tags = summary.malicious_tags * 500 + summary.suspicious_tags * 100;
  return sev + findings + tags;
}

function agentRank(system: OrganizationSystem): number {
  const facet = resolveHostAgentFacetValue(system);
  if (facet === "online") return 3;
  if (facet === "stale") return 2;
  if (facet === "offline") return 1;
  return 0;
}

export function sortHosts(
  systems: OrganizationSystem[],
  sortKey: HostSortKey,
  sortDir: HostSortDir,
  acquiringIds: ReadonlySet<number>,
  summaryById: Record<string, HostSummaryMetrics>
): OrganizationSystem[] {
  const mult = sortDir === "asc" ? 1 : -1;

  return [...systems].sort((a, b) => {
    const sumA = summaryById[String(a.id)];
    const sumB = summaryById[String(b.id)];
    const nameA = resolveHostDisplayName(a);
    const nameB = resolveHostDisplayName(b);

    if (sortKey === "triage") {
      const evA = resolveHostEvidenceState(a, acquiringIds, sumA).priority;
      const evB = resolveHostEvidenceState(b, acquiringIds, sumB).priority;
      if (evA >= 40 || evB >= 40) {
        if (evA !== evB) return evB - evA;
      }
      const sigDiff = signalScore(sumB) - signalScore(sumA);
      if (sigDiff !== 0) return sigDiff;
      if (evA !== evB) return evB - evA;
      const agDiff = agentRank(b) - agentRank(a);
      if (agDiff !== 0) return agDiff;
      return nameA.localeCompare(nameB);
    }

    if (sortKey === "host") {
      return nameA.localeCompare(nameB) * mult;
    }

    if (sortKey === "evidence") {
      const diff =
        resolveHostEvidenceState(a, acquiringIds, sumA).priority -
        resolveHostEvidenceState(b, acquiringIds, sumB).priority;
      return diff !== 0 ? diff * mult : nameA.localeCompare(nameB);
    }

    if (sortKey === "signals") {
      const diff = signalScore(sumA) - signalScore(sumB);
      return diff !== 0 ? diff * mult : nameA.localeCompare(nameB);
    }

    if (sortKey === "os") {
      const diff = resolveHostOsInfo(a).label.localeCompare(resolveHostOsInfo(b).label);
      return diff !== 0 ? diff * mult : nameA.localeCompare(nameB);
    }

    if (sortKey === "agent") {
      const diff = agentRank(a) - agentRank(b);
      return diff !== 0 ? diff * mult : nameA.localeCompare(nameB);
    }

    if (sortKey === "last_seen") {
      const tsA = Date.parse(resolveHostLastSeenIso(a) || "") || 0;
      const tsB = Date.parse(resolveHostLastSeenIso(b) || "") || 0;
      return tsA !== tsB ? (tsA - tsB) * mult : nameA.localeCompare(nameB);
    }

    return nameA.localeCompare(nameB);
  });
}

export function toggleHostSelection(selected: number[], id: number): number[] {
  return selected.includes(id)
    ? selected.filter((item) => item !== id)
    : [...selected, id];
}

export function selectHostRange(
  orderedIds: number[],
  anchorId: number | null,
  targetId: number,
  existing: number[] = [],
  additive = false
): number[] {
  const targetIdx = orderedIds.indexOf(targetId);
  if (targetIdx === -1) return existing;

  const anchorIdx = anchorId != null ? orderedIds.indexOf(anchorId) : -1;
  if (anchorIdx === -1) {
    if (additive) {
      return existing.includes(targetId) ? existing : [...existing, targetId];
    }
    return [targetId];
  }

  const start = Math.min(anchorIdx, targetIdx);
  const end = Math.max(anchorIdx, targetIdx);
  const rangeIds = orderedIds.slice(start, end + 1);
  if (!additive) return rangeIds;

  const merged = new Set([...existing, ...rangeIds]);
  return Array.from(merged);
}

export function severityLabel(severityId: number | null | undefined): string {
  if (severityId == null) return "Info";
  if (severityId >= 5) return "Critical";
  if (severityId === 4) return "High";
  if (severityId === 3) return "Medium";
  if (severityId === 2) return "Low";
  return "Info";
}

function csvCell(raw: unknown): string {
  let str = String(raw ?? "");
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\n\r]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildHostsCsv(
  systems: OrganizationSystem[],
  acquiringIds: ReadonlySet<number>,
  summaryById: Record<string, HostSummaryMetrics>
): string {
  const headers = [
    "Host",
    "Role",
    "Domain",
    "IP Addresses",
    "OS",
    "OS Version",
    "Evidence Status",
    "Files Parsed",
    "Files Failed",
    "Findings",
    "Highest Severity",
    "Malicious Tags",
    "Suspicious Tags",
    "Agent Status",
    "Last Seen",
  ];

  const rows = systems.map((system) => {
    const summary = summaryById[String(system.id)];
    const osInfo = resolveHostOsInfo(system);
    const ev = resolveHostEvidenceState(system, acquiringIds, summary);
    const roleLabel = resolveHostRoleLabel(resolveHostRole(system)) || "";
    const agentLabel = resolveHostConnectivityLabel(system) || "Unmanaged";
    return [
      resolveHostDisplayName(system),
      roleLabel,
      system.domain || "",
      resolveHostValidIps(system).join("; "),
      osInfo.fullLabel || "",
      system.os_version || "",
      ev.label,
      summary?.parse?.files_completed ?? "",
      summary?.parse?.files_failed ?? "",
      summary?.findings_count ?? "",
      summary && summary.findings_count > 0 ? severityLabel(summary.highest_severity_id) : "",
      summary?.malicious_tags ?? "",
      summary?.suspicious_tags ?? "",
      agentLabel,
      resolveHostLastSeenIso(system) || "",
    ]
      .map(csvCell)
      .join(",");
  });

  return [headers.map(csvCell).join(","), ...rows].join("\n");
}
