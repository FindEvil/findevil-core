/**
 * EDR connectivity labels with sync staleness (#584).
 * Mirrors backend/processor/edr_connectivity.py.
 */

import { getEdrMetadata, isEdrManagedSystem } from "@/lib/edr-system";

export const EDR_SYNC_STALE_MS = 24 * 60 * 60 * 1000;

const VENDOR_FROM_LABEL: Record<string, string> = {
  Online: "online",
  Offline: "offline",
  Unknown: "unknown",
  Decommissioned: "decommissioned",
};

export function parseEdrSyncTime(iso: string | null | undefined): number | null {
  if (!iso || !iso.trim()) return null;
  const ms = Date.parse(iso.trim());
  return Number.isNaN(ms) ? null : ms;
}

export function isEdrSyncStale(
  lastEdrSync: string | null | undefined,
  nowMs: number = Date.now(),
  staleMs: number = EDR_SYNC_STALE_MS
): boolean {
  const parsed = parseEdrSyncTime(lastEdrSync);
  if (parsed === null) return true;
  return parsed < nowMs - staleMs;
}

export function vendorEdrOnlineState(metadata: Record<string, unknown> | null | undefined): string {
  const meta = metadata || {};
  const raw =
    typeof meta.edr_online_state === "string" ? meta.edr_online_state.trim().toLowerCase() : "";
  if (raw === "online" || raw === "offline" || raw === "unknown" || raw === "decommissioned") {
    return raw;
  }
  const label = typeof meta.edr_status === "string" ? meta.edr_status.trim() : "";
  return VENDOR_FROM_LABEL[label] || "unknown";
}

export type HostConnectivityInput = {
  system_info_source?: string;
  system_metadata?: Record<string, unknown> | null;
  agent_status?: string;
  agent_status_label?: string;
};

/** Analyst-facing connectivity label; prefers API-computed agent_status_label. */
export function resolveHostConnectivityLabel(
  host: HostConnectivityInput | null | undefined,
  nowMs: number = Date.now()
): string | null {
  if (!host) return null;
  if (host.agent_status_label) return host.agent_status_label;
  if (!isEdrManagedSystem(host)) return null;

  const meta = getEdrMetadata(host);
  const vendor = vendorEdrOnlineState(host.system_metadata);
  const stale = isEdrSyncStale(meta.last_edr_sync, nowMs);

  if (vendor === "offline") return "Offline";
  if (vendor === "decommissioned") return "Decommissioned";
  if (vendor === "unknown") {
    return stale ? "Unknown (stale sync)" : "Unknown";
  }
  if (vendor === "online") {
    return stale ? "Unknown (stale sync)" : "Online";
  }
  return stale ? "Unknown (stale sync)" : "Unknown";
}

export function isPositiveConnectivityLabel(label: string): boolean {
  return label === "Online";
}

export function isMutedConnectivityLabel(label: string): boolean {
  return (
    label === "Offline" ||
    label === "Unknown" ||
    label === "Unknown (stale sync)" ||
    label === "Decommissioned" ||
    label === "No agent"
  );
}